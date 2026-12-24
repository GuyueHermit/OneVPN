"""Closed Linux benchmark. Run ONLY inside a disposable QEMU guest, see PERFORMANCE.md."""
import argparse
import contextlib
import hashlib
import json
import math
import os
from pathlib import Path
import platform
import re
import socket
import ssl
import statistics
import struct
import subprocess as sp
import sys
import tempfile
import threading
import time

HERE = Path(__file__).resolve()
IP = "127.0.0.1"
SERVER = "198.18.0.2"
DST = "192.0.2.1"
PORT = 31521
SCENES = [(100, 10, 0), (100, 100, 0), (200, 150, 0), (200, 150, .1),
          (200, 150, 1), (100, 200, 3), (500, 150, 0), (1000, 200, 0)]
PROTOCOLS = ["hy2", "tuic", "ss"]
BLOCK = bytes(65536)
clock = time.monotonic


def run(*cmd):
    return sp.check_output([str(x) for x in cmd], text=True, stderr=sp.PIPE, timeout=30).strip()


def serve(conn, seconds):
    with conn:
        conn.settimeout(15)
        try:
            command = conn.recv(1)
            if command == b"D":
                while True:
                    conn.sendall(BLOCK)
            if command == b"U":
                # Report bytes at the receiver, not the local proxy's send buffer.
                count = len(conn.recv(len(BLOCK)))
                start = clock()
                while clock() - start < seconds:
                    chunk = conn.recv(len(BLOCK))
                    if not chunk:
                        return
                    count += len(chunk)
                conn.sendall(("%f\n" % (count * 8e-6 / (clock() - start))).encode())
                # Drain outstanding bytes so an immediate reset cannot discard the result.
                deadline = clock() + 3
                while clock() < deadline and conn.recv(len(BLOCK)):
                    pass
        except OSError:
            pass


def origin(seconds):
    udp = socket.socket(type=socket.SOCK_DGRAM)
    udp.bind(("0.0.0.0", PORT))

    def echo():
        while True:
            data, src = udp.recvfrom(2048)
            udp.sendto(data, src)
    threading.Thread(target=echo, daemon=True).start()
    with socket.create_server((IP, PORT)) as s:
        while True:
            threading.Thread(target=serve, args=(s.accept()[0], seconds), daemon=True).start()


def stream(port, seconds, up):
    with socket.create_connection((IP, port), timeout=15) as tcp:
        target = f"{DST}:{PORT}"
        tcp.sendall(f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n".encode())
        reply = b""
        while b"\r\n\r\n" not in reply:
            chunk = tcp.recv(4096)
            if not chunk:
                raise EOFError("CONNECT")
            reply += chunk
        if b" 200 " not in reply:
            raise ValueError("CONNECT rejected")
        if up:
            tcp.sendall(b"U")

            def write():
                try:
                    while True:
                        tcp.sendall(BLOCK)
                except OSError:
                    pass
            sender = threading.Thread(target=write, daemon=True)
            sender.start()
            try:
                return float(tcp.makefile("rb").readline())
            finally:
                with contextlib.suppress(OSError):
                    tcp.shutdown(socket.SHUT_RDWR)
                sender.join(2)
        tcp.sendall(b"D")
        if not tcp.recv(len(BLOCK)):
            raise EOFError("download")
        start = clock()
        total = 0
        while clock() - start < seconds:
            data = tcp.recv(len(BLOCK))
            if not data:
                raise EOFError("download")
            total += len(data)
        return total * 8e-6 / (clock() - start)


def pctl(seq, q):
    return sorted(seq)[max(0, math.ceil(len(seq) * q) - 1)] if seq else None


def echo_test(port, seconds):
    with contextlib.ExitStack() as stack:
        udp = stack.enter_context(socket.socket(type=socket.SOCK_DGRAM))
        udp.bind((IP if port else "198.18.0.1", 0))
        dest, header = (SERVER, PORT), b""
        if port:
            tcp = stack.enter_context(socket.create_connection((IP, port), timeout=5))
            tcp.sendall(b"\x05\x01\x00")
            assert tcp.recv(2) == b"\x05\x00"
            tcp.sendall(b"\x05\x03\x00\x01" + socket.inet_aton(IP) + struct.pack("!H", udp.getsockname()[1]))
            resp = tcp.recv(64)
            assert resp[:4] == b"\x05\x00\x00\x01"
            dest = (IP, struct.unpack("!H", resp[8:10])[0])
            header = b"\x00\x00\x00\x01" + socket.inet_aton(DST) + struct.pack("!H", PORT)
        udp.settimeout(.2)
        replies = {}
        done = threading.Event()

        def read():
            while not done.is_set():
                try:
                    d = udp.recv(2048)
                    if len(d) >= 1000:
                        i, t = struct.unpack("!Id", d[-1000:-988])
                        replies.setdefault(i, (clock()-t)*1000)
                except socket.timeout:
                    continue
        worker = threading.Thread(target=read, daemon=True)
        worker.start()
        start = clock()
        n = int(seconds * 200)
        for i in range(n):
            time.sleep(max(0, start+i/200-clock()))
            udp.sendto(header + struct.pack("!Id", i, clock()) + bytes(988), dest)
        elapsed = clock()-start
        time.sleep(.65)
        done.set()
        worker.join()
        values = list(replies.values())
        return dict(sent=n, received=len(values), loss=100*(1-len(values)/n),
                    udp_mbps=.008*len(values)/elapsed, udp_p50=pctl(values, .5), udp_p95=pctl(values, .95),
                    jitter=statistics.mean(abs(y-x) for x, y in zip(values, values[1:])) if len(values)>1 else None)


def probe(port, seconds):
    # ICMP under load follows the same emulated link as the tunnel.
    if port:
        stream(port, .25, False)
    ping = sp.Popen(["ping", "-n", "-i", "0.05", SERVER], stdout=sp.PIPE, stderr=sp.DEVNULL, text=True)
    try:
        if port:
            result = dict(down=stream(port, seconds, False), up=stream(port, seconds, True))
        else:
            result = echo_test(port, seconds)
    finally:
        ping.terminate()
        data = ping.communicate(timeout=3)[0]
    loaded = list(map(float, re.findall(r"time[=<]([\d.]+)", data)))
    result.update(load_p50=pctl(loaded, .5), load_p95=pctl(loaded, .95))
    if port:
        result.update(echo_test(port, min(1.25, seconds)))
    print(json.dumps(result), flush=True)


def cpu():
    fields = [int(x) for x in Path("/proc/stat").read_text().splitlines()[0].split()[1:9]]
    return sum(fields), fields[3]+fields[4]


def counters(pid):
    rows = [x.split() for x in Path(f"/proc/{pid}/net/snmp").read_text().splitlines() if x.startswith("Udp:")]
    table = dict(zip(*rows))
    return [int(table[k]) for k in ("RcvbufErrors", "SndbufErrors")]


def mem(pid):
    return int(re.search(r"VmRSS:\s+(\d+)", Path(f"/proc/{pid}/status").read_text())[1])


def measured(cmd, a, b):
    total, idle = cpu()
    old = counters(a)+counters(b)
    result = json.loads(run(*cmd))
    new = counters(a)+counters(b)
    t, i = cpu()
    result.update(cpu_pct=100*(1-(i-idle)/max(1,t-total)), rss_mib=(mem(a)+mem(b))/1024)
    result.update(dict(zip(("s_rcv", "s_snd", "c_rcv", "c_snd"), (y-x for x,y in zip(old,new)))))
    return result


def create_pair(stack):
    pair = []
    for side in ("a", "b"):
        ns = f"ov-{os.getpid()}-{side}"
        run("ip", "netns", "add", ns)
        stack.callback(run, "ip", "netns", "del", ns)
        pair.append(["ip", "netns", "exec", ns])
    run("ip", "link", "add", "ov-a", "netns", pair[0][-1], "type", "veth", "peer", "name", "ov-b", "netns", pair[1][-1])
    for n, cmd in enumerate(pair):
        dev = ["ov-a", "ov-b"][n]
        run(*cmd, "ip", "addr", "add", f"198.18.0.{n+1}/30", "dev", dev)
        run(*cmd, "ip", "link", "set", "dev", dev, "mtu", "1500", "up")
        run(*cmd, "ip", "link", "set", "lo", "up")
        assert not run(*cmd, "ip", "route", "show", "default")
    return pair


def launch(stack, cmd, directory):
    log = stack.enter_context((directory/"engine.log").open("ab"))
    p = sp.Popen(cmd, cwd=directory, stderr=log, stdout=log)

    def stop():
        if p.poll() is None:
            p.terminate()
            p.wait(5)
    stack.callback(stop)
    return p


def shape(pair, scene):
    rate, rtt, loss = SCENES[scene]
    for cmd, name in zip(pair, ["ov-a", "ov-b"]):
        run(*cmd, "tc", "qdisc", "replace", "dev", name, "root", "netem", "limit", "50000",
            "delay", f"{rtt/2}ms", "loss", "random", f"{loss}%", "rate", f"{rate}mbit")
    text = run(*pair[0], "ping", "-c", "6", "-i", "0.06", "-w", "4", SERVER)
    values = list(map(float, re.findall(r"time[=<]([\d.]+)", text)))
    idle = statistics.median(values)
    if not .85*rtt <= idle <= 1.15*rtt + 5:
        raise RuntimeError(f"idle RTT {idle} ms for {rtt} ms")
    return idle


def configure(tmp, src, sb, group):
    sys.path.insert(0, str(src))
    sys.path.insert(0, str(HERE.parent))
    import profiles as p
    import smoke
    smoke.test_certificates(tmp, "localhost")
    cert = (tmp/"cert.pem").read_text()
    settings = dict(nodes=PROTOCOLS, ports=dict(p.PORTS, hy2=30443), host="localhost")
    cred = p.credentials("localhost", sb, nodes=PROTOCOLS)
    config, nodes = p.server_and_clients(settings, cred, cert, (tmp/"key.pem").read_text())
    if group == "E":
        import yaml
        exported = yaml.safe_load(p.subscriptions(nodes)["mihomo-bdp.yaml"])
        nodes = dict(zip(nodes, exported["proxies"]))
        assert nodes["hy2"]["max-stream-receive-window"] == 32 << 20
    config["route"]["rules"].insert(0, dict(ip_cidr=[DST+"/32"], port=[PORT], action="route",
                                           outbound="direct", override_address=IP))
    listeners = []
    for i, name in enumerate(PROTOCOLS):
        n = nodes[name]
        n["server"] = SERVER
        if name in ("hy2", "tuic"):
            n["fingerprint"] = hashlib.sha256(ssl.PEM_cert_to_DER_cert(cert)).hexdigest()
        if name == "hy2" and group == "C":
            n.update({"max-stream-receive-window": 32 << 20, "max-connection-receive-window": 80 << 20})
        listeners.append(dict(type="mixed", listen=IP, name=name, port=30001+i, proxy=n["name"]))
    client = {"proxies": list(nodes.values()), "listeners": listeners, "rules": ["MATCH,REJECT"],
              "tls": {"custom-certifactes": [(tmp/"root.pem").read_text()]}, "log-level": "error"}
    (tmp/"server.json").write_text(json.dumps(config))
    (tmp/"client.yaml").write_text(p.yaml_text(client))


def bench(args):
    # A network namespace may share the host's buffer limits. Require a discarded VM.
    if (not args.disposable_qemu or os.geteuid() or
            "QEMU" not in Path("/sys/class/dmi/id/sys_vendor").read_text()):
        sys.exit("Requires an isolated, disposable QEMU guest, root and --disposable-qemu")
    os.umask(0o077)
    keys = [Path("/proc/sys/net/core") / (k+"mem_max") for k in "rw"]
    original = [x.read_text().strip() for x in keys]
    if any(int(v) > args.cap for v in original):
        raise ValueError("refusing to lower an existing setting")
    sb, mi = Path(args.sb).resolve(), Path(args.mihomo).resolve()
    print(platform.release(), os.cpu_count(), original, run(mi, "-v").splitlines()[0], run(sb, "version").splitlines()[0])
    with open(args.file, "x", encoding="utf-8") as out, contextlib.ExitStack() as outer:
        for k, v in zip(keys, original):
            outer.callback(k.write_text, v+"\n")
        pair = create_pair(outer)
        for repeat in range(args.repeats):
            for scene in args.scenes:
                groups = list(args.groups)
                if repeat%2:
                    groups.reverse()
                for group in groups:
                    cap = original if group in ("A", "E") else [str(args.cap)]*2
                    for k, v in zip(keys, cap):
                        k.write_text(v+"\n")
                        assert k.read_text().strip() == v
                    with contextlib.ExitStack() as stack:
                        tmp = Path(stack.enter_context(tempfile.TemporaryDirectory()))
                        configure(tmp, Path(args.source).resolve(), str(sb), group)
                        idle = shape(pair, scene)
                        launch(stack, pair[1]+[sys.executable, HERE, "origin", str(args.seconds)], tmp)
                        for file in [*tmp.iterdir(), tmp]:
                            os.chown(file, 65534, 65534)
                        drop = ["setpriv", "--reuid=65534", "--regid=65534", "--clear-groups", "--bounding-set=-all"]
                        server = launch(stack, pair[1]+drop+[sb, "run", "-c", "server.json"], tmp)
                        client = launch(stack, pair[0]+drop+[mi, "-d", tmp, "-f", "client.yaml"], tmp)
                        time.sleep(.55)
                        if client.poll() is not None or server.poll() is not None:
                            raise RuntimeError("engine startup failed")
                        sock = run(*pair[1], "ss", "-uanm", "sport", "=", ":30443")
                        found = re.search(r"rb(\d+),t\d+,tb(\d+)", sock)
                        for proto in (["hy2"] if group in ("C", "E") else args.nodes):
                            port = 0 if proto == "native" else 30001+PROTOCOLS.index(proto)
                            row = dict(group=group, trial=repeat+1, scene=scene, mbps=SCENES[scene][0],
                                       rtt=SCENES[scene][1], loss_pct=SCENES[scene][2], proto=proto,
                                       idle=idle, sec=args.seconds, cap=int(cap[0]),
                                       hy2_buffers=list(map(int, found.groups())) if found else None)
                            try:
                                result = measured(pair[0]+[sys.executable, HERE, "probe", str(port),
                                                           str(args.seconds)], server.pid, client.pid)
                                row.update(result, ok=bool(result["received"]))
                            except sp.CalledProcessError as exc:
                                row.update(ok=False, error=exc.stderr.splitlines()[-1][:90])
                            except sp.TimeoutExpired:
                                row.update(ok=False, error="probe timed out")
                            line = json.dumps(row, separators=(",", ":"))
                            print(line, file=out, flush=True)
                            print(group, repeat, scene, proto, row["ok"], round(row.get("down", 0), 2), flush=True)


if __name__ == "__main__":
    if sys.argv[1:2] == ["origin"]:
        origin(float(sys.argv[2]))
    elif sys.argv[1:2] == ["probe"]:
        probe(int(sys.argv[2]), float(sys.argv[3]))
    else:
        parser = argparse.ArgumentParser(description=__doc__)
        parser.add_argument("--disposable-qemu", action="store_true")
        parser.add_argument("--source", default=str(HERE.parents[1]))
        parser.add_argument("--file", required=True)
        parser.add_argument("--sb", default="/opt/onevpn/bin/sing-box")
        parser.add_argument("--mihomo", required=True)
        parser.add_argument("--seconds", type=float, default=2.5)
        parser.add_argument("--cap", type=int, default=8 << 20)
        parser.add_argument("--groups", default="AB")
        parser.add_argument("--scenes", nargs="+", type=int, default=list(range(len(SCENES))))
        parser.add_argument("--nodes", nargs="+", default=["hy2", "tuic", "ss", "native"])
        parser.add_argument("--repeats", type=int, default=3)
        bench(parser.parse_args())
