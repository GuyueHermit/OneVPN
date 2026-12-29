"""Real DoH failover on both loopbacks. Run in a test netns with only lo up."""
import base64
import contextlib
import http.client
import http.server
import json
from pathlib import Path
import socket
import ssl
import struct
import subprocess
import tempfile
import threading
import time
import urllib.parse

from routing import Handler, IP, M, SB, p, pick, query_a, test_certificates, wait_ready

V6 = "::1"
TEST4 = "192.0.2.2"
TEST6 = "2001:db8::2"


class DoH(Handler):
    def handle(self):
        # Both engines cancel the losing TLS request after a race.
        with contextlib.suppress(ssl.SSLEOFError, BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
            super().handle()

    def do_POST(self):
        tag, state = self.server.tag, self.server.state
        state["seen"].add(tag)
        if tag in state["stalled"]:
            time.sleep(5)
            return
        if tag in state["down"]:
            self.send_error(503)
            return
        if self.command == "POST":
            data = self.rfile.read(int(self.headers["Content-Length"]))
        else:
            data = base64.urlsafe_b64decode(urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)["dns"][0]+"===")
        pos = 12
        while data[pos]:
            pos += data[pos]+1
        kind = int.from_bytes(data[pos+1:pos+3], "big")
        item = b""
        if kind in (1, 28):
            addr = socket.inet_aton(TEST4) if kind == 1 else socket.inet_pton(socket.AF_INET6, TEST6)
            item = struct.pack("!HHHIH", 0xc00c, kind, 1, 1, len(addr)) + addr
        reply = data[:2]+struct.pack("!HHHHH", 0x8180, 1, int(bool(item)), 0, 0)+data[12:pos+5]+item
        self.send_response(200)
        self.send_header("Content-Type", "application/dns-message")
        self.send_header("Content-Length", str(len(reply)))
        self.end_headers()
        with contextlib.suppress(OSError):
            self.wfile.write(reply)

    do_GET = do_POST


class Server6(http.server.ThreadingHTTPServer):
    address_family = socket.AF_INET6


@contextlib.contextmanager
def engine(root, cmd, port):
    with (root/"engine.log").open("wb") as log:
        proc = subprocess.Popen(cmd, stdout=log, stderr=log, cwd=root)
        try:
            wait_ready(port, [proc])
            yield
        except Exception:
            print((root/"engine.log").read_text(errors="replace")[-950:])
            raise
        finally:
            proc.terminate()
            proc.wait(timeout=6)


def get(port, host, origin):
    conn = http.client.HTTPConnection(IP, port, timeout=7)
    try:
        conn.request("GET", f"http://{host}:{origin}/probe")
        return conn.getresponse().read() == b"origin"
    except (OSError, http.client.HTTPException):
        return False
    finally:
        conn.close()


def cases():
    # Fail entire address families and recover them without restarting the engine.
    primary = {"cloudflare", "cloudflare6"}
    four, six = {"cloudflare", "google"}, {"cloudflare6", "google6"}
    yield "all", set(), set(), primary
    yield "only6", four, set(), {"cloudflare6"}
    yield "only4", six, set(), {"cloudflare"}
    yield "primary503", primary, set(), {"google", "google6"}
    yield "timeout", set(), primary, {"google", "google6"}
    yield "secondary6", primary | four, set(), {"google6"}
    yield "secondary4", primary | six, set(), {"google"}
    yield "dead", four | six, set(), set()
    yield "restored", set(), set(), primary


def sing_box(root, state, ports, origin, family):
    cfg, _ = p.server_and_clients({"host": IP, "ports": p.PORTS, "nodes": ["ss"], "egress": family},
                                  {"ss": p.random_key(), "pw": {}, "uuid": {}}, "", "")
    for s in cfg["dns"]["servers"]:
        v6 = ":" in s["server"]
        s.update(server=V6 if v6 else IP, server_port=ports[s["tag"].rstrip("6") + ("6" if v6 else "")],
                 tls={"enabled": True, "certificate_path": str(root/"root.pem")})
    port = pick(set())
    cfg["inbounds"] = [{"type": "http", "listen": IP, "listen_port": port}]
    cfg["route"]["rules"].extend([{"ip_cidr": [TEST4+"/32", TEST6+"/128", "::ffff:"+TEST4+"/128"],
                                   "action": "route", "outbound": "direct", "override_address": IP},
                                  {"action": "reject"}])
    (root/"dns.json").write_text(json.dumps(cfg))
    with engine(root, [SB, "run", "-c", "dns.json"], port):
        if family == "dual":
            for case, down, stalled, expected in cases():
                state.update(down=down, stalled=stalled, seen=set())
                start = time.monotonic()
                ok = get(port, ("dead" if case == "restored" else case)+".example", origin)
                duration = time.monotonic()-start
                print("sing-box", case, ok, round(duration, 2), sorted(state["seen"]), flush=True)
                assert ok == bool(expected) and (not ok or state["seen"] & expected)
                assert duration < 4.8
        else:
            state.update(down=set(), stalled=set(), seen=set())
            assert get(port, "strict.example", origin)
            assert state["seen"] and all(t.endswith("6") == (family == "ipv6") for t in state["seen"])
        for host, ok in [(TEST4, family != "ipv6"), ("["+TEST6+"]", family != "ipv4"),
                         ("[::ffff:"+TEST4+"]", family != "ipv6"), (IP, False)]:
            assert get(port, host, origin) == ok, (host, family)
        print("sing-box", family, "domain and literal filtering OK")


def mihomo(root, state, ports):
    port = pick(set())
    dns = p.split_dns()
    dns_port = pick({port}, "tcp udp")
    local = []
    for value in dns["nameserver"]:
        host = value.split("/")[2].strip("[]")
        name = next(s["tag"] for s in p.server_dns("dual")["servers"] if s["server"] == host)
        addr = "[::1]" if ":" in host else IP
        local.append(f"https://{addr}:{ports[name]}/dns-query#OneVPN")
    dns.update(listen=f"{IP}:{dns_port}", nameserver=local)
    dns["fake-ip-filter"].append("+.example")
    del dns["nameserver-policy"]
    cfg = {"mixed-port": port, "dns": dns, "proxy-groups": [{"type": "select", "name": "OneVPN",
            "proxies": ["DIRECT"]}], "rules": ["MATCH,REJECT"], "tls": {"custom-certifactes": [(root/"root.pem").read_text()]}}
    (root/"dns.yaml").write_text(p.yaml_text(cfg))
    with engine(root, [M, "-d", str(root), "-f", "dns.yaml"], port):
        for case, down, stalled, expected in cases():
            state.update(down=down, stalled=stalled, seen=set())
            try:
                query_a(dns_port, case+".example", TEST4)
                ok = True
            except (socket.timeout, AssertionError):
                ok = False
            print("Mihomo", case, ok, sorted(state["seen"]), flush=True)
            assert ok == bool(expected) and state["seen"]


def main(root, stack):
    test_certificates(root, IP)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(root/"cert.pem", root/"key.pem")
    state = {"snapshots": {}}

    def start(tag, addr):
        cls = Server6 if addr == V6 else http.server.ThreadingHTTPServer
        s = cls((addr, 0), Handler if tag == "origin" else DoH)
        s.tag, s.label, s.state = tag, tag, state
        if tag != "origin":
            s.socket = ctx.wrap_socket(s.socket, server_side=True)
        threading.Thread(target=s.serve_forever, daemon=True).start()
        stack.callback(s.server_close)
        stack.callback(s.shutdown)
        return s.server_port

    origin = start("origin", IP)
    ports = {tag: start(tag, V6 if tag.endswith("6") else IP) for tag in
             ("cloudflare", "cloudflare6", "google", "google6")}
    for family in ("dual", "ipv4", "ipv6"):
        sing_box(root, state, ports, origin, family)
    mihomo(root, state, ports)


if __name__ == "__main__":
    if {n for _, n in socket.if_nameindex()} != {"lo"}:
        raise SystemExit("Requires an isolated network namespace with only lo")
    with tempfile.TemporaryDirectory() as path, contextlib.ExitStack() as stack:
        main(Path(path).resolve(), stack)
