"""Observe system/DIRECT/proxied DNS and origin peers inside a disposable QEMU guest.

Run with unshare --net --mount --propagation private. No external DNS or routes.
The parent namespace represents the VPS and DNS/origin servers, a child is the client.
"""
import argparse
import base64
import contextlib
import http.server
import ipaddress
import json
import os
from pathlib import Path
import socket
import socketserver
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse

from address_engine import HTTP6, launch
from smoke import IP, M, OPENSSL, SB, p, pick, test_certificates


CLIENT = "198.51.100.2"
CLIENT6 = "2001:db8:aa::2"
GATE = "198.51.100.1"
SYSTEM = "198.51.100.53"
FIXED = "198.51.100.54"
NAMED = "198.51.100.55"
REMOTE = "198.51.100.56"
LEGACY = "198.51.100.57"
NODE = "198.51.100.70"
DNS6 = "2001:db8:bb::11"
ORIGIN = {1: "192.0.2.10", 28: "2001:db8:bb::10"}
ENDPOINT = "bootstrap.fixture.example"
PROXY = "node.fixture.example"


def run(*args):
    return subprocess.check_output(args, timeout=10, text=True).strip()


@contextlib.contextmanager
def private_link(root):
    resolv = Path("/run/systemd/resolve/resolv.conf")
    resolv.write_text(f"nameserver {SYSTEM}\noptions timeout:1 attempts:1\n")
    assert Path("/etc/resolv.conf").samefile(resolv)
    try:
        with subprocess.Popen(["unshare", "--net", "--", "sleep", "180"]) as child:
            try:
                for _ in range(100):
                    if not os.path.samefile("/proc/self/ns/net", f"/proc/{child.pid}/ns/net"):
                        break
                    time.sleep(.02)
                else:
                    raise TimeoutError("network namespace")
                ns = ["nsenter", "-t", str(child.pid), "-n", "--"]
                run("ip", "link", "add", "lab0", "type", "veth", "peer", "name", "client0",
                    "netns", str(child.pid))
                for dev in ("lo", "client0"):
                    run(*ns, "ip", "link", "set", dev, "up")
                run("ip", "link", "set", "lab0", "up")
                run("ip", "addr", "add", GATE + "/24", "dev", "lab0")
                run("ip", "addr", "add", "2001:db8:aa::1/64", "dev", "lab0", "nodad")
                for addr in (SYSTEM, FIXED, NAMED, REMOTE, LEGACY, NODE, ORIGIN[1]):
                    run("ip", "addr", "add", addr + "/32", "dev", "lab0")
                for address in (ORIGIN[28], DNS6):
                    run("ip", "addr", "add", address + "/128", "dev", "lab0", "nodad")
                run(*ns, "ip", "addr", "add", CLIENT + "/24", "dev", "client0")
                run(*ns, "ip", "addr", "add", CLIENT6 + "/64", "dev", "client0", "nodad")
                run(*ns, "ip", "route", "add", "default", "via", GATE)
                run(*ns, "ip", "-6", "route", "add", "default", "via", "2001:db8:aa::1")
                yield ns
            finally:
                if "lab0" in dict(socket.if_nameindex()).values():
                    run("ip", "link", "del", "lab0")
                child.terminate()
                child.wait(timeout=5)
    finally:
        print("Resolver changed", not Path("/etc/resolv.conf").read_text().startswith(f"nameserver {SYSTEM}"))


def answer(server, peer, data):
    labels = []
    i = 12
    while data[i]:
        labels.append(data[i+1:i+data[i]+1].decode("ascii").lower())
        i += data[i]+1
    name = ".".join(labels)
    kind = int.from_bytes(data[i+1:i+3], "big")
    server.events.append((server.tag, peer, name, kind))
    # A wrong path is still observable even if the resolver receives no reply.
    addr = None
    if name == ENDPOINT and server.tag in ("system", "legacy"):
        addr = NAMED if kind == 1 else None
    elif name == PROXY and server.tag in ("fixed", "named"):
        addr = NODE if kind == 1 else None
    elif name == "printer.lan" and server.tag == "system":
        addr = GATE if kind == 1 else None
    elif name == "home.cn" and server.tag in ("fixed", "named"):
        addr = GATE if kind == 1 else None
    elif name.endswith(".remote.example") and server.tag in ("remote", "vps"):
        if name != "fail.remote.example" and (name != "only6.remote.example" or kind == 28):
            # Keep the AAAA answer separate from the literal to avoid reverse mapping.
            addr = DNS6 if kind == 28 else ORIGIN.get(kind)
    rr = b""
    if addr:
        raw = ipaddress.ip_address(addr).packed
        rr = struct.pack("!HHHIH", 0xc00c, kind, 1, 5, len(raw)) + raw
    return data[:2] + struct.pack("!HHHHH", 0x8180, 1, int(bool(rr)), 0, 0) + data[12:i+5] + rr


class UDP(socketserver.BaseRequestHandler):
    def handle(self):
        data, sock = self.request
        sock.sendto(answer(self.server, self.client_address[0], data), self.client_address)


class Web(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def handle(self):
        with contextlib.suppress(ssl.SSLEOFError, ConnectionError):
            super().handle()

    def do_GET(self):
        peer = self.client_address[0]
        if self.server.tag.startswith("origin"):
            self.server.events.append((self.server.tag, peer, self.path, 0))
            body, mime = self.server.tag.encode(), "text/plain"
        else:
            if self.command == "POST":
                query = self.rfile.read(int(self.headers["Content-Length"]))
            else:
                values = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
                query = base64.urlsafe_b64decode(values["dns"][0]+"===")
            body = answer(self.server, peer, query)
            mime = "application/dns-message"
        self.send_response(200)
        self.send_header("Content-Type", mime)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_POST = do_GET


def setup(root, stack, events):
    test_certificates(root, IP)
    alt = ",".join(["DNS:" + ENDPOINT] + ["IP:" + a for a in (FIXED, LEGACY, REMOTE)])
    (root / "leaf.ext").write_text("basicConstraints=critical,CA:FALSE\nextendedKeyUsage=serverAuth\n"
                                   f"subjectAltName={alt}\n")
    subprocess.run([OPENSSL, "x509", "-req", "-in", "leaf.csr", "-CA", "root.pem", "-CAkey", "root.key",
                    "-set_serial", "7", "-days", "1", "-extfile", "leaf.ext", "-out", "cert.pem"],
                   cwd=root, check=True, stderr=subprocess.PIPE)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(root / "cert.pem", root / "key.pem")

    def start(tag, addr, port, cls=http.server.ThreadingHTTPServer):
        udp = cls is socketserver.UDPServer
        server = cls((addr, port), UDP if udp else Web)
        server.tag, server.events = tag, events
        if not udp and not tag.startswith("origin"):
            server.socket = ctx.wrap_socket(server.socket, server_side=True)
        threading.Thread(target=server.serve_forever, args=(.02,), daemon=True).start()
        stack.callback(server.server_close)
        stack.callback(server.shutdown)

    start("system", SYSTEM, 53, socketserver.UDPServer)
    start("vps", IP, 5353, socketserver.UDPServer)
    for tag, addr in (("named", NAMED), ("fixed", FIXED), ("legacy", LEGACY), ("remote", REMOTE)):
        start(tag, addr, 443)
    start("origin4", ORIGIN[1], 8080)
    start("origin6", ORIGIN[28], 8080, HTTP6)
    start("origin6", DNS6, 8080, HTTP6)



def configure(root, mode, tun, override):
    port = pick(set(), "tcp udp")
    settings = dict(host=PROXY, nodes=["ss"], ports=dict(p.PORTS, ss=port), egress="ipv4",
                    client_ipv6=mode, ads=False, health_check="off")
    cfg, proxies = p.server_and_clients(settings, {"ss": p.random_key(), "pw": {}, "uuid": {}}, "", "")
    for server in cfg["dns"]["servers"]:
        server.update(type="udp", server=IP, server_port=5353)
    (root / "server.json").write_text(json.dumps(cfg))
    doc = p.profile(list(proxies.values()), "ipv4", "off", policy=settings)
    doc["rules"] = [rule for rule in doc["rules"] if rule.startswith(("DOMAIN-SUFFIX,", "IP-CIDR", "MATCH,"))]
    del doc["rule-providers"]
    dns = doc["dns"]
    assert dns["proxy-server-nameserver"] == dns["nameserver-policy"]["+.cn"] == p.CN_DOH
    assert dns["nameserver-policy"]["+.lan"] == ["system"]
    assert all(item.endswith("#OneVPN") for item in dns["nameserver"])
    direct = [f"https://{address}/dns-query#DIRECT" for address in (FIXED, ENDPOINT)]
    dns["proxy-server-nameserver"] = direct
    dns["nameserver-policy"] = {"+.cn": direct, "+.lan": ["system"]}
    dns["nameserver"] = [f"https://{REMOTE}/dns-query#OneVPN"]
    if mode == "legacy":
        assert len(dns["default-nameserver"]) == 2 and "system" not in dns["default-nameserver"]
        dns["default-nameserver"] = [f"https://{LEGACY}/dns-query"]
    else:
        assert dns["default-nameserver"] == ["system"]
    # Exercise upstream DNS rather than simply returning a synthetic IP.
    dns["fake-ip-filter"] += ["+.cn", "+.remote.example"]
    dns["listen"] = f"{IP}:1053"
    doc["mixed-port"] = 7890
    doc["tls"] = {"custom-certifactes": [(root / "root.pem").read_text()]}
    if tun:
        doc["tun"] = {"enable": True, "device": "labtun0", "stack": "gvisor", "auto-route": True,
                      "strict-route": True, "auto-detect-interface": True, "dns-hijack": ["any:53", "tcp://any:53"]}
        if doc["ipv6"]:
            doc["tun"]["inet6-address"] = ["fdfe:dcba:9876::1/126"]
    if override:
        assert tun and mode != "legacy"
        active = override["ipv6"]
        assert override == dict(ipv6=active, dns_ipv6=active, strict=True,
                                pool=p.FAKE6 if active else None, tun=["fdfe:dcba:9876::1/126"] if active else [])
        doc["ipv6"] = active
        dns["ipv6"] = override["dns_ipv6"]
        dns.pop("fake-ip-range6", None)
        doc["tun"].pop("inet6-address", None)
        if active:
            dns["fake-ip-range6"] = override["pool"]
            doc["tun"]["inet6-address"] = override["tun"]
    (root / "client.yaml").write_text(p.yaml_text(doc))
    return port, doc["ipv6"]


CLIENT_QUERY = r"""
import http.client, ipaddress, socket, struct, sys
port, name, kind = int(sys.argv[1]), sys.argv[2], int(sys.argv[3])
if port > 0:
    labels = b"".join(bytes([len(x)]) + x.encode() for x in name.split(".")) + b"\0"
    query = struct.pack("!HHHHHH", 321, 0x100, 1, 0, 0, 0) + labels + struct.pack("!HH", kind, 1)
    with socket.socket(type=socket.SOCK_DGRAM) as sock:
        sock.settimeout(7)
        sock.sendto(query, ("127.0.0.1" if port == 1053 else "192.0.2.99", port))
        data = sock.recv(4096)
    assert data[:2] == query[:2] and not data[3] & 15, (name, data[:12])
    print(ipaddress.ip_address(data[-(4 if kind == 1 else 16):]) if data[6:8] == b"\0\1" else "-")
else:
    try:
        connection = http.client.HTTPConnection("127.0.0.1" if not port else name, 7890 if not port else 8080, timeout=5)
        connection.request("GET", f"http://{name}:8080/fixture" if not port else "/tun")
        response = connection.getresponse()
        print(response.read().decode() if response.status == 200 else "-")
    except (http.client.HTTPException, OSError):
        print("-")
"""



@contextlib.contextmanager
def client(root, ns, concord):
    cmd = [os.environ["CONCORD"], "run"] if concord else [M]
    with (root / "client.log").open("wb") as log:
        proc = subprocess.Popen([*ns, *cmd, "-d", str(root), "-f", "client.yaml"], cwd=root, stdout=log, stderr=log)
        try:
            for _ in range(100):
                if proc.poll() is not None:
                    raise RuntimeError("client exited")
                if run(*ns, "ss", "-Hltn", "sport = :7890"):
                    break
                time.sleep(.05)
            else:
                raise TimeoutError("client listener")
            time.sleep(.5)
            yield
        except Exception:
            print((root / "client.log").read_text(errors="replace")[-1200:], flush=True)
            raise
        finally:
            if proc.poll() is None:
                proc.terminate()
                proc.wait(timeout=8)


def trial(root, mode, tun, concord, family="raw", override=None):
    layer = "tun" if tun else "mixed"
    print("Testing", mode, layer, "concord" if concord else "mihomo", family, flush=True)
    events = []
    with private_link(root) as ns, contextlib.ExitStack() as stack:
        setup(root, stack, events)
        # Prove both traps are reachable from the client before enabling any routes.
        def address(ip):
            return run(*ns, sys.executable, "-B", "-c", CLIENT_QUERY, "-1", ip, "0")

        assert address(ORIGIN[1]) == "origin4" and address(ORIGIN[28]) == "origin6"
        assert [ev[:2] for ev in events] == [("origin4", CLIENT), ("origin6", CLIENT6)]
        events.clear()
        port, active = configure(root, mode, tun, override)
        if override:
            assert active == (family == "limited-dual")
        with launch(root, [SB, "run", "-c", "server.json"], port), client(root, ns, concord):
            def query(name, kind=1, web=False):
                return run(*ns, sys.executable, "-B", "-c", CLIENT_QUERY, "0" if web else "53" if tun else "1053",
                           name, str(kind))
            try:
                if tun:
                    state = json.loads(run(*ns, "ip", "-j", "addr", "show", "dev", "labtun0"))
                    addresses = [a["local"] for a in state[0]["addr_info"] if a["scope"] == "global"]
                    print("TUN", *addresses)
                    assert ("fdfe:dcba:9876::1" in addresses) == active
                    assert " dev labtun0 " in run(*ns, "ip", "route", "get", "192.0.2.99")
                assert query("printer.lan") == GATE
                assert query("home.cn") == GATE
                assert query("a.remote.example") == ORIGIN[1]
                aaaa = query("aa.remote.example", 28)
                print("AAAA", aaaa)
                assert aaaa == (DNS6 if active else "-")
                assert query("web.remote.example", web=True) == "origin4"
                assert query("only6.remote.example", web=True) == "-"
                assert query("fail.remote.example", web=True) == "-"
                if tun:
                    assert address(ORIGIN[1]) == "origin4"
                    assert address(ORIGIN[28]) == "-"
                assert query("[" + ORIGIN[28] + "]", web=True) == "-"
            finally:
                for row in events[:75]:
                    print("DNS", *row, flush=True)
            assert len(events) < 80, "unexpected query amplification"
            assert all(tag in ("remote", "vps") for tag, _, name, _ in events if name.endswith(".remote.example"))
            assert all(peer == REMOTE for tag, peer, _, _ in events if tag == "remote")
            assert all(peer == ORIGIN[1] for tag, peer, _, _ in events if tag == "origin4")
            assert not any(tag == "origin6" for tag, *_ in events)
            assert [path for tag, _, path, _ in events if tag == "origin4"] == (
                ["/fixture", "/tun"] if tun else ["/fixture"])
            vps = {name for tag, _, name, qt in events if tag == "vps" and qt == 1}
            assert {"web.remote.example", "only6.remote.example", "fail.remote.example"} <= vps
            assert not any(tag == "vps" and qt == 28 for tag, _, _, qt in events)
            assert any(tag == "remote" and qt == 28 for tag, _, _, qt in events) == active
            assert any(tag == "remote" and name == "a.remote.example" for tag, _, name, _ in events)
            assert {tag for tag, _, name, _ in events if name == ENDPOINT} == (
                {"legacy"} if mode == "legacy" else {"system"})
            assert {tag for tag, _, name, _ in events if name == "printer.lan"} == {"system"}
            for name in (PROXY, "home.cn"):
                assert set() < {tag for tag, _, host, _ in events if host == name} <= {"fixed", "named"}
            assert not any(tag == "system" and name not in (ENDPOINT, "printer.lan") for tag, _, name, _ in events)
            print("PASS", mode, layer, family, len(events), flush=True)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--disposable-qemu", action="store_true")
    cli.add_argument("--concord", action="store_true")
    cli.add_argument("--family", type=Path, help="also test OneClash 1.8.2 policies.family.json")
    args = cli.parse_args()
    if (not __debug__ or not args.disposable_qemu or sys.platform != "linux" or os.geteuid() or os.uname().nodename != "onevpn-lab"
            or "QEMU" not in Path("/sys/class/dmi/id/sys_vendor").read_text() or os.environ.get("GITHUB_ACTIONS")
            or not Path("/root/lab.crt").is_file() or {n for _, n in socket.if_nameindex()} != {"lo"}
            or any(os.path.samefile("/proc/self/ns/" + k, "/proc/1/ns/" + k) for k in ("net", "mnt"))
            or run("findmnt", "-n", "-o", "PROPAGATION", "-T", "/etc/resolv.conf") != "private"):
        raise SystemExit("requires a disposable QEMU guest with new private mount and network namespaces")
    if Path("/etc/resolv.conf").resolve() != Path("/run/systemd/resolve/resolv.conf"):
        raise SystemExit("requires disposable Debian 12 lab resolver layout")
    run("mount", "-t", "tmpfs", "tmpfs", "/run")
    Path("/run/systemd/resolve").mkdir(parents=True)
    for enable_tun in (False, True):
        for policy in ("auto", "dual", "ipv4", "legacy"):
            with tempfile.TemporaryDirectory() as location:
                trial(Path(location), policy, enable_tun, args.concord)
    if args.family:
        controls = json.loads(args.family.read_bytes())
        assert len(controls) == 27
        for choice in ("limited-auto", "limited-dual", "forced-v4"):
            for policy in ("auto", "dual", "ipv4"):
                with tempfile.TemporaryDirectory() as location:
                    trial(Path(location), policy, True, args.concord, choice, controls[f"ipv4/{policy}/{choice}"])
