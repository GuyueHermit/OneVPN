"""O01. Synthetic DNS and real split requests, in a fresh Linux network namespace (lo only)."""
import argparse
import contextlib
import http.client
import http.server
import ipaddress
import json
import os
from pathlib import Path
import socket
import socketserver
import struct
import subprocess
import sys
import tempfile
import threading
import time

from smoke import IP, M, SB, pick, wait_ready, p

V6 = "::1"
PUBLIC = {1: "192.0.2.2", 28: "2001:db8::2"}
LOCAL = {1: IP, 28: V6}
TYPES = {"ipv4": {1}, "ipv6": {28}, "dual": {1, 28}}


class DNS(socketserver.BaseRequestHandler):
    def handle(self):
        data, sock = self.request
        i, labels = 12, []
        while data[i]:
            labels.append(data[i+1:i+1+data[i]].decode().lower())
            i += data[i]+1
        qtype = int.from_bytes(data[i+1:i+3], "big")
        name = ".".join(labels)
        self.server.queries.append((name, qtype))
        allowed = {"a": {1}, "aaaa": {28}, "both": {1, 28}, "node": self.server.link}.get(labels[0], set())
        if self.server.addresses == LOCAL:
            allowed = allowed & self.server.link
        rr = b""
        if qtype in allowed:
            addr = ipaddress.ip_address(self.server.addresses[qtype]).packed
            rr = struct.pack("!HHHIH", 0xc00c, qtype, 1, 5, len(addr)) + addr
        sock.sendto(data[:2] + struct.pack("!HHHHH", 0x8180, 1, int(bool(rr)), 0, 0) + data[12:i+5]+rr,
                    self.client_address)


class DNS6(socketserver.UDPServer):
    address_family = socket.AF_INET6


class HTTP6(http.server.ThreadingHTTPServer):
    address_family = socket.AF_INET6


class Origin(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Length", str(len(self.server.result)))
        self.end_headers()
        self.wfile.write(self.server.result)

    def log_message(self, *args):
        pass


def listen(stack, cls, handler, port=0, **fields):
    addr = V6 if cls.address_family == socket.AF_INET6 else IP
    server = cls((addr, port), handler)
    vars(server).update(fields)
    threading.Thread(target=server.serve_forever, args=(.02,), daemon=True).start()
    stack.callback(server.server_close)
    stack.callback(server.shutdown)
    return server.server_address[1]


@contextlib.contextmanager
def launch(root, command, port):
    with (root / "engine.log").open("wb") as log:
        proc = subprocess.Popen(command, cwd=root, stdout=log, stderr=log)
        try:
            wait_ready(port, [proc])
            yield
        finally:
            if proc.poll() is not None:
                raise RuntimeError("engine did not stay up")
            proc.terminate()
            proc.wait(timeout=6)


def get(mixed, host, port):
    conn = http.client.HTTPConnection(IP, mixed, timeout=5)
    try:
        conn.request("GET", f"http://{host}:{port}/")
        reply = conn.getresponse()
        if reply.status == 200:
            return reply.read()
    except (http.client.HTTPException, OSError):
        pass
    finally:
        conn.close()
    return None


def query6(port, host):
    labels = b"".join(bytes([len(x)]) + x.encode() for x in host.split(".")) + b"\0"
    packet = struct.pack("!HHHHHH", 321, 0x100, 1, 0, 0, 0) + labels + struct.pack("!HH", 28, 1)
    with socket.socket(type=socket.SOCK_DGRAM) as sock:
        sock.settimeout(5)
        sock.sendto(packet, (IP, port))
        answer = sock.recv(4096)
    assert answer[:2] == packet[:2] and answer[3] & 15 == 0
    return ipaddress.IPv6Address(answer[-16:]) if answer[6:8] == b"\0\1" else None


def connect_address(address, port):
    if not address:
        return None
    conn = http.client.HTTPConnection(str(address), port, timeout=3)
    try:
        conn.request("GET", "/")
        reply = conn.getresponse()
        return reply.read() if reply.status == 200 else None
    except (http.client.HTTPException, OSError):
        return None
    finally:
        conn.close()


def trial(root, stack, concord, egress, local, client, policies=None, *, tun=False, local_mode=False):
    used = set()
    requested = client
    target = pick(used)
    # The network fixture only offers the addresses on this link. The harness
    # itself uses a private IPv4 control connection regardless of the test case.
    for kind in TYPES[local]:
        listen(stack, HTTP6 if kind == 28 else http.server.ThreadingHTTPServer, Origin, target,
               result=b"local6" if kind == 28 else b"local4")
    local_queries, proxy_queries = [], []
    bootstrap = listen(stack, DNS6 if local == "ipv6" else socketserver.UDPServer, DNS, link=TYPES[local],
                       addresses=LOCAL, queries=local_queries)
    nodeport = pick(used, "tcp udp")
    cfg = dict(host="node.example", nodes=["ss"], ports=dict(p.PORTS, ss=nodeport), client_ipv6=client,
               egress=egress, ads=False, health_check="off")
    config, proxies = p.server_and_clients(cfg, {"ss": p.random_key(), "pw": {}, "uuid": {}}, "", "")
    for server in config["dns"]["servers"]:
        v6 = ":" in server["server"]
        port = listen(stack, DNS6 if v6 else socketserver.UDPServer, DNS, link=TYPES[egress],
                      addresses=PUBLIC, queries=proxy_queries)
        server.update(type="udp", server=V6 if v6 else IP, server_port=port)
    for kind, ip in PUBLIC.items():
        port = listen(stack, http.server.ThreadingHTTPServer, Origin, result=b"vps6" if kind == 28 else b"vps4")
        config["route"]["rules"].append(dict(ip_cidr=[ip + ("/128" if kind == 28 else "/32")], action="route",
                                              outbound="direct", override_address=IP, override_port=port))
    config["route"]["rules"].append({"action": "reject"})
    (root / "server.json").write_text(json.dumps(config))
    doc = p.profile(list(proxies.values()), egress, "off", policy=cfg)
    if client == "legacy":
        client = "auto" if doc["ipv6"] else "ipv4"
    if policies is not None:
        # Import only validated, non-identifying resolver flags from the renderer.
        values = policies[f"{egress}/{client}/{local}"]
        on = local == "ipv6" or local == "dual" and client != "ipv4"
        pool = on and (not local_mode or client == "dual")
        assert values == dict(ipv6=on, dns_ipv6=on, pool=pool, bootstrap=["system"])
        doc["ipv6"] = values["ipv6"]
        doc["dns"].update(ipv6=values["dns_ipv6"], **{"default-nameserver": values["bootstrap"]})
        doc["dns"].pop("fake-ip-range6", None)
        if values["pool"]:
            doc["dns"]["fake-ip-range6"] = p.FAKE6
        client = "dual" if pool else ("auto" if on else "ipv4")
    # Replace only the external endpoints and rule providers. Use the generated
    # LAN, domestic, final rules and the actual generated Shadowsocks client.
    doc["rules"] = [r for r in doc["rules"] if r.startswith(("DOMAIN-SUFFIX,", "IP-CIDR", "MATCH,"))]
    del doc["rule-providers"]
    mixed, dns = pick(used), pick(used, "tcp udp")
    direct = f"udp://[::1]:{bootstrap}" if local == "ipv6" else f"udp://{IP}:{bootstrap}"
    doc["mixed-port"] = mixed
    doc["dns"].update(listen=f"{IP}:{dns}", nameserver=[direct])
    doc["dns"]["nameserver-policy"] = {k: [direct] for k in ("+.cn", "+.lan")}
    doc["dns"]["proxy-server-nameserver"] = [direct]
    if tun:
        doc["tun"] = {"enable": True, "stack": "gvisor", "device": "labtun0",
                      "auto-route": False, "auto-detect-interface": False,
                      "inet6-address": ["fd00:feab::1/126"]}
    (root / "client.yaml").write_text(p.yaml_text(doc), encoding="utf-8")
    cmd = [os.environ["CONCORD"], "run"] if concord else [M]
    with launch(root, [SB, "run", "-c", "server.json"], nodeport), \
            launch(root, [*cmd, "-d", str(root), "-f", "client.yaml"], mixed):
        with socket.create_connection((IP, mixed), timeout=2) as sock:
            sock.sendall(b"\x05\x01\x00")
            assert sock.recv(2, socket.MSG_WAITALL) == b"\x05\x00"
        time.sleep(.5)  # Listener starts before initial providers. Do not retry application requests.
        for host, kind in (("a.cn", 1), ("aaaa.cn", 28), ("both.lan", None)):
            body = get(mixed, host, target)
            choices = TYPES[local] & ({1} if client == "ipv4" else {1, 28})
            if kind:
                choices &= {kind}
            expected = {b"local4" if k == 1 else b"local6" for k in choices}
            assert body in (expected or {None}), (host, body, expected)
        answer = query6(dns, "aaaa.cn")
        if tun and answer and answer in ipaddress.ip_network(p.FAKE6, strict=False):
            subprocess.run(["ip", "-6", "route", "replace", str(answer)+"/128", "dev", "labtun0"], check=True)
        by_address = (connect_address(answer, target) if tun else get(mixed, "["+str(answer)+"]", target)
                      if answer else None)
        print("RAW", requested, egress, local, "tun" if tun else "mixed", answer, by_address, flush=True)
        if client == "dual":
            # Stock Mihomo checks for a usable v6 source before synthesizing AAAA.
            # A sandbox with lo alone has no such route, Concord still synthesizes.
            if concord or local != "ipv4" and usable:
                assert answer and answer in ipaddress.ip_network(p.FAKE6, strict=False)
            elif answer:
                assert answer in ipaddress.ip_network(p.FAKE6, strict=False)
        else:
            # Raw auto and legacy enable IPv6 on some links but leave the
            # Fake-IP v6 pool unset. Domain forwarding was tested separately.
            assert answer is None, (requested, local, answer)
        if usable:
            if tun:
                assert any(n == "labtun0" for _, n in socket.if_nameindex())
                addresses = json.loads(subprocess.check_output(["ip", "-j", "addr", "show", "dev", "labtun0"]))
                observed = sorted(f"{a['local']}/{a['prefixlen']}" for a in addresses[0]["addr_info"]
                                  if a["scope"] == "global")
                print("TUN", egress, local, requested, *observed, flush=True)
                assert observed
            expected = b"local6" if local != "ipv4" and client == "dual" else None
            assert by_address == expected, (requested, local, answer, by_address)
        if local != "ipv6":
            assert get(mixed, IP, target) == b"local4"
        if local != "ipv4" and client != "ipv4":
            assert get(mixed, "[::1]", target) == b"local6"
        # A raw IPv4-only client cannot bootstrap an AAAA-only node. OneClash's
        # explicit v6-only override is verified separately in its renderer.
        reachable = client != "ipv4" or local != "ipv6"
        for host, kind in (("a.remote.example", 1), ("aaaa.remote.example", 28), ("both.remote.example", None),
                           (PUBLIC[1], 1), ("[" + PUBLIC[28] + "]", 28)):
            body = get(mixed, host, target)
            wanted = TYPES[egress] & ({kind} if kind else {1, 28})
            if not reachable:
                wanted = set()
            expected = {b"vps4" if k == 1 else b"vps6" for k in wanted}
            assert body in (expected or {None}), (host, body, expected)
        assert not any(".remote.example" in name for name, _ in local_queries)
        if reachable:
            assert any(q[0] == "node.example" for q in local_queries)
            assert any(".remote.example" in name for name, _ in proxy_queries)
        print("DNS", egress, local, requested, "local", len(local_queries), "VPS", len(proxy_queries),
              "remote names on local resolver", sum(".remote.example" in name for name, _ in local_queries),
              flush=True)
    print("PASS", egress, local, requested, "effective", client, flush=True)


@contextlib.contextmanager
def link(network, enabled):
    if not enabled:
        yield
        return
    def ip(*args):
        subprocess.run(["ip", *args], timeout=5, check=True)
    ip("link", "add", "client0", "type", "dummy")
    try:
        ip("link", "set", "client0", "up")
        if network != "ipv6":
            ip("addr", "add", "192.0.2.5/32", "dev", "client0")
            ip("route", "add", "default", "dev", "client0")
        if network != "ipv4":
            ip("-6", "addr", "add", "2001:db8:abcd::1/64", "dev", "client0", "nodad")
            ip("-6", "route", "add", "default", "dev", "client0")
        yield
    finally:
        ip("link", "del", "client0")


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--concord", action="store_true")
    cli.add_argument("--tun", action="store_true")
    source = cli.add_mutually_exclusive_group()
    source.add_argument("--policies", type=Path, help="anonymous TUN output of interop_client.py matrix")
    source.add_argument("--local-policies", type=Path, help="local proxy policies from the same renderer run")
    cli.add_argument("--disposable-qemu", action="store_true")
    args = cli.parse_args()
    if args.tun and args.local_policies:
        cli.error("select a TUN policy file for TUN")
    policy_file = args.policies or args.local_policies
    policies = json.loads(policy_file.read_bytes()) if policy_file else None
    if policy_file and (not isinstance(policies, dict) or len(policies) != 27):
        cli.error("expected the complete anonymous OneClash matrix")
    if {n for _, n in socket.if_nameindex()} != {"lo"}:
        raise SystemExit("address_engine requires a loopback-only namespace")
    usable = args.disposable_qemu
    if usable and (sys.platform != "linux" or os.geteuid() or os.uname().nodename != "onevpn-lab"
                   or "QEMU" not in Path("/sys/class/dmi/id/sys_vendor").read_text()
                   or not Path("/root/lab.crt").is_file() or os.environ.get("GITHUB_ACTIONS")
                   or os.path.samefile("/proc/self/ns/net", "/proc/1/ns/net")):
        raise SystemExit("requires an isolated QEMU guest namespace")
    if args.tun and not usable:
        raise SystemExit("TUN requires a disposable guest namespace")
    print("Network simulation", "dummy default routes" if usable else "loopback DNS answers only")
    for vps in ("ipv4", "dual", "ipv6"):
        for path in ("dual", "ipv6", "ipv4"):
            with link(path, usable):
                for choice in (("dual", "auto", "ipv4") if policies else ("dual", "auto", "ipv4", "legacy")):
                    print("Testing", vps, path, choice, flush=True)
                    with tempfile.TemporaryDirectory() as tmp, contextlib.ExitStack() as resources:
                        trial(Path(tmp), resources, args.concord, vps, path, choice, policies,
                              tun=args.tun, local_mode=bool(args.local_policies))
