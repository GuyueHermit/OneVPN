"""Real UDP receiver and rule assertions. No network except a disposable guest's loopback."""
import argparse
from collections import Counter
import contextlib
import http.client
import http.server
import ipaddress
import itertools
import json
import os
from pathlib import Path
import re
import secrets
import socket
import socketserver
import struct
import subprocess
import sys
import tempfile
import time
from urllib.parse import quote

import yaml

from address_engine import IP, M, SB, listen, launch, p, pick

FOREIGN, LOCAL_CN = "192.0.2.11", "192.0.2.99"
HTTPS = p.PROTOCOLS["https"]
# Each row is a distinct new SOCKS association, including after selecting DIRECT.
TARGETS = {
    "unlisted.test": ("Match", "proxy"),
    "ordinary.cn": ("DomainSuffix", "direct"),
    "allow.example.cn": ("DomainSuffix", "proxy"),
    "store.steampowered.com": ("RuleSet", "proxy"),
    "d.steamcontent.com": ("RuleSet", "direct"),
    "www.youtube.com": ("DomainSuffix", "proxy"),
    "listed.test": ("RuleSet", "proxy"),
    "domestic.test": ("RuleSet", "direct"),
    "mainland.test": ("RuleSet", "direct"),
    "ads.test": ("RuleSet", "block"),
    IP: ("IPCIDR", "direct"),
    FOREIGN: ("Match", "proxy"),
}


class DNS(socketserver.BaseRequestHandler):
    def handle(self):
        data, sock = self.request
        i, labels = 12, []
        while data[i]:
            labels.append(data[i+1:i+1+data[i]].decode().lower())
            i += data[i]+1
        name = ".".join(labels)
        qtype = int.from_bytes(data[i+1:i+3], "big")
        self.server.queries.append((name, qtype))
        addr = LOCAL_CN if name in ("www.youtube.com", "listed.test", "mainland.test") else FOREIGN
        rr = struct.pack("!HHHIH", 0xc00c, 1, 1, 2, 4) + socket.inet_aton(addr) if qtype == 1 else b""
        sock.sendto(data[:2]+struct.pack("!HHHHH", 0x8180, 1, int(bool(rr)), 0, 0)+data[12:i+5]+rr,
                    self.client_address)


class Sink(socketserver.BaseRequestHandler):
    def handle(self):
        data, sock = self.request
        self.server.seen.append((data, self.server.path))
        sock.sendto(b"echo-" + data, self.client_address)


class AllTargets(socketserver.UDPServer):
    def server_bind(self):
        self.server_address = ("0.0.0.0", self.server_address[1])
        super().server_bind()


class Health(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(204)
        self.end_headers()

    do_HEAD = do_GET

    def log_message(self, *args):
        pass


def exact(stream, size):
    # settimeout uses a non-blocking socket. Winsock rejects MSG_WAITALL there.
    result = bytearray()
    while len(result) < size:
        chunk = stream.recv(size-len(result))
        if not chunk:
            raise EOFError("incomplete SOCKS response")
        result.extend(chunk)
    return bytes(result)


def send(stack, mixed, host, port, tag, used):
    tcp = stack.enter_context(socket.create_connection((IP, mixed), timeout=4))
    # Closing the SOCKS TCP socket does not necessarily evict the core's UDP
    # association. Never let an ephemeral source port select an earlier flow.
    for _ in range(100):
        udp = stack.enter_context(socket.socket(type=socket.SOCK_DGRAM))
        udp.bind((IP, 0))
        if udp.getsockname()[1] not in used:
            used.add(udp.getsockname()[1])
            break
    else:
        raise RuntimeError("UDP port pool exhausted")
    tcp.sendall(b"\x05\x01\x00")
    assert exact(tcp, 2) == b"\x05\x00"
    tcp.sendall(b"\x05\x03\x00\x01" + socket.inet_aton(IP) + struct.pack("!H", udp.getsockname()[1]))
    response = exact(tcp, 10)
    assert response[:4] == b"\x05\x00\x00\x01"
    via = int.from_bytes(response[8:], "big")
    try:
        addr = b"\x01" + ipaddress.ip_address(host).packed
    except ValueError:
        addr = bytes((3, len(host))) + host.encode()
    udp.sendto(b"\x00\x00\x00" + addr + struct.pack("!H", port) + tag, (IP, via))
    return udp.getsockname()[1]


def control(doc, group="OneVPN", select=None):
    api = int(doc["external-controller"].split(":")[1])
    conn = http.client.HTTPConnection(IP, api, timeout=3)
    try:
        url = "/proxies/" + quote(group)
        conn.request("PUT" if select else "GET", url, json.dumps({"name": select}) if select else None,
                     {"Authorization": "Bearer " + doc["secret"], "Content-Type": "application/json"})
        response = conn.getresponse()
        assert response.status == (204 if select else 200), response.status
        if not select:
            return json.load(response)
    finally:
        conn.close()


def setup(doc, used, dns, health):
    providers = doc["rule-providers"]
    for key, value in ((p.WEB, "listed.test"), (p.AD_RULESET, "ads.test"), (p.CN_SITE, "domestic.test"),
                       (p.CN_IP, LOCAL_CN+"/32")):
        providers[key] = {"type": "inline", "behavior": providers[key]["behavior"], "payload": [value]}
    upstream = [f"udp://{IP}:{dns}"]
    doc["dns"].update(nameserver=upstream, **{"nameserver-policy": {"+.cn": upstream},
                                            "proxy-server-nameserver": upstream})
    for group in doc["proxy-groups"][1:]:
        group["url"] = f"http://{FOREIGN}:{health}/generate_204"
    doc.update({"mixed-port": pick(used, "tcp udp"), "external-controller": IP + ":" + str(pick(used)),
                "log-level": "info", "secret": secrets.token_hex(16), "profile": {"store-selected": True}})


def wait_until(condition, seconds=4):
    end = time.monotonic()+seconds
    while time.monotonic() < end:
        if condition():
            return True
        time.sleep(.025)
    return False


def udp_counters():
    keys, values = [line.split()[1:] for line in Path("/proc/net/snmp").read_text().splitlines()
                    if line.startswith("Udp:")]
    return Counter(dict(zip(keys, map(int, values))))


def batch(directory, doc, target, stats, seen, dns, used, interval, *, choice=None, regression=None,
          retained=False):
    if choice and not retained:
        control(doc, select=choice)
    name = control(doc)["now"]
    assert name == (choice or doc["proxy-groups"][0]["proxies"][0]), name
    leaf = control(doc, name)["now"] if name in ("稳定优先", "自动优选") else name
    via = "direct" if leaf == "DIRECT" else "block" if leaf == HTTPS else "proxy"
    if regression:
        cases = {"unlisted.test": ("Match", "direct" if regression == "old" else "block"),
                 "allow.example.cn": ("DomainSuffix", "direct"), "listed.test": ("RuleSet", "direct")}
    else:
        cases = TARGETS
    before = udp_counters()
    start = (directory / "engine.log").stat().st_size
    offset, q = len(seen), len(dns)
    tags = {}
    with contextlib.ExitStack() as stack:
        for host, (rule, path) in cases.items():
            if tags and interval:
                time.sleep(interval)
            tag = secrets.token_bytes(20)
            port = send(stack, doc["mixed-port"], host, target, tag, used)
            tags[tag] = port, host, rule, via if not regression and path == "proxy" else path
        required = sum(row[-1] != "block" for row in tags.values())

        def lines():
            data = (directory / "engine.log").read_bytes()[start:].decode(errors="replace")
            return [s for s in data.splitlines() if f"[UDP] {IP}:" in s and " using " in s]

        wait_until(lambda: len(seen) - offset >= required and len(lines()) >= len(tags), 5)
        time.sleep(.08)
        log = lines()
        received = seen[offset:]
        if len(log) < len(tags) or len(received) < required:
            print("Incomplete UDP batch", directory.name, name, leaf, "restored", retained,
                  "traces", len(log), "/", len(tags), "packets", len(received), "/", required,
                  "kernel UDP delta", dict(udp_counters() - before), file=sys.stderr)
        for tag, (port, host, rule, expected) in tags.items():
            source = re.compile(rf"\[UDP\] {re.escape(IP)}:{port}(?!\d)")
            hits = [s for s in log if source.search(s)]
            got = [path for payload, path in received if payload == tag]
            detail = (port, host, name, leaf, expected, got, hits or [s for s in log if host in s], len(log))
            assert got == ([] if expected == "block" else [expected]), detail
            assert len(hits) == 1, detail
            line, = hits
            assert rule.lower() in line.lower(), detail
            action = line.split(" using ")[1]
            if expected == "block":
                assert "REJECT" in action, detail
            elif expected == "proxy":
                assert "OneVPN" in action and "DIRECT" not in action, detail
            else:
                assert "DIRECT" in action or (leaf == "DIRECT" and "OneVPN" in action), detail
            stats["control" if regression else expected] += 1
            if not regression and cases[host][1] == "proxy" and leaf != "DIRECT":
                assert "direct" not in got
                stats["protected"] += 1
        stats["dns"] += len(dns)-q
        stats["batches"] += 1
        if not choice and not regression:
            found = [n for n, typ in dns[q:] if typ == 1]
            assert {"ordinary.cn", "mainland.test", "unlisted.test"} <= set(found), found
            if leaf == HTTPS:
                assert not {"allow.example.cn", "www.youtube.com", "listed.test",
                            "store.steampowered.com"}.intersection(found), found


def matrix(root, stack, args):
    used, seen, queries, upstream = set(), [], [], []
    keys = ["ss", "snell", "ovpn", "https"]
    ports = dict(p.PORTS, **{k: pick(used, "tcp udp") for k in keys})
    cfg = dict(host=IP, ports=ports, nodes=keys, egress="ipv4", client_ipv6="ipv4",
               ads=True, allow_domains=["allow.example.cn"])
    creds = p.credentials(IP, SB, nodes=keys)
    creds["devices"] = {"phone": p.new_device(3)}
    p.credentials(IP, SB, nodes=keys, existing=creds)
    crt, key = (Path("/root/lab."+suffix).read_text() for suffix in ("crt", "key"))
    server, main = p.server_and_clients(cfg, creds, crt, key)
    next(p.device_profiles(cfg, creds, crt, key, server, main))
    dns = listen(stack, socketserver.UDPServer, DNS, queries=queries)
    remote = listen(stack, socketserver.UDPServer, DNS, queries=upstream)
    target = listen(stack, AllTargets, Sink, path="direct", seen=seen)
    relay = listen(stack, socketserver.UDPServer, Sink, path="proxy", seen=seen)
    health = listen(stack, http.server.ThreadingHTTPServer, Health)
    for resolver in server["dns"]["servers"]:
        resolver.update(type="udp", server=IP, server_port=remote)
    # OpenVPN resolves names inside the tunnel. Its DNS packets must reach
    # the synthetic VPS resolver without sending traffic outside the lab.
    for net, port, override in [("udp", target, relay), ("udp", 53, remote), ("tcp", health, health)]:
        server["route"]["rules"].append({"network": net, "port": [port], "action": "route",
                                          "outbound": "direct", "override_address": IP, "override_port": override})
    server["route"]["rules"].append({"action": "reject"})
    (root / "server.json").write_text(json.dumps(server))
    stack.enter_context(launch(root, [SB, "run", "-c", "server.json"], ports["ss"]))
    for label, engine in (("mihomo", [M]), ("concord", [os.environ["CONCORD"], "run"])):
        stats = Counter()
        for mask, check in itertools.product(range(8), ("default", "all", "off")):
            if args.quick and (mask, check) not in ((2, "all"), (4, "all"), (0, "default"), (1, "default"), (7, "all")):
                continue
            nodes = [k for i, k in enumerate(keys[:3]) if mask & (1 << i)] + ["https"]
            policy = dict(cfg, nodes=nodes, health_check=check)
            src, proxies = p.server_and_clients(policy, creds, crt, key)
            _, _, device = next(p.device_profiles(policy, creds, crt, key, src, proxies))
            docs = p.subscriptions(proxies, "ipv4", health_check=check, policy=policy)
            variants = [("main", docs), ("phone", device)]
            if mask == 0 and check == "default":
                variants[:0] = [("old", docs), ("tail", docs)]
            for who, export in variants:
                doc = yaml.safe_load(export["clash.yaml"])
                folder = root / f"{label}-{mask}-{check}-{who}"
                folder.mkdir()
                setup(doc, used, dns, health)
                regression = who if who in ("old", "tail") else None
                if regression:
                    doc["rules"] = p.split_rules(policy) + (["MATCH,REJECT"] if who == "tail" else [])
                (folder / "test.yaml").write_text(p.yaml_text(doc))
                cmd = [*engine, "-d", str(folder), "-f", "test.yaml"]
                args1 = (folder, doc, target, stats, seen, queries, set(), 0 if args.burst else .01)
                with launch(folder, cmd, doc["mixed-port"]):
                    time.sleep(.35)
                    for group in doc["proxy-groups"]:
                        assert control(doc, group["name"])["all"] == group["proxies"], group["name"]
                    batch(*args1, regression=regression)
                    if regression:
                        continue
                    batch(*args1, choice="DIRECT")
                    if who == "main" and "ss" in nodes:
                        batch(*args1, choice=p.PROTOCOLS["ss"])
                    batch(*args1, choice=HTTPS)
                    time.sleep(.15)
                with launch(folder, cmd, doc["mixed-port"]):
                    time.sleep(.35)
                    assert control(doc)["now"] == HTTPS, "stored choice lost"
                    batch(*args1, choice=HTTPS, retained=True)
                stats["profiles"] += 1
            print("PASS", label, mask, check, "main and device", flush=True)
        print("PASS", label, json.dumps(stats, sort_keys=True), "unintended direct 0", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--disposable-qemu", action="store_true", required=True)
    parser.add_argument("--quick", action="store_true")
    parser.add_argument("--burst", action="store_true", help="remove the 10 ms gap between datagrams")
    parser.add_argument("--isolated", action="store_true")
    args = parser.parse_args()
    if (sys.platform != "linux" or os.geteuid() or os.uname().nodename != "onevpn-lab"
            or "QEMU" not in Path("/sys/class/dmi/id/sys_vendor").read_text()
            or not Path("/root/lab.crt").is_file() or os.environ.get("GITHUB_ACTIONS")):
        raise SystemExit("disposable QEMU guest required")
    if not args.isolated:
        sys.exit(subprocess.call(["unshare", "--net", sys.executable, "-B", *sys.argv, "--isolated"]))
    if os.path.samefile("/proc/self/ns/net", "/proc/1/ns/net") or {n for _, n in socket.if_nameindex()} != {"lo"}:
        raise SystemExit("expected a fresh loopback-only namespace")
    subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
    for address in (FOREIGN, LOCAL_CN):
        subprocess.run(["ip", "address", "add", address+"/32", "dev", "lo"], check=True)
    with tempfile.TemporaryDirectory() as temporary, contextlib.ExitStack() as stack:
        matrix(Path(temporary), stack, args)
