"""Test the pinned OneClash Windows executable with both profile renderers.

No TUN, system proxy, external nameserver, rule download or user profile.
The two loopback datagram sinks distinguish proxied requests from direct
requests. A missing packet is a pass only with an explicit rejection log.
"""
from collections import Counter
import contextlib
import hashlib
import http.client
import http.server
import itertools
import json
import re
import secrets
import socketserver
import ssl
import subprocess
import time
from unittest.mock import patch

import yaml

import profiles as p
import smoke
import udp_routing_vm as udp
from address_engine import IP, launch, listen

CASES = {
    "unlisted.test": "proxy",
    "allow.example.cn": "proxy",
    "listed.test": "proxy",
    "ordinary.cn": "direct",
    "domestic.test": "direct",
    "ads.test": "block",
}


def exchange(doc, payload=None):
    conn = http.client.HTTPConnection(IP, int(doc["external-controller"].split(":")[1]), timeout=5)
    try:
        data = json.dumps(payload) if payload else None
        conn.request("POST" if data else "GET", "/oneclash" if data else "/oneclash?full=1", data,
                     {"Authorization": "Bearer " + doc["secret"], "Content-Type": "application/json"})
        reply = conn.getresponse()
        response = reply.read(1 << 20)
        if reply.status == 409:
            return None
        assert reply.status == (204 if data else 200)
        return True if data else json.loads(response)
    finally:
        conn.close()


def authorize(doc, saved):
    until = time.monotonic()+12
    while time.monotonic() < until:
        try:
            directory = exchange(doc)
            if directory and directory["pending"] == 0:
                break
        except (OSError, http.client.HTTPException):
            pass
        time.sleep(.1)
    else:
        raise RuntimeError("OneClash catalog did not become ready")
    epoch = directory["epoch"]
    assert type(epoch) is int and epoch > 0
    for group in doc["proxy-groups"]:
        assert directory["nodes"][group["name"]]["all"] == group["proxies"]
    if saved:
        assert exchange(doc, dict(epoch=epoch, group="OneVPN", pin=saved))
    assert exchange(doc, dict(epoch=epoch))
    assert udp.control(doc)["now"] == (saved or doc["proxy-groups"][0]["proxies"][0])
    return epoch


def measure(directory, doc, target, seen, used, stats, label):
    route = udp.control(doc)["now"]
    if route in ("稳定优先", "自动优选"):
        route = udp.control(doc, route)["now"]
    assert route in (p.PROTOCOLS["hy2"], udp.HTTPS, "DIRECT")
    selected = "block" if route == udp.HTTPS else "direct" if route == "DIRECT" else "proxy"
    log = directory / "engine.log"
    cursor = log.stat().st_size
    start = len(seen)
    with contextlib.ExitStack() as stack:
        probes = {}
        for host, kind in CASES.items():
            tag = secrets.token_bytes(24)
            port = udp.send(stack, doc["mixed-port"], host, target, tag, used)
            probes[tag] = (port, selected if kind == "proxy" else kind)

        def lines():
            data = log.read_bytes()[cursor:].decode(errors="replace")
            return [line for line in data.splitlines() if f"[UDP] {IP}:" in line and " using " in line]

        needed = sum(kind != "block" for _, kind in probes.values())
        if not udp.wait_until(lambda: len(seen)-start >= needed and len(lines()) >= len(probes), 6):
            raise RuntimeError("missing UDP response or rule trace")
        time.sleep(.12)
        records = lines()
        for tag, (port, expected) in probes.items():
            source = re.compile(rf"\[UDP\] {re.escape(IP)}:{port}(?!\d)")
            matches = [s.split(" using ", 1)[1] for s in records if source.search(s)]
            assert len(matches) == 1
            received = [mode for data, mode in seen[start:] if data == tag]
            assert received == ([] if expected == "block" else [expected])
            if expected == "block":
                assert "REJECT" in matches[0]
            elif expected == "proxy":
                assert "OneVPN" in matches[0] and "DIRECT" not in matches[0]
            else:
                assert "DIRECT" in matches[0] or route == "DIRECT" and "OneVPN" in matches[0]
            stats[expected] += 1
        stats[label] += 1


def local_config(root, raw, dns, health, used, pin):
    # Carry over the complete renderer policy but no TUN, redirect ports,
    # listener options, external downloads or OS DNS settings.
    doc = {k: raw[k] for k in ("proxies", "proxy-groups", "rules", "rule-providers")}
    doc.update({"allow-lan": False, "bind-address": IP, "mode": "rule", "ipv6": False,
                "dns": {"enable": True, "ipv6": False, "default-nameserver": [IP]}})
    udp.setup(doc, used, dns, health)
    # Leave the CN address rule enabled without classifying the loopback sink itself.
    doc["rule-providers"][p.CN_IP]["payload"] = ["192.0.2.99/32"]
    assert all(item["type"] == "inline" for item in doc["rule-providers"].values())
    doc["profile"]["store-selected"] = False
    for node in doc["proxies"]:
        assert node["server"] == IP and node["type"] in ("hysteria2", "http")
        node["fingerprint"] = pin
    for group in doc["proxy-groups"][1:]:
        assert group["url"] == f"http://{IP}:{health}/generate_204"
    (root/"test.yaml").write_text(p.yaml_text(doc), encoding="utf-8")
    return doc


def run(root, stack, platform, output, serve, bridge, read, route):
    version = subprocess.check_output([smoke.M, "-v"], timeout=10)
    assert route in (3, 4) and f"OneClash-Route{route}".encode() in version
    stack.enter_context(patch.object(udp, "FOREIGN", IP))
    stack.enter_context(patch.object(udp, "LOCAL_CN", IP))
    seen, queries, stats = [], [], Counter()
    dns = listen(stack, socketserver.UDPServer, udp.DNS, queries=queries)
    target = listen(stack, socketserver.UDPServer, udp.Sink, path="direct", seen=seen)
    relay = listen(stack, socketserver.UDPServer, udp.Sink, path="proxy", seen=seen)
    health = listen(stack, http.server.ThreadingHTTPServer, udp.Health)
    used = {target, relay, dns, health}
    keys = ["hy2", "https"]
    ports = dict(p.PORTS, **{k: smoke.pick(used, "tcp udp") for k in ("web", *keys)})
    cfg = dict(host=IP, nodes=keys, ports=ports, client_ipv6="auto", egress="ipv4",
               health_check="all", allow_domains=["allow.example.cn"])
    smoke.test_certificates(root, IP)
    crt, key = [(root/path).read_text() for path in ("cert.pem", "key.pem")]
    pin = hashlib.sha256(ssl.PEM_cert_to_DER_cert(crt)).hexdigest()
    creds = p.credentials(IP, smoke.SB, smoke.OPENSSL, nodes=keys)
    creds["devices"] = {"lab": p.new_device(3)}
    p.credentials(IP, smoke.SB, smoke.OPENSSL, nodes=keys, existing=creds)
    files = []
    for phase, nodes in (("", keys), (".next", ["https"])):
        for i, body in enumerate(serve(root, dict(cfg, nodes=nodes), creds, crt, key)):
            path = root / (str(i)+".input"+phase)
            path.write_bytes(body.encode())
            files.append((path, bool(phase)))
    bridge(root, platform)
    server = json.loads(p.render(cfg, creds, crt, key)["server.json"])
    for inbound in server["inbounds"]:
        inbound["listen"] = IP
    for resolver in server["dns"]["servers"]:
        resolver.update(type="udp", server=IP, server_port=dns)
    server["route"]["rules"] = [
        dict(network=net, port=[port], action="route", outbound="direct", override_address=IP, override_port=dest)
        for net, port, dest in (("udp", target, relay), ("tcp", health, health))]
    server["route"]["rules"].append({"action": "reject"})
    (root/"server.json").write_text(json.dumps(server), encoding="utf-8")
    stack.enter_context(launch(root, [smoke.SB, "run", "-c", "server.json"], ports["https"]))
    for path, updated in files:
        expected = yaml.safe_load(path.read_bytes())
        for family, mode in itertools.product(("ipv4", "ipv6", "dual"), ("tun", "local")):
            raw = read(path, platform, family, mode)
            assert raw["rules"] == expected["rules"]
            directory = root/f"{path.name}-{family}-{mode}"
            directory.mkdir()
            doc = local_config(directory, raw, dns, health, used, pin)
            cmd = [smoke.M, "-d", directory, "-f", "test.yaml"]
            with launch(directory, cmd, doc["mixed-port"]):
                epoch = authorize(doc, None)
                assert udp.control(doc, "稳定优先")["now"] == (udp.HTTPS if updated else p.PROTOCOLS["hy2"])
                args = directory, doc, target, seen, used, stats
                measure(*args, "tcp_only" if updated else "automatic")
                udp.control(doc, select="DIRECT")
                assert udp.control(doc)["now"] == "DIRECT"
                measure(*args, "chosen_direct")
                assert exchange(doc, dict(epoch=epoch, group="OneVPN", pin=udp.HTTPS))
                assert udp.control(doc)["now"] == udp.HTTPS
                measure(*args, "pinned_https")
            with launch(directory, cmd, doc["mixed-port"]):
                authorize(doc, udp.HTTPS)
                measure(*args, "restored_https")
            stats["profiles"] += 1
    assert stats["profiles"] == 24 and stats["proxy"] == 36 and stats["direct"] == 264 and stats["block"] == 276
    assert len(seen) == stats["proxy"]+stats["direct"] and queries
    output.write_text(json.dumps(stats, sort_keys=True, indent=2)+"\n", encoding="utf-8")
