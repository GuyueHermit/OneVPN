"""T05. Unmodified and maintained onevpn.test guests. Local paths only, no exported credentials."""
import argparse
import contextlib
import copy
import http.client
import http.server
import json
import os
from pathlib import Path
import socket
import subprocess as sp
import tempfile
import threading
import time
from unittest.mock import patch

import yaml

from deployment_vm import app, check, cli, d, require_lab, svc
from network_vm import Echo, HOST, CLIENT, NS, run, fetch, ready
from soak_vm import sample

TARGET = "192.0.2.18"
KINDS = ("fixed", "hopping", "stable", "fast")
MARK = Path("/run/onevpn-endurance-state")
OPS = ("device", "remove", "certificate", "check", "rollback")
INTERVAL = 2


class Service(Echo):
    def do_HEAD(self):
        assert self.path == "/probe"
        self.server.probes += 1
        self.send_response(204)
        self.end_headers()

    def do_GET(self):
        if self.path == "/probe":
            self.do_HEAD()
        else:
            super().do_GET()


def namespace(stack, lo, hi):
    run("ip", "netns", "add", NS)
    stack.callback(run, "ip", "netns", "del", NS)
    run("ip", "link", "add", "ov22s", "type", "veth", "peer", "name", "ov22c", "netns", NS)
    run("ip", "addr", "add", HOST + "/24", "dev", "ov22s")
    run("ip", "link", "set", "ov22s", "up")
    run("ip", "-n", NS, "addr", "add", CLIENT + "/24", "dev", "ov22c")
    for dev in ("ov22c", "lo"):
        run("ip", "-n", NS, "link", "set", dev, "up")
    assert not run("ip", "-n", NS, "route", "show", "default")
    # Read-only counters in the isolated client's namespace. No packet data.
    nft = ["ip", "netns", "exec", NS, "nft"]
    run(*nft, "add", "table", "ip", "lab")
    run(*nft, "add", "chain", "ip", "lab", "send", "{ type filter hook output priority 0; }")
    for port in range(lo, hi+1):
        run(*nft, "add", "rule", "ip", "lab", "send", "ip", "daddr", HOST, "udp", "dport", str(port), "counter")

    def counts():
        rules = json.loads(run(*nft, "-j", "list", "chain", "ip", "lab", "send"))["nftables"]
        values = [expr["counter"]["packets"] for rule in rules if "rule" in rule
                  for expr in rule["rule"]["expr"] if "counter" in expr]
        assert len(values) == hi-lo+1
        return values
    return counts


def engine(stack, tmp, cfg, account, server):
    doc = yaml.safe_load(fetch(account["token"], "clash.yaml"))
    nodes = doc["proxies"]
    assert len(nodes) == 5
    hy = next(n for n in nodes if n["type"] == "hysteria2")
    lo, hi = cfg["hy2_hop"]
    span = f"{lo}-{hi}"
    assert hy["ports"] == f"{hy['port']},{span}" and hy["hop-interval"] == 30
    for node in nodes:
        node.update(server=HOST)
        if node["type"] == "naive":
            node.update(sni="onevpn.test", ca=Path("/root/ca.crt").read_text())
    fixed = dict(hy, name="fixed")
    for key in ("ports", "hop-interval"):
        del fixed[key]
    hopping = dict(hy, name="hopping", ports=span)
    groups = doc["proxy-groups"][1:]
    assert [(g["type"], g["interval"]) for g in groups] == [("fallback", 30), ("url-test", 60)]
    for g in groups:
        assert len(g["proxies"]) == len(nodes)
        g.update(url=f"http://{TARGET}:{server.server_port}/probe")
    paths = ["fixed", "hopping"] + [g["name"] for g in groups]
    listeners = [dict(type="mixed", name=f"local-{i}", listen=CLIENT, port=18600+i, proxy=path)
                 for i, path in enumerate(paths)]
    settings = {"proxies": [*nodes, fixed, hopping], "listeners": listeners,
                "proxy-groups": groups, "rules": ["MATCH,REJECT"]}
    (tmp / "config.yaml").write_text(yaml.safe_dump(settings))
    cmd = ["ip", "netns", "exec", NS, os.environ.get("MIHOMO", "mihomo"), "-d", tmp]
    proc = sp.Popen(cmd, stdout=sp.DEVNULL, stderr=sp.DEVNULL)
    stack.callback(proc.wait, timeout=8)
    stack.callback(proc.terminate)
    ready(proc, listeners)
    return proc, [listener["port"] for listener in listeners]


def operation():
    try:
        value = MARK.read_text().strip()
        assert value in OPS
        return value
    except FileNotFoundError:
        return "steady"


def perform(args):
    from capacity_vm import replace_devices
    from changes_vm import fresh_certificate
    check()
    cfg, account = app.read_state()
    assert cfg["cert"] == "/root/lab.crt" and cfg["key"] == "/root/lab.key"
    before = app.live_pem()["certificate"]
    with tempfile.NamedTemporaryFile(mode="w", dir=MARK.parent, delete=False) as mark:
        mark.write(args.operation)
    os.replace(mark.name, MARK)
    start = time.time()
    try:
        if args.operation == "certificate":
            fresh_certificate(expect_ufw=False)
        elif args.operation == "check":
            cli("renew")
        elif args.operation == "device":
            assert not account.get("devices")
            cli("device", "add", "lab")
        elif args.operation == "remove":
            assert set(account["devices"]) == {"lab"}
            cli("device", "remove", "lab")
        elif args.operation == "rollback":
            initial = d.current()
            with patch.object(svc, "health", side_effect=RuntimeError("endurance-rollback")):
                try:
                    replace_devices(copy.deepcopy(account.get("devices", {})))
                except RuntimeError as exc:
                    assert str(exc) == "endurance-rollback"
                else:
                    raise AssertionError("fault not injected")
            assert d.current() == initial
        after = app.live_pem()["certificate"]
        assert (after != before) == (args.operation == "certificate")
        assert app.read_state()[1]["token"] == account["token"]
        check()
        print(json.dumps(dict(operation=args.operation, start=start, end=time.time(), leaf_changed=after != before)))
    finally:
        MARK.unlink()

class Lane:
    """Independent persistent tunnel or independent idempotent GET per sample."""

    def __init__(self, port, target, fresh):
        self.port, self.target, self.fresh = port, target, fresh
        self.counts = dict(ok=0, failed=0, reconnects=0, longest_gap_ms=0, longest_outage_ms=0)
        self.prev = self.bad = None
        self.stop = threading.Event()
        self.lock = threading.Lock()
        self.thread = threading.Thread(target=self.poll)
        self.thread.start()

    def summary(self):
        with self.lock:
            assert self.thread.is_alive()
            return dict(self.counts, disrupted=self.bad is not None)

    def poll(self):
        c = http.client.HTTPConnection(CLIENT, self.port, timeout=4)
        c.set_tunnel(TARGET, self.target)
        prev_sock = None
        while not self.stop.is_set():
            start = time.monotonic()
            try:
                c.request("GET", "/")
                response = c.getresponse()
                ok = response.status == 200 and response.read() == b"ok" and c.sock is not None
            except (OSError, http.client.HTTPException):
                ok = False
            now = time.monotonic()
            with self.lock:
                counts = self.counts
                if ok:
                    counts["ok"] += 1
                    if self.prev is not None:
                        counts["longest_gap_ms"] = max(counts["longest_gap_ms"], round((now-self.prev)*1000))
                    if self.bad is not None:
                        counts["longest_outage_ms"] = max(counts["longest_outage_ms"], round((now-self.bad)*1000))
                        self.bad = None
                    if not self.fresh:
                        counts["reconnects"] += int(prev_sock is not None and prev_sock is not c.sock)
                        prev_sock = c.sock
                    self.prev = now
                else:
                    counts["failed"] += 1
                    self.bad = self.bad or start
            if self.fresh or not ok:
                c.close()
            self.stop.wait(max(.1, start+INTERVAL-time.monotonic()))
        c.close()

    def close(self):
        self.stop.set()
        self.thread.join(10)
        assert not self.thread.is_alive()


def observe(args):
    check()
    cfg, account = app.read_state()
    assert cfg["egress"] == "ipv4" and cfg["cert"] == "/root/lab.crt" and not account.get("devices")
    assert not MARK.exists()
    with contextlib.ExitStack() as stack:
        out = stack.enter_context(args.output.open("x", encoding="ascii"))
        tmp = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        counts = namespace(stack, *cfg["hy2_hop"])
        server = stack.enter_context(http.server.ThreadingHTTPServer((TARGET, 0), Service))
        server.probes = 0
        threading.Thread(target=server.serve_forever, args=(.1,), daemon=True).start()
        stack.callback(server.shutdown)
        client, ports = engine(stack, tmp, cfg, account, server)
        lanes = {}
        for name, port in zip(KINDS, ports):
            for suffix in ("tunnel", "fresh"):
                lane = Lane(port, server.server_port, suffix == "fresh")
                stack.callback(lane.close)
                lanes[name+"_"+suffix] = lane
        start, since = time.monotonic(), int(time.time())
        due, last_op, last_leaf, changes = start, None, app.live_pem()["certificate"], 0
        time.sleep(4)
        while True:
            assert client.poll() is None
            op = operation()
            now = time.monotonic()
            done = now-start >= args.duration or args.stop and args.stop.exists()
            if done or now >= due or op != last_op:
                row = sample(since)
                leaf = app.live_pem()["certificate"]
                changes += int(leaf != last_leaf)
                last_op, last_leaf = op, leaf
                enabled = sp.run(["systemctl", "is-active", "--quiet", svc.TIMER], timeout=8).returncode == 0
                paths = {name: lane.summary() for name, lane in lanes.items()}
                row.update(elapsed_s=round(now-start, 2), operation=op, complete=bool(done), paths=paths,
                           probes=server.probes, hops=counts(), timer=enabled, leaf_changes=changes)
                print(json.dumps(row, separators=(",", ":")), file=out, flush=True)
                if now >= due:
                    due += 60
            if done:
                break
            time.sleep(.5)
        assert all(item["ok"] > 0 and not item["disrupted"] for item in paths.values()), paths
        assert sum(row["hops"]) > 0 and row["probes"] > 0
        print("PASS", round(now-start, 2), "seconds", sum(x["ok"] for x in paths.values()), "ok",
              sum(x["failed"] for x in paths.values()), "failed", row["hops"], "hops")
    check()


if __name__ == "__main__":
    require_lab()
    assert socket.gethostname() == "onevpn-lab"
    os.umask(0o077)
    parser = argparse.ArgumentParser()
    parser.add_argument("--disposable-qemu", action="store_true", required=True)
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--output", type=Path)
    action.add_argument("--operation", choices=OPS)
    parser.add_argument("--duration", type=int, default=86400)
    parser.add_argument("--stop", type=Path)
    ns = parser.parse_args()
    if ns.operation:
        perform(ns)
    else:
        observe(ns)
