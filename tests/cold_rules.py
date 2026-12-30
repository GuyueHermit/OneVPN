"""Record the first business request without retrying it, separate from steady-state tests."""
import argparse
import concurrent.futures
import contextlib
import hashlib
import http.client
import http.server
import json
import os
from pathlib import Path
import secrets
import socket
import socketserver
import subprocess
import tempfile
import threading
import time
from urllib.parse import urlsplit

from address_engine import IP, M, listen, p, pick
from routing import dns_response


class DNS(socketserver.BaseRequestHandler):
    def handle(self):
        data, sock = self.request
        sock.sendto(dns_response(data, "DIRECT", set()), self.client_address)


class Endpoint(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_CONNECT(self):
        self.connection.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
        self.close_connection = False

    def do_GET(self):
        stage = urlsplit(self.path).path
        shared = self.server.shared
        status = 200
        if stage == "/rules.mrs":
            mode = shared["mode"]
            shared["downloads"].append((mode, self.server.path))
            if mode == "downloading":
                shared["release"].wait(10)
            if mode == "missing":
                status = 503
            body = b"invalid" if mode in ("corrupt", "missing") else shared["snapshot"]
        else:
            shared["received"].append((stage, self.server.path))
            body = self.server.path.encode()
        with contextlib.suppress(OSError):
            self.send_response(status)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)


def request(port, origin, stage, start):
    when = time.monotonic()
    conn = http.client.HTTPConnection(IP, port, timeout=12)
    try:
        conn.request("GET", f"http://www.baidu.com:{origin}/{stage}")
        res = conn.getresponse()
        body = res.read(16)
        path = body.decode() if res.status == 200 and body in (b"direct", b"proxy") else f"HTTP-{res.status}"
    except (OSError, http.client.HTTPException) as error:
        path = type(error).__name__
    finally:
        conn.close()
    return dict(stage=stage, sent_ms=round((when-start)*1000, 2),
                done_ms=round((time.monotonic()-start)*1000, 2), path=path)


def providers(api, secret, update=False):
    conn = http.client.HTTPConnection(IP, api, timeout=12)
    try:
        path = "/providers/rules" + ("/"+p.CN_SITE if update else "")
        conn.request("PUT" if update else "GET", path, headers={"Authorization": "Bearer "+secret})
        response = conn.getresponse()
        if update:
            assert response.status in (200, 204), response.status
            return
        return json.load(response)["providers"][p.CN_SITE]["ruleCount"]
    finally:
        conn.close()


def wait(predicate, interval=.005):
    end = time.monotonic()+18
    while time.monotonic() < end:
        try:
            if predicate():
                return
        except (KeyError, OSError, http.client.HTTPException):
            pass
        time.sleep(interval)
    raise RuntimeError("provider stage timed out")


def trial(folder, stack, scenario, engine, snapshot, old):
    context = dict(mode=scenario, snapshot=snapshot, received=[], downloads=[], release=threading.Event())
    direct, proxy = [listen(stack, http.server.ThreadingHTTPServer, Endpoint, path=x, shared=context)
                     for x in ("direct", "proxy")]
    resolver = listen(stack, socketserver.UDPServer, DNS)
    port = pick(set(), "tcp udp")
    api, secret = pick({port}), secrets.token_hex(16)
    node = {"name": "fixture", "type": "http", "server": IP, "port": proxy, "udp": False}
    cfg = p.profile([node], "ipv4", "off", policy={"client_ipv6": "ipv4", "ads": False})
    cfg.update({"mixed-port": port, "external-controller": f"{IP}:{api}", "secret": secret})
    url = f"udp://{IP}:{resolver}"
    cfg["dns"].update(nameserver=[url], **{"proxy-server-nameserver": [url], "nameserver-policy": {"+.cn": [url]}})
    rules = cfg["rule-providers"]
    for key, value in ((p.CN_IP, "192.0.2.52/32"), (p.WEB, "a.example")):
        rules[key] = dict(type="inline", behavior=rules[key]["behavior"], payload=[value])
    spec = rules[p.CN_SITE]
    spec.update(url=f"http://{IP}:{direct}/rules.mrs", interval=86400)
    cached = folder / spec["path"]
    cached.parent.mkdir(parents=True)
    if scenario == "hot":
        # A different valid domain MRS deliberately lacks the target. An
        # invalid update must retain the active rules from that old file.
        cached.write_bytes(old)
    if scenario == "warm":
        cached.write_bytes(snapshot)
    config = folder / "cold.yaml"
    config.write_text(p.yaml_text(cfg), encoding="utf-8")
    log = stack.enter_context((folder / "engine.log").open("wb"))
    start = time.monotonic()
    proc = subprocess.Popen([*engine, "-d", str(folder), "-f", str(config)], cwd=folder, stdout=log, stderr=log)
    stack.callback(proc.wait, timeout=10)
    stack.callback(proc.terminate)
    workers = stack.enter_context(concurrent.futures.ThreadPoolExecutor(max_workers=6))
    stack.callback(context["release"].set)
    rows = []

    def hit(stage):
        return request(port, direct, stage, start)

    def ready():
        assert proc.poll() is None, "engine stopped"
        with socket.create_connection((IP, port), timeout=.25):
            return True

    def landed():
        wait(lambda: cached.stat().st_size == len(snapshot), .0005)
        return hit("file")

    def count():
        return providers(api, secret)

    wait(ready, .001)
    # Deliberately no controller readiness check, DNS priming or retry here.
    rows.append(workers.submit(hit, "first"))
    initial = 0
    if scenario in ("warm", "hot"):
        wait(count)
        initial = count()
        rows.append(workers.submit(hit, "cached"))
        if scenario == "hot":
            time.sleep(.2)
            rows.append(workers.submit(hit, "old-ready"))
            assert rows[-1].result()["path"] == "proxy"
    else:
        wait(lambda: context["downloads"])
        rows.append(workers.submit(hit, "during"))
        if scenario == "downloading":
            time.sleep(.15)
        else:
            wait(lambda: count() == 0)
            assert not cached.exists() or cached.read_bytes() != snapshot
    if scenario != "warm":
        rows.append(workers.submit(landed))
        context["mode"] = "valid"
        if scenario == "downloading":
            context["release"].set()
        else:
            providers(api, secret, update=True)
        wait(lambda: count() > 0 and count() != initial)
        wait(lambda: cached.read_bytes() == snapshot)
    ready_ms = round((time.monotonic()-start)*1000, 2)
    rows.append(workers.submit(hit, "active"))
    # Provider count and listener readiness are separate events. These
    # scheduled requests run unconditionally with distinct IDs, never as
    # retries or replacements for the first application request.
    for offset in (.02, .2):
        time.sleep(max(0, start+ready_ms/1000+offset-time.monotonic()))
        rows.append(workers.submit(hit, "active-"+str(round(offset*1000))))
    measured = [r.result() for r in rows]
    assert measured[-1]["path"] == "direct", measured
    for row in measured:
        receipts = [via for path, via in context["received"] if path == "/"+row["stage"]]
        assert receipts == ([row["path"]] if row["path"] in ("direct", "proxy") else []), row
    assert all(path == "proxy" for _, path in context["downloads"]), context["downloads"]
    return dict(scenario=scenario, active_ms=ready_ms, rows=measured,
                first_direct_ms=min(r["done_ms"] for r in measured if r["path"] == "direct"),
                last_other_ms=max((r["done_ms"] for r in measured if r["path"] != "direct"), default=None))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--snapshot", type=Path, required=True)
    parser.add_argument("--concord", action="store_true")
    parser.add_argument("--repeat", type=int, default=1, choices=range(1, 31))
    args = parser.parse_args()
    if {n for _, n in socket.if_nameindex()} != {"lo"}:
        parser.error("requires a fresh loopback-only network namespace")
    for row in Path(__file__).with_name("rules.sha256").read_text().splitlines():
        digest, name = row.split()
        assert hashlib.sha256((args.snapshot / name).read_bytes()).hexdigest() == digest
    current = (args.snapshot / "geosite.mrs").read_bytes()
    previous = (args.snapshot / "gfw.mrs").read_bytes()
    core = [os.environ["CONCORD"], "run"] if args.concord else [M]
    for index in range(args.repeat):
        for mode in ("missing", "warm", "downloading", "corrupt", "hot"):
            print("TEST", index, mode, flush=True)
            with tempfile.TemporaryDirectory() as tmp, contextlib.ExitStack() as stack:
                try:
                    print(json.dumps(trial(Path(tmp), stack, mode, core, current, previous)), flush=True)
                except Exception:
                    print((Path(tmp) / "engine.log").read_text(errors="replace")[-1200:], flush=True)
                    raise
