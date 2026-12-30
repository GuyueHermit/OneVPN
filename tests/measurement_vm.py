"""D08. Three explicit paths, synthetic HTTPS origin, no public traffic."""
import contextlib
import hashlib
import http.server
import json
import os
from pathlib import Path
import ssl
import tempfile
import threading
import time
from unittest.mock import patch

import yaml

from address_engine import launch
from deployment_vm import app, check, require_lab
from identity_vm import profiles
import performance as perf
from smoke import IP, M, pick

SIZE = 1 << 20


class Origin(http.server.BaseHTTPRequestHandler):
    def do_HEAD(self):
        assert self.path == "/health"
        self.server.health += 1
        self.send_response(204)
        self.end_headers()

    def do_GET(self):
        if self.path == "/health":
            return self.do_HEAD()
        assert self.path == "/one" and self.headers.get("Cache-Control") == "no-cache"
        self.server.calls.append(self.client_address[0])
        self.send_response(200)
        self.send_header("Content-Length", str(SIZE))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(self.server.content)

    def log_message(self, *args):
        pass


def test(folder, origin, concord):
    cfg, cred = app.read_state()
    used = {origin.server_port}
    nodes = [n for n in profiles()["main"] if n["type"] in ("hysteria2", "http")]
    assert len(nodes) == 2
    for node in nodes:
        node.update(server=IP, sni=cfg["host"])
        node.pop("ports", None)
        node.pop("hop-interval", None)
        if concord and node["type"] == "hysteria2":
            pem = app.live_pem()["certificate"].split("-----END CERTIFICATE-----", 1)[0]
            node["fingerprint"] = hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem + "-----END CERTIFICATE-----")).hexdigest()
    client = app.p.profile(nodes, health_check="all")
    groups = client["proxy-groups"][1:]
    before = origin.health
    for group in groups:
        group.update(url=f"https://192.0.2.18:{origin.server_port}/health", lazy=False)
    manual = next(n["name"] for n in nodes if n["type"] == "hysteria2")
    listeners = [dict(name="path-"+str(i), type="mixed", listen=IP, port=pick(used, "tcp udp"), proxy=name)
                 for i, name in enumerate([manual, *(g["name"] for g in groups)])]
    profile = {"listeners": listeners, "proxies": nodes, "proxy-groups": groups, "rules": ["MATCH,REJECT"]}
    (folder / "client.yaml").write_text(yaml.safe_dump(profile, allow_unicode=True))
    engine = [os.environ["CONCORD"], "run"] if concord else [M]
    account = app.p.subscription_base(cfg, cred["token"]) + "clash.yaml"
    baseline = perf.baseline("ipv4", 10)
    assert baseline["summary"]["failed"] == 0
    path = folder / "baseline.json"
    path.write_text(json.dumps(baseline))
    marker = "concord" if concord else "mihomo"
    print("SAMPLE", marker, "direct", json.dumps(baseline["summary"]), flush=True)
    with launch(folder, [*engine, "-d", str(folder), "-f", "client.yaml"], listeners[0]["port"]):
        time.sleep(.5)
        for mode, listener in zip(perf.MODES, listeners):
            proto = "hy2" if mode == "manual" else "unknown"
            result = perf.paired(perf.read_baseline(path), listener["port"], mode, proto, account)
            assert result["within_window"]
            assert cfg["host"] not in json.dumps(result) and cred["token"] not in json.dumps(result)
            print("SAMPLE", marker, mode, json.dumps(result["summary"]), flush=True)
            for key, size in (("portal", 2*SIZE), ("proxy", SIZE)):
                rows = result[key]
                assert len(rows) == 10
                assert all(row["ok"] and row["bytes"] == size and row["cache"] == "no-store" for row in rows)
    assert origin.health > before, "automatic group did not check either node"
    print("PASS", marker, "10 direct, 30 client-to-portal, 30 via local HTTP proxy", flush=True)


if __name__ == "__main__":
    require_lab()
    check()
    with contextlib.ExitStack() as stack:
        httpd = stack.enter_context(http.server.ThreadingHTTPServer(("192.0.2.18", 0), Origin))
        httpd.calls, httpd.content, httpd.health = [], os.urandom(SIZE), 0
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain("/root/lab.crt", "/root/lab.key")
        httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
        threading.Thread(target=httpd.serve_forever, args=(.025,), daemon=True).start()
        stack.callback(httpd.shutdown)
        url = f"https://192.0.2.18:{httpd.server_port}/one"
        stack.enter_context(patch.object(perf, "SPEED_TARGETS", [("local", url, 200, SIZE)]))
        stack.enter_context(patch.object(perf, "TARGET", "synthetic-1m"))
        for client in (False, True):
            with tempfile.TemporaryDirectory() as tmp:
                test(Path(tmp), httpd, client)
        assert len(httpd.calls) == 80
