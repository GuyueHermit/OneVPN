"""Same-origin provider requests against actual Caddy, a worker and either engine.

Use tests/verify.py engine with pinned public snapshots and only loopback.
Only the Caddy -> worker transport changes from Unix socket to loopback TCP.
"""
import argparse
from collections import Counter
import contextlib
import gzip
import http.client
import http.server
import json
import os
from pathlib import Path
import secrets
import ssl
import subprocess
import tempfile
import threading
import time
from urllib.parse import urlsplit
from unittest.mock import patch

import yaml

import smoke
import downloads as d
import portal
import profiles as p
from dependencies import RULES
from smoke import IP, pick

SOURCES = {path.removesuffix(".mrs"): name for name, path in RULES.items()}


def run(root, snapshot, engine):
    smoke.test_certificates(root, IP)
    ca, cert, key = [(root / f).read_text() for f in ("root.pem", "cert.pem", "key.pem")]
    context = ssl.create_default_context(cadata=ca)
    ports = set()
    port, mixed, api = (pick(ports) for _ in range(3))
    token = secrets.token_urlsafe(32)
    cfg = dict(host=IP, ports=dict(p.PORTS, web=port), nodes=["trojan"], health_check="off")
    cred = p.credentials(IP, None, nodes=cfg["nodes"])
    cred["devices"] = {"phone": p.new_device(3)}
    p.credentials(IP, None, nodes=cfg["nodes"], existing=cred)
    cred["token"] = token
    mobile = cred["devices"]["phone"]["token"]
    _, web, docs = p.documents(cfg, cred, cert, key)
    smoke.local_assets(web, root / "assets")
    called = Counter()
    seen = []

    class Worker(d.Handler):
        def do_GET(self):
            seen.append((self.path, self.command, self.headers.get("User-Agent"),
                         any(self.headers.get(k) for k in ("Cookie", "Referer", "Authorization"))))
            return super().do_GET()

        do_HEAD = do_GET

    def load(source, plain):
        called[source, plain] += 1
        if plain:
            if source.startswith("geoip/"):
                return b"192.0.2.0/24\n2001:db8::/32\n" * 100
            return b"+.example.net\nexact.example.org\n" * 100
        return (snapshot / SOURCES[source]).read_bytes()

    def get(path, agent, method="GET", etag=None, compress=False):
        conn = http.client.HTTPSConnection(IP, port, context=context, timeout=8)
        try:
            headers = {"User-Agent": agent, "Cookie": "secret", "Authorization": "secret", "Referer": "secret"}
            if etag:
                headers["If-None-Match"] = etag
            if compress:
                headers["Accept-Encoding"] = "gzip"
            conn.request(method, path, headers=headers)
            with conn.getresponse() as response:
                return response.status, response.headers, response.read()
        finally:
            conn.close()

    with contextlib.ExitStack() as stack:
        stack.enter_context(patch.object(d, "fetch_rules", load))
        stack.enter_context(patch.object(d, "RULE_RETRY", {}))
        stack.enter_context(patch.object(d, "RULE_CACHE", {}))
        backend = http.server.ThreadingHTTPServer((IP, pick(ports)), Worker)
        stack.callback(backend.server_close)
        threading.Thread(target=backend.serve_forever, daemon=True).start()
        stack.callback(backend.shutdown)
        frontend = web["apps"]["http"]["servers"]["subscription"]
        frontend["listen"] = [f"{IP}:{port}"]
        for route in frontend["routes"]:
            for entry in route["handle"]:
                if entry["handler"] == "reverse_proxy":
                    assert entry["upstreams"] == [{"dial": "unix//run/onevpn-download.sock"}]
                    entry["upstreams"][0]["dial"] = f"{IP}:{backend.server_port}"
        (root / "web.json").write_text(json.dumps(web), encoding="utf-8")
        env = dict(os.environ, HOME=str(root), XDG_CONFIG_HOME=str(root), XDG_DATA_HOME=str(root), APPDATA=str(root))

        def start(cmd, name):
            log = stack.enter_context((root / (name + ".log")).open("wb"))
            child = subprocess.Popen(cmd, cwd=root, env=env, stdout=log, stderr=log)
            stack.callback(child.wait, timeout=8)
            stack.callback(child.terminate)
            return child

        caddy = start([smoke.C, "run", "--config", "web.json"], "caddy")
        smoke.wait_ready(port, [caddy])
        agent = "Shadowrocket/2.2 (iPhone)"
        for who in (token, mobile):
            sub = "/s/" + who + "/clash.yaml"
            status, head, body = get(sub, agent)
            assert status == 200 and head.get_content_type() == "text/yaml"
            assert get(sub, "Mihomo")[2] == body
            if who == token:
                assert docs["clash.yaml"].encode() == body
            else:
                core, proxies = p.server_and_clients(cfg, cred, cert, key)
                _, _, phone = next(p.device_profiles(cfg, cred, cert, key, core, proxies))
                assert phone["clash.yaml"].encode() == body
            assert all(t.encode() not in body for t in (token, mobile))
            doc = yaml.safe_load(body)
            for name, source in d.RULES.items():
                spec = doc["rule-providers"][name]
                url = urlsplit(spec["url"])
                path = portal.rules_path(who) + name
                assert url.scheme == "https" and url.netloc == f"{IP}:{port}" and url.path == path
                assert spec["proxy"] == "DIRECT" and not url.query and not url.fragment
                status, headers, data = get(path + "?test=not-forwarded", agent)
                assert status == 200 and headers.get_content_type() == "text/plain"
                assert "User-Agent" in ",".join(headers.get_all("Vary")) and "private" in headers["Cache-Control"]
                pair = (b"IP-CIDR,192.0.2.0/24\nIP-CIDR,2001:db8::/32\n" if source.startswith("geoip/")
                        else b"DOMAIN-SUFFIX,example.net\nDOMAIN,exact.example.org\n")
                assert data == pair * 100
                tag = headers["ETag"]
                status, compressed, packed = get(path, agent, compress=True)
                assert status == 200 and compressed["Content-Encoding"] == "gzip" and gzip.decompress(packed) == data
                assert "Accept-Encoding" in ",".join(compressed.get_all("Vary"))
                assert get(path, agent, etag=tag)[::2] == (304, b"")
                assert get(path, agent, "HEAD")[::2] == (200, b"")
                status, headers, binary = get(path, "mihomo/1", etag=tag)
                assert status == 200 and headers.get_content_type() == "application/octet-stream"
                assert headers["ETag"] != tag and binary == (snapshot / SOURCES[source]).read_bytes()
        assert len(called) == 8 and set(called.values()) == {1}
        with contextlib.ExitStack() as busy:
            for _ in range(6):
                busy.enter_context(d.CLIENT_SLOTS)
            assert get("/s/" + token + "/speed", "test")[0] == 503
            assert get(portal.rules_path(token) + p.CN_SITE, agent)[0] == 200
        start_seen = len(seen)
        for prefix in ("/rules/", portal.rules_path("not-authorized"), "/s/" + token + "/"):
            assert get(prefix + p.CN_SITE, agent)[0] == 404
        for suffix in ("clash.yaml", "speed", "evil", "onevpn-ads.invalid", "%2e%2e%2f" + p.CN_SITE):
            assert get(portal.rules_path(mobile) + suffix, agent)[0] == 404
        assert get(portal.rules_path(token) + p.CN_SITE, agent, "POST")[0] == 404
        assert len(seen) == start_seen
        # The actual client has no working proxy for bootstrap. Only this
        # server is reachable. Keep the generated providers and trust the test CA.
        secret = secrets.token_hex(16)
        doc.update({"mixed-port": mixed, "external-controller": f"{IP}:{api}", "secret": secret,
                    "tls": {"custom-certifactes": [ca]}, "log-level": "error"})
        (root / "config.yaml").write_text(p.yaml_text(doc), encoding="utf-8")
        proc = start([*engine, "-d", str(root), "-f", str(root / "config.yaml")], "client")
        smoke.wait_ready(api, [caddy, proc])
        until = time.monotonic() + 30
        while True:
            channel = http.client.HTTPConnection(IP, api, timeout=2)
            try:
                channel.request("GET", "/providers/rules", headers={"Authorization": "Bearer " + secret})
                with channel.getresponse() as response:
                    assert response.status == 200
                    providers = json.load(response)["providers"]
            finally:
                channel.close()
            if all(providers.get(name, {}).get("ruleCount", 0) > 0 for name in d.RULES):
                break
            if time.monotonic() > until:
                raise AssertionError("rule providers did not activate")
            time.sleep(.05)
        assert {x[0] for x in seen[start_seen:]} == {"/" + k for k in d.RULES}
        assert [path for path, *_ in seen if path[1:] not in d.RULES] == ["/speed"]
        assert all(not leaked for _, _, _, leaked in seen)
        for name, source in d.RULES.items():
            target = root / doc["rule-providers"][name]["path"]
            assert target.read_bytes() == (snapshot / SOURCES[source]).read_bytes()
        print("PASS 2 identities, identical YAML, 4 typed lists + 4 live providers, headers and negative requests")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--concord", action="store_true")
    parser.add_argument("--snapshot", type=Path, required=True)
    args = parser.parse_args()
    core = [os.environ["CONCORD"], "run"] if args.concord else [smoke.M]
    with tempfile.TemporaryDirectory() as folder:
        run(Path(folder), args.snapshot.resolve(), core)
