"""Exercise a complete rule refresh from a local HTTPS fixture in a disposable QEMU guest.

The only replacement is the origin TCP destination in a transient systemd
drop-in. Upstream header, path and TLS handling, the worker, private Unix
socket, Caddy, credential isolation and content negotiation stay enabled.
"""
import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import contextlib
import gzip
import hashlib
import http.client
import http.server
import json
import os
from pathlib import Path
import ssl
import subprocess
import tempfile
import threading
import time
from urllib.parse import urlsplit

import yaml

from deployment_vm import app, check, require_lab, svc
import downloads as d
import portal


class Origin(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        lab = self.server
        lab.calls.append(self.path)
        assert set(k.lower() for k in self.headers) == {"user-agent", "host", "accept-encoding"}
        assert self.headers["User-Agent"] == "OneVPN-rules"
        assert self.path in lab.data
        data = lab.data[self.path]
        if lab.failure:
            self.send_response(302)
            self.send_header("Location", "/never-follow")
            data = b""
        else:
            self.send_response(200)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


@contextlib.contextmanager
def origin(settings, data):
    unit = svc.DOWNLOAD_SERVICE
    path = Path("/run/systemd/system") / (unit + ".d")
    override = path / "onevpn-qa.conf"
    assert not path.is_symlink() and not path.exists()

    def ctl(*args):
        subprocess.run(["systemctl", *args], check=True, timeout=40)

    with http.server.ThreadingHTTPServer(("127.0.0.1", 0), Origin) as server, \
            tempfile.TemporaryDirectory(dir="/run") as tmp:
        server.calls, server.failure, server.data = [], False, data
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(settings["cert"], settings["key"])
        server.socket = tls.wrap_socket(server.socket, server_side=True)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        fixture = Path(tmp) / "rules.py"
        fixture.write_text(f"""import http.client, runpy
connect = http.client.HTTPSConnection.__init__
def local(self, host, timeout):
    assert host == 'raw.githubusercontent.com'
    connect(self, 'onevpn.test', {server.server_port}, timeout=timeout)
http.client.HTTPSConnection.__init__ = local
runpy.run_path('/opt/onevpn/downloads.py', run_name='__main__')
""", encoding="ascii")
        fixture.chmod(0o644)
        fixture.parent.chmod(0o755)
        path.mkdir()
        try:
            override.write_text(f"[Service]\nExecStart=\nExecStart=/usr/bin/python3 -I -B {fixture}\n")
            ctl("daemon-reload")
            ctl("stop", unit)
            yield server, lambda: ctl("stop", unit)
        except Exception:
            print("origin requests received", len(server.calls), flush=True)
            raise
        finally:
            ctl("stop", unit)
            override.unlink(missing_ok=True)
            path.rmdir()
            ctl("daemon-reload")
            server.shutdown()


def run(snapshot):
    cfg, account = app.read_state()
    assert cfg["host"] == "onevpn.test" and cfg["cert"] == "/root/lab.crt" and cfg.get("ads", True)
    people = [account, *account["devices"].values()]
    assert len(people) >= 2
    check()
    files, expected = {}, {}
    for name, source in d.RULES.items():
        for text in (False, True):
            suffix = ".list" if text else ".mrs"
            raw = (snapshot / (source.replace("/", "-") + suffix)).read_bytes()
            files[urlsplit(d.GEO_BASE).path + "/" + source + suffix] = raw
            expected[name, text] = d.encode_rules(source, raw, text)

    def request(path, plain, code=200, tag=None):
        agent = "Shadowrocket/2.2 CFNetwork" if plain else "clash.meta/1.19"
        headers = {"Accept-Encoding": "gzip", "User-Agent": agent, "Cookie": "test",
                   "Referer": "https://onevpn.test/", "Authorization": "Bearer dummy"}
        if tag:
            headers["If-None-Match"] = tag
        with contextlib.closing(http.client.HTTPSConnection(cfg["host"], cfg["ports"]["web"], timeout=30)) as conn:
            conn.request("GET", path, headers=headers)
            with conn.getresponse() as res:
                assert res.status == code, (res.status, code, res.getheader("X-OneVPN-Reason"), plain, bool(tag))
                body = res.read()
                if code != 200:
                    assert not body
                    return
                size = len(body)
                if res.getheader("Content-Encoding") == "gzip":
                    assert plain
                    body = gzip.decompress(body)
                return body, res.headers, size

    def visit(token, name, plain):
        path = portal.rules_path(token) + name
        start = time.monotonic()
        body, headers, size = request(path + "?unused=1", plain)
        sec = round(time.monotonic()-start, 3)
        assert body == expected[name, plain]
        assert headers.get_content_type() == ("text/plain" if plain else "application/octet-stream")
        assert "User-Agent" in ",".join(headers.get_all("Vary")) and "private" in headers["Cache-Control"]
        if plain:
            assert headers["Content-Encoding"] == "gzip" and size < len(body)
        assert headers["ETag"]
        request(path, plain, 304, headers["ETag"])
        return dict(name=name, plain=plain, size=len(body), received=size, seconds=sec,
                    sha256=hashlib.sha256(body).hexdigest())

    with origin(cfg, files) as (lab, stop):
        for i, who in enumerate(people[:2]):
            token = who["token"]
            sub = "/s/" + token + "/clash.yaml"
            body = request(sub, False)[0]
            assert request(sub, True)[0] == body
            providers = yaml.safe_load(body)["rule-providers"]
            for name in d.RULES:
                row = providers[name]
                assert row["url"] == app.p.web_origin(cfg) + portal.rules_path(token) + name
                assert row["proxy"] == "DIRECT" and token not in row["url"]
            assert bool(lab.calls) == bool(i)
            with ThreadPoolExecutor(max_workers=8) as pool:
                jobs = [pool.submit(visit, token, key, text) for text in (True, False) for key in d.RULES]
                print(json.dumps([job.result() for job in jobs], separators=(",", ":")), flush=True)
            assert Counter(lab.calls) == Counter(files.keys())
        stop()
        lab.failure = True
        path = portal.rules_path(token) + app.p.CN_SITE
        request(path, True, 503)
        request(path, True, 503)
        assert len(lab.calls) == len(files)+1 and lab.calls[-1].endswith("/geosite/cn.list")
        lab.failure = False
        assert request(path, False)[0] == expected[app.p.CN_SITE, False]
    check()
    print("PASS real TLS, active socket, 2 identities, 8 representations, ETags, retry and no redirects")


if __name__ == "__main__":
    require_lab()
    args = argparse.ArgumentParser()
    args.add_argument("--disposable-qemu", action="store_true", required=True)
    args.add_argument("--snapshot", type=Path, required=True)
    opts = args.parse_args()
    if not __debug__ or os.uname().nodename != "onevpn-lab" or os.getenv("GITHUB_ACTIONS"):
        raise SystemExit("requires disposable QEMU")
    os.umask(0o077)
    run(opts.snapshot)
