"""O02. Compare two real renderers with identical ephemeral inputs and local HTTPS."""
import argparse
import contextlib
import csv
import hashlib
import http.client
import importlib.util
import json
import os
from pathlib import Path
import ssl
import subprocess
import sys
import tempfile

import smoke
import profiles as p
import portal

PIN = {"profiles": "e58e74f90d4e99ef7579d58888b4181cb69c2a569ca7b3b0ff467e6924e8fe07",
       "portal": "de6832e57303582bc8be5b2b97f5fc3e8e29322a52746133ebcc67afc972bd57",
       "downloads": "5ad7551efd34de095e68b1d3ceb7cfb113443858136218b122303904071db1ea"}


def baseline(root):
    saved = {key: sys.modules[key] for key in PIN}
    try:
        for name in ("downloads", "portal", "profiles"):
            source = (root / (name + ".py")).read_bytes().replace(b"\r\n", b"\n")
            if hashlib.sha256(source).hexdigest() != PIN[name]:
                raise ValueError("expected the unmodified v2.6.7 sources")
            module = importlib.util.module_from_spec(importlib.util.spec_from_loader(name, loader=None))
            sys.modules[name] = module
            exec(compile(source, name + ".py", "exec"), vars(module))
        return sys.modules["profiles"]
    finally:
        sys.modules.update(saved)


def payload(root, port, web, token, legacy):
    # Fetch a complete page including the favicon. Do not count TLS, HTTP
    # headers or transport retransmissions. Browser cache behaviour is checked
    # independently by portal_cache.py in all three browsers.
    web["apps"]["http"]["servers"]["subscription"]["listen"] = [f"{smoke.IP}:{port}"]
    if not legacy:
        smoke.local_assets(web, root / "assets")
    (root / "local.json").write_text(json.dumps(web))
    proc = subprocess.Popen([smoke.C, "run", "--config", "local.json"], cwd=root,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                            env=dict(os.environ, XDG_CONFIG_HOME=str(root), XDG_DATA_HOME=str(root), APPDATA=str(root)))
    try:
        smoke.wait_ready(port, [proc])
        context = ssl.create_default_context(cafile=str(root / "root.pem"))
        base = "/s/" + token + "/"
        paths = [base + "clash.yaml", base + "import.css"]
        paths.extend([base + name for name in ("copy.js", "base.css")] if legacy else
                     ["/assets/" + name for name in portal.ASSETS])
        totals, cached = [], set()
        for _ in range(2):
            total = 0
            for path in paths:
                if path in cached:
                    continue
                with contextlib.closing(http.client.HTTPSConnection(smoke.IP, port, timeout=4, context=context)) as conn:
                    conn.request("GET", path, headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0)", "Accept": "text/html"})
                    reply = conn.getresponse()
                    body = reply.read()
                    assert reply.status == 200 and body
                    total += len(body)
                    if path.endswith(".yaml"):
                        assert b"<!doctype html>" in body
                    cache = reply.getheader("Cache-Control", "")
                    if "immutable" in cache:
                        assert path.startswith("/assets/") and token.encode() not in body
                        cached.add(path)
                    else:
                        assert "no-store" in cache and path.startswith(base)
            totals.append(total)
        return totals
    finally:
        proc.terminate()
        proc.wait(timeout=5)


def measure(root, old):
    smoke.test_certificates(root, smoke.IP)
    cert, key = [(root / n).read_text() for n in ("cert.pem", "key.pem")]
    pem = dict(certificate=cert, key=key)
    port = smoke.pick(set(p.PORTS.values()))
    ports = dict(p.PORTS, web=port)
    identity = p.credentials(smoke.IP, smoke.SB, smoke.OPENSSL, nodes=p.PROTOCOLS)
    identity["devices"] = {f"lab{i:02d}": p.new_device(i+3) for i in range(32)}
    p.credentials(smoke.IP, smoke.SB, smoke.OPENSSL, nodes=p.PROTOCOLS, existing=identity)
    for mode, protocols in (("lite", p.LITE), ("recommended", p.RECOMMENDED), ("full", p.NODES)):
        settings = dict(host=smoke.IP, ports=ports, nodes=list(protocols), egress="dual", hy2_hop=[23000, 23007])
        if mode != "lite":
            settings.update(naive=True, naive_port=15123)
        for count in (0, 1, 10, 32):
            account = dict(identity, devices=dict(list(identity["devices"].items())[:count]))
            for renderer in (old, p):
                legacy = renderer is old
                server, web, _ = renderer.documents(settings, account, cert, key)
                sizes, slots = renderer.estimate(settings, account, pem)
                fits = True
                for name, value in (("web.json", web), ("server.json", server)):
                    actual = renderer.compact(value).encode()
                    path = root / name
                    path.write_bytes(actual)
                    assert path.stat().st_size == sizes[name]
                    try:
                        assert renderer.credential_json(name, value).encode() == actual
                    except ValueError:
                        assert sizes[name] > renderer.budget(name)
                        fits = False
                size = sizes["web.json"]
                income = size
                if not legacy:
                    upgrade = dict(settings, portal_previous=sorted(portal.LEGACY.values()))
                    incoming = p.documents(upgrade, account, cert, key)[1]
                    income = len(p.compact(incoming).encode())
                cold, hot = payload(root, port, web, identity["token"], legacy)
                result = dict(mode=mode, devices=count, version="2.6.7" if legacy else "2.7.0",
                              server_bytes=sizes["server.json"], web_bytes=size,
                              web_free_bytes=renderer.budget("web.json") - size, fits=int(fits),
                              estimated_additional=slots, upgraded_web_bytes=income,
                              first_body_bytes=cold, repeat_body_bytes=hot)
                print(mode, count, result["version"], size, cold, hot, flush=True)
                yield result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline", required=True, type=Path)
    parser.add_argument("--csv", required=True, type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp, args.csv.open("w", newline="", encoding="utf-8") as out:
        writer = None
        for row in measure(Path(tmp), baseline(args.baseline)):
            if writer is None:
                writer = csv.DictWriter(out, fieldnames=list(row), lineterminator="\n")
                writer.writeheader()
            writer.writerow(row)
            out.flush()
