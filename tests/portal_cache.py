"""O02. Exercise the browser's actual shared asset cache against a local Caddy."""
import contextlib
import hashlib
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
from urllib.parse import urlsplit

from playwright.sync_api import sync_playwright
import smoke
import portal
import profiles as p

UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/133.0"


@contextlib.contextmanager
def serve(root, web, port):
    web["apps"]["http"]["servers"]["subscription"]["listen"] = [f"{smoke.IP}:{port}"]
    (root / "local.json").write_text(json.dumps(web), encoding="utf-8")
    env = dict(os.environ, XDG_CONFIG_HOME=str(root), XDG_DATA_HOME=str(root), APPDATA=str(root))
    proc = subprocess.Popen([smoke.C, "run", "--config", "local.json"], env=env, cwd=root,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        smoke.wait_ready(port, [proc])
        yield
    finally:
        proc.terminate()
        proc.wait(timeout=8)


def web_config(root, port, token, label):
    config = dict(host=smoke.IP, ports=dict(p.PORTS, web=port), nodes=["ss"], ads=label)
    cred = dict(ss=p.random_key(), pw={}, uuid={}, token=token)
    cert, key = [(root / n).read_text() for n in ("cert.pem", "key.pem")]
    _, web, docs = p.documents(config, cred, cert, key)
    smoke.local_assets(web, root / "assets")
    return web, docs


def visit(page, url, ads, script=True):
    response = page.goto(url, wait_until="load")
    assert response.status == 200 and "no-store" in response.headers["cache-control"]
    assert response.headers["referrer-policy"] == "no-referrer"
    assert "script-src '" + portal.COPY_HASH in response.headers["content-security-policy"]
    assert ("广告过滤" if ads else "过滤已关") in page.locator("body").text_content()
    assert page.evaluate('document.documentElement.classList.contains("enhanced")') == script
    assert page.evaluate("getComputedStyle(document.body).marginTop") == "0px"
    if script:
        assert page.evaluate("""async urls => {
            for(const src of urls){
                const img = new Image();
                img.src = src;
                await img.decode();
                if(!img.naturalWidth) return false;
            }
            return true;
        }""", [portal.MARK, portal.MASCOT, portal.BREEZE, portal.FAVICON])
    else:
        assert page.locator(".panel:visible").count() == 5
    return page.evaluate("""() => performance.getEntriesByType("resource")
       .filter(r => new URL(r.name).pathname.startsWith("/assets/"))
       .map(r => [r.transferSize, r.encodedBodySize])""")


def run(browser, root):
    host, port = smoke.IP, smoke.pick(set())
    smoke.test_certificates(root, host)
    token = secrets.token_urlsafe(24)
    base = f"https://{host}:{port}"
    url = base + "/s/" + token + "/clash.yaml"
    web, docs = web_config(root, port, token, True)
    update, _ = web_config(root, port, token, False)
    options = dict(ignore_https_errors=True, user_agent=UA)
    ctx = browser.new_context(**options)
    errors = []

    def inspect(request):
        if urlsplit(request.url).hostname != host or request.headers.get("referer"):
            errors.append("unexpected origin or referrer")

    ctx.on("request", inspect)
    live = root / "assets"
    saved = root / "offline"
    try:
        page = ctx.new_page()
        page.set_default_timeout(8000)
        with serve(root, web, port):
            cold = visit(page, url, True)
            assert cold
            for name in portal.ASSETS:
                reply = ctx.request.get(base + "/assets/" + name)
                assert reply.status == 200
                assert reply.headers["cache-control"] == "public, max-age=31536000, immutable"
                assert reply.headers["referrer-policy"] == "no-referrer"
                assert reply.headers["content-type"] == portal.MIME[name.split(".")[-1]]
                assert hashlib.sha256(reply.body()).hexdigest() == name.split(".")[0]
                assert token.encode() not in reply.body()
                assert ctx.request.post(base + "/assets/" + name).status == 404
            reply = ctx.request.get(url, headers={"User-Agent": "Mihomo", "Accept": "*/*"})
            assert reply.text() == docs["clash.yaml"] and "no-store" in reply.headers["cache-control"]
            for forbidden in ("/", "/assets/", "/assets/local.json", "/s/wrong/clash.yaml", "/assets/%2e%2e/key.pem"):
                assert ctx.request.get(base + forbidden).status == 404
            live.rename(saved)
            try:
                assert ctx.request.get(base + portal.SCRIPT).status == 404
                hot = visit(page, url + "?repeat=1", True)
            finally:
                saved.rename(live)
            assert not errors
        # Reuse the same private URL. Both an upgrade and its rollback have
        # to load a fresh private document from the network.
        with serve(root, update, port):
            visit(page, url, False)
        with serve(root, web, port):
            visit(page, url, True)
            assert not errors
            plain = browser.new_context(**options, java_script_enabled=False)
            try:
                visit(plain.new_page(), url, True, script=False)
            finally:
                plain.close()
            js = live / Path(portal.SCRIPT).name
            js.write_bytes(b"document.body.dataset.unverified = 'yes'")
            bad = browser.new_context(**options)
            try:
                check = bad.new_page()
                check.goto(url)
                assert check.locator("body").get_attribute("data-unverified") is None
                assert not check.evaluate('document.documentElement.classList.contains("enhanced")')
            finally:
                bad.close()
        print("PASS cold, cached without source, private reload, rollback, no script and SRI",
              "resource transfer bytes", sum(r[0] for r in cold), sum(r[0] for r in hot))
    finally:
        ctx.close()


if __name__ == "__main__":
    with sync_playwright() as pw:
        for name in sys.argv[1:] or ["chromium"]:
            engine = getattr(pw, name).launch()
            try:
                with tempfile.TemporaryDirectory() as folder:
                    run(engine, Path(folder).resolve())
            finally:
                engine.close()
