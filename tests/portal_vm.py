"""HTTPS / Unix socket cache checks in a prepared disposable OneVPN QEMU guest only."""
import hashlib
import http.client
import json
import os
from pathlib import Path
import subprocess
import sys
import time
from urllib.parse import quote

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import downloads
import services


def data(key):
    magic = downloads.CLIENTS[key][2]
    raw = key.encode() * 75
    return raw + magic + bytes(508) if magic == downloads.DMG else magic + raw


def fixture_version(repo):
    if repo == downloads.ONECLASH:
        return "1.2.7"
    return "1.2.3.4" if repo in (downloads.KARING, downloads.MI) else "1.2.3"


def manifest():
    releases, bodies = {}, {}
    for key, (repo, fmt, _) in downloads.CLIENTS.items():
        version = fixture_version(repo)
        name = fmt.format(version)
        asset = data(key)
        api = f"https://api.github.com/repos/{repo}/releases/latest"
        release = releases.setdefault(api, dict(tag_name="v" + version, draft=False, prerelease=False, assets=[]))
        release["assets"].append(dict(state="uploaded", name=name, size=len(asset),
                                      digest="sha256:" + hashlib.sha256(asset).hexdigest()))
        bodies[f"https://github.com/{repo}/releases/download/v{version}/{name}"] = asset
    return {**bodies, **{url: json.dumps(value).encode() for url, value in releases.items()}}


def test(cfg, tokens):
    def get(name, code=200, *, token=tokens[0], method="GET", **headers):
        conn = http.client.HTTPSConnection(cfg["host"], cfg["ports"]["web"], timeout=9)
        try:
            conn.request(method, f"/s/{token}/{name}", headers=headers)
            response = conn.getresponse()
            assert response.status == code, (name, response.status, code)
            return response, response.read()
        finally:
            conn.close()

    get("speed", 404, token="wrong")
    get("speed", 403, **{"Sec-Purpose": "prefetch"})
    assert get("speed", method="HEAD")[0].getheader("Content-Length") == str(2 << 20)
    assert len(get("speed?sample=1")[1]) == 2 << 20
    for token in tokens:
        page = get("clash.yaml", token=token, Accept="text/html", **{"User-Agent": "Mozilla/5.0 (Macintosh)"})[1]
        assert b"<!doctype html>" in page and b"macos-fl-arm64" in page
        assert all((t.encode() in page) == (t == token) for t in tokens)
        assert ("oneclash://install-config?name=OneVPN&amp;url=" + quote("https://" + cfg["host"], safe="")).encode() in page
        assert ("flclash://install-config?url=" + quote("https://" + cfg["host"], safe="")).encode() in page
    get("unlisted", 404)
    get("windows/not-a-package", 404)
    for route, key in downloads.OFFICIAL.items():
        get(route, 404, token="wrong")
        get(route, 403, Purpose="prefetch")
        reply, body = get(route, 302)
        assert not body and reply.getheader("Referrer-Policy") == "no-referrer"
        assert reply.getheader("Location") == downloads.asset_url(key, fixture_version(downloads.ONECLASH))
    for key, (repo, fmt, _) in downloads.CLIENTS.items():
        get(key, 404, token="wrong")
        get(key, 403, Purpose="prefetch")
        get(key, 503, method="HEAD")
        head, result = get(key + "?unused=1", Cookie="offline-cookie", Referer="https://test.invalid/")
        assert result == data(key)
        assert head.getheader("X-OneVPN-Cache") == "verified"
        assert head.getheader("ETag") == '"' + hashlib.sha256(result).hexdigest() + '"'
        assert "no-store" in head.getheader("Cache-Control")
        version = fixture_version(repo)
        assert fmt.format(version) in head.getheader("Content-Disposition")
        assert repo + "/tree/v" + version in head.getheader("Link")
        check, body = get(key, token=tokens[-1], method="HEAD")
        assert not body and int(check.getheader("Content-Length")) == len(result)
        arm, part = get(key, 206, Range="bytes=2-35", **{"If-Range": head.getheader("ETag")})
        assert arm.getheader("Content-Range") == f"bytes 2-35/{len(result)}" and part == result[2:36]
        assert get(key, 206, token=tokens[-1], Range="bytes=-9")[1] == result[-9:]
        assert get(key, Range="bytes=2-35", **{"If-Range": '"changed"'})[1] == result
        get(key, 416, Range="bytes=990000-")
    print("PASS HTTPS, no prefetch, isolation, download, HEAD, ETag and Range", len(downloads.CLIENTS))


def main():
    if (sys.argv[1:] not in (["--disposable-qemu"], ["--disposable-qemu", "--pressure"],
                             ["--disposable-qemu", "--slow"]) or os.geteuid() or
            "QEMU" not in Path("/sys/class/dmi/id/sys_vendor").read_text()
            or not Path("/root/ca.crt").is_file()):
        sys.exit("Only for disposable OneVPN QEMU guests")
    state = json.loads((services.LIVE / "state.json").read_bytes())
    cfg = state["settings"]
    assert cfg["host"] == "onevpn.test"
    identities = state["credentials"]
    tokens = [identities["token"]] + [v["token"] for v in identities.get("devices", {}).values()]
    assert len(tokens) >= 2
    # Stub only the final HTTP client in the ephemeral download process. No
    # secrets are written to the test script, and no public requests are made.
    entry = Path("/run/onevpn-test-cache.py")
    unit = services.DOWNLOAD_SERVICE
    drop = Path("/run/systemd/system") / (unit + ".d")
    override = drop / "lab.conf"

    def ctl(*args):
        subprocess.run(["systemctl", *args], check=True, timeout=45)

    assert not drop.exists() and not entry.exists()
    assert not list(downloads.directory().glob("*")), "use an empty disposable fixture"
    pressure = "--pressure" in sys.argv
    payload = """import io, runpy, urllib.request
responses = %r
class Fake:
    def open(self, request, timeout):
        assert set(dict(request.header_items())) == {'User-agent'}
        return io.BytesIO(responses[request.full_url])
urllib.request.build_opener = lambda *args: Fake()
runpy.run_path('/opt/onevpn/downloads.py', run_name='__main__')
""" % manifest()
    if pressure:
        import portal_pressure
        payload = portal_pressure.payload()
    if "--slow" in sys.argv:
        import portal_slow
        payload = portal_slow.payload(manifest(), fixture_version(downloads.ONECLASH))
    drop.mkdir()
    try:
        entry.write_text(payload)
        entry.chmod(0o644)
        override.write_text(f"[Service]\nExecStart=\nExecStart=/usr/bin/python3 -I -B {entry}\n")
        ctl("daemon-reload")
        ctl("stop", unit)
        if pressure:
            portal_pressure.check(cfg, tokens, ctl)
        elif "--slow" in sys.argv:
            portal_slow.check(cfg, tokens, data)
        else:
            test(cfg, tokens)
            def cache(*args):
                return subprocess.check_output(["onevpn", "cache", *args], timeout=15, text=True)
            deadline = time.monotonic() + 5
            while True:
                snapshot = downloads.inventory(downloads.directory(), external=True)
                if snapshot["totals"].get("invalid") == len(downloads.CLIENTS):
                    break
                assert time.monotonic() < deadline, snapshot["totals"]
                time.sleep(.05)
            totals, n = snapshot["totals"], len(downloads.CLIENTS)
            assert totals["head"] == 2*n and totals["full"] == totals["partial"] == 2*n
            assert totals["unavailable"] == n and totals["complete"] == 4*n and totals["interrupted"] == 0
            assert totals["sent"] == sum(2*len(data(k))+43 for k in downloads.CLIENTS)
            assert all(row["failures"] == 0 for row in snapshot["usage"].values())
            assert len(snapshot["files"]) == len(downloads.CLIENTS)
            assert all(snapshot["usage"][key]["hits"] >= 3 for key in downloads.CLIENTS)
            assert str(snapshot["used"]) in cache("status")
            assert str(snapshot["used"]) in cache("clean", "--plan")
            assert len(list(downloads.ROOT.glob("*.pkg"))) == len(downloads.CLIENTS)
            assert str(snapshot["used"]) in cache("clean")
            assert "已清理 0 字节" in cache("clean")
            assert not list(downloads.ROOT.glob("*.pkg"))
            print("PASS systemd DynamicUser cache accounting, preview and idempotent clean")
    finally:
        override.unlink(missing_ok=True)
        drop.rmdir()
        ctl("stop", unit)
        ctl("clean", "--what=cache", unit)
        ctl("daemon-reload")
        entry.unlink(missing_ok=True)
    subprocess.run(["onevpn", "check"], stdout=subprocess.DEVNULL, check=True, timeout=90)


if __name__ == "__main__":
    main()
