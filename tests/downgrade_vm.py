"""Observe a deliberate downgrade in a disposable QEMU lab, never a production procedure."""
import copy
import hashlib
import http.client
import json
from pathlib import Path
import pwd
import sys
import yaml

from deployment_vm import app, check, cli, d, require_lab, snapshot, svc
from identity_vm import profiles, hy2, verify
from network_vm import fetch, run
from patch_vm import CACHE, safety
import downloads
import portal


PINS = {"v2.5.6": "c9339390e8e2678d4b5cbb1d17ee72f26de0832b4bb612cc5f3e72bd2b91729b",
        "v2.6.7": "c477fa1dfcacec77818260be69290d207b3e63663d8366cb8e63dea8642578c9"}


def without_naive(cred):
    result = copy.deepcopy(cred)
    for entry in (result, *result["devices"].values()):
        entry["pw"].pop("naive", None)
    return result


def cached(response_code, size=0):
    cfg, cred = app.read_state()
    c = http.client.HTTPSConnection(cfg["host"], cfg["ports"]["web"], timeout=10)
    try:
        c.request("HEAD", "/s/" + cred["token"] + "/windows")
        result = c.getresponse()
        assert result.status == response_code, (response_code, result.status)
        if size:
            assert int(result.getheader("Content-Length")) == size
        assert not result.read()
    finally:
        c.close()


def public_assets(enabled):
    cfg, _ = app.read_state()
    for name in portal.ASSETS:
        c = http.client.HTTPSConnection(cfg["host"], cfg["ports"]["web"], timeout=8)
        try:
            c.request("GET", "/assets/" + name)
            reply = c.getresponse()
            assert reply.status == (200 if enabled else 404), reply.status
            if enabled:
                assert hashlib.sha256(reply.read()).hexdigest() == name.split(".")[0]
        finally:
            c.close()


def fixture():
    # Materialize the systemd cache and seed a synthetic, offline HEAD-only
    # response. No actual packages or upstream requests are used here.
    root = downloads.directory()
    assert not list(root.glob("*.pkg"))
    cached(503)
    d.ctl("stop", svc.DOWNLOAD_SERVICE)
    body = b"MZ" + b"onevpn-test-file" * 32
    header = json.dumps(["1.2.3", hashlib.sha256(body).hexdigest(), len(body)]).encode()
    file = downloads.directory()/"windows.pkg"
    with file.open("xb") as f:
        f.write(header.ljust(downloads.HEADER) + body)
    file.chmod(0o644)
    cached(200, len(body))
    return len(body)


def main(old, bundle):
    require_lab()
    safety()
    assert bundle.is_file() and not bundle.is_symlink()
    assert hashlib.sha256(bundle.read_bytes()).hexdigest() == PINS[old]
    assert run("bash", bundle, "--version").strip().split()[-1] == old
    assert app.VERSION in run("onevpn", "--version")
    check()
    assert app.read_state()[1]["devices"] and app.read_state()[0]["egress"] == "ipv4"
    run("bash", "OneVPN.sh", *CACHE, "--mode", "recommended")
    cli("subscription", "--client-ipv6", "dual")
    cli("cache", "quota", "128")
    size = fixture()
    baseline, cred = app.read_state()
    assert baseline["naive"] and baseline["client_ipv6"] == "dual"
    tokens = [cred["token"], *[v["token"] for v in cred["devices"].values()]]
    nodes = profiles()
    verify([hy2(n) for n in nodes.values()])
    assets = {k: d.fingerprint(portal.ROOT/k) for k in portal.ASSETS}
    public_assets(True)
    quota = d.fingerprint(downloads.QUOTA)
    before = snapshot()
    command = ["bash", bundle, *CACHE]
    plan = run(*command, "--plan")
    assert all(token not in plan for token in tokens)
    check(before)
    print("PASS read-only downgrade preview", old, flush=True)
    run(*command)
    assert old in run("onevpn", "--version")
    check()
    then, changed = app.read_state()
    assert changed == (cred if old == "v2.6.7" else without_naive(cred))
    assert then["host"] == baseline["host"] and then["ports"]["web"] == baseline["ports"]["web"]
    for key in ("trojan", "reality", "hy2"):
        assert then["ports"][key] == baseline["ports"][key]
    assert then.get("hy2_hop") == baseline.get("hy2_hop")
    assert bool(then.get("naive")) == (old == "v2.6.7")
    assert all(yaml.safe_load(fetch(token, "clash.yaml"))["ipv6"] is False for token in tokens)
    assert assets == {k: d.fingerprint(portal.ROOT/k) for k in portal.ASSETS}
    assert quota == d.fingerprint(downloads.QUOTA)
    public_assets(False)
    try:
        pwd.getpwnam("onevpn-web")
    except KeyError:
        # Both legacy servers unconditionally require the NSS lookup.
        # Preserve the known failure as evidence. Check the very same cache
        # object before and after upgrading to the fixed implementation.
        cached(502)
        assert downloads.cached(downloads.directory()/"windows.pkg", "windows")[2] == size
        print("KNOWN FAILURE", old, "no dynamic user in NSS, cached HEAD returned 502", flush=True)
    else:
        cached(200, size)
        print("PASS", old, "cached HEAD with dynamic user in NSS", flush=True)
    verify([hy2(n) for n in nodes.values()])
    print("PASS", old, "HY2, common identities, endpoints, original links, inactive assets and quota",
          "client field", then.get("client_ipv6"), "naive identity retained", changed == cred, flush=True)
    run("bash", "OneVPN.sh", *CACHE)
    check()
    assert app.VERSION in run("onevpn", "--version")
    current, after = app.read_state()
    assert after == changed and current.get("client_ipv6") == then.get("client_ipv6")
    assert all(yaml.safe_load(fetch(t, "clash.yaml"))["ipv6"] == (current.get("client_ipv6") == "dual") for t in tokens)
    assert d.fingerprint(downloads.QUOTA) == quota and downloads.limit() == 128 << 20
    assert all(d.fingerprint(portal.ROOT/k) == h for k, h in assets.items())
    public_assets(True)
    cached(200, size)
    assert downloads.inventory(downloads.directory(), external=True)["used"] == size + downloads.HEADER
    verify([hy2(n) for n in nodes.values()])
    cli("cache", "clean")
    cli("cache", "quota", "1024")
    print("PASS re-upgrade", old, "identities and cache quota, client field", current.get("client_ipv6"),
          "Naive", bool(current.get("naive")), flush=True)


if __name__ == "__main__":
    if len(sys.argv) != 4 or sys.argv[2] not in PINS:
        sys.exit("usage: --disposable-qemu {v2.5.6,v2.6.7} /root/PINNED/OneVPN.sh")
    main(sys.argv[2], Path(sys.argv[3]))
