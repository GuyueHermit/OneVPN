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
from identity_vm import profiles, verify
from subscription_paths import RETIRED, check_links
from network_vm import fetch, run
from patch_vm import CACHE, safety
import downloads
import portal


PINS = {"v2.5.6": "c9339390e8e2678d4b5cbb1d17ee72f26de0832b4bb612cc5f3e72bd2b91729b",
        "v2.6.7": "c477fa1dfcacec77818260be69290d207b3e63663d8366cb8e63dea8642578c9",
        "v2.7.0": "775b7ed5c1b38934e49dfdd4d4821a1058595e7117fd5443a0f8d83a78678d8a"}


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


def exercise_version(original, revoked, revoked_token, *, legacy=None, returned=False):
    # First verify an actually usable live credential for each protocol.
    # A failing endpoint or a malformed profile must never prove revocation.
    current = profiles()
    assert original.keys() == current.keys()
    disabled = legacy == "v2.5.6"
    allowed = [n for entries in original.values() for n in entries
               if not (disabled and n["type"] == "naive")]
    assert {n["type"] for n in allowed} == {n["type"] for entries in current.values() for n in entries}
    assert all(len(nodes) == (3 if disabled else 5) for nodes in current.values())
    banned = [n for n in revoked if not (disabled and n["type"] == "naive")]
    assert len(banned) == (3 if disabled else 5)
    verify(allowed, banned)
    assert "discard" not in app.read_state()[1]["devices"]
    for name in ("clash.yaml", "windows", *RETIRED):
        fetch(revoked_token, name, 404)
    if legacy and not returned:
        # The two actual releases had additional filenames. Do not teach the
        # current server to serve them just to make this observation green.
        _, identity = app.read_state()
        for account in [identity, *identity["devices"].values()]:
            for filename in ("shadowrocket.yaml", "clash-ads.yaml"):
                assert yaml.safe_load(fetch(account["token"], filename))["proxies"]
    else:
        check_links()
    print("PASS", app.VERSION if returned else legacy or app.VERSION, "original links and working transports", len(allowed),
          "revoked transports rejected", len(banned), flush=True)


def previous_patch(bundle):
    """Active + removed users, both native files, a guarded route and the same cached object."""
    from migration_vm import environment
    run("bash", "OneVPN.sh", *CACHE, "--only", "wg,ovpn,hy2,https,naive", "--ufw",
        "--hy2-hop", "23000-23007", "--egress", "ipv4")
    cli("subscription", "--client-ipv6", "dual")
    cli("cache", "quota", "128")
    size = fixture()
    assert "discard" not in profiles()
    cli("device", "add", "discard")
    removed = profiles()["discard"]
    token = app.read_state()[1]["devices"]["discard"]["token"]
    assert len(removed) == 5
    verify(removed)
    cli("device", "remove", "discard")
    before, credentials = app.read_state()
    assert credentials["devices"] and "discard" not in credentials["devices"]
    tokens = [credentials["token"], *(e["token"] for e in credentials["devices"].values())]
    native = {name: d.fingerprint(svc.LIVE/name) for name in ("wg.conf", "client.ovpn")}
    network, config, limit = environment(), profiles(), d.fingerprint(downloads.QUOTA)
    assert len(config["main"]) == 6 and all(len(config[name]) == 5 for name in credentials["devices"])
    original = [n for group in config.values() for n in group]

    def policy(settings):
        return {k: v for k, v in settings.items() if k != "portal_previous"}

    for version, installer in ((app.VERSION, None), ("v2.7.0", bundle), (app.VERSION, "OneVPN.sh")):
        if installer:
            command = ["bash", installer, *CACHE]
            start = snapshot()
            plan = run(*command, "--plan")
            assert all(t not in plan for t in [token, *tokens])
            check(start)
            run(*command)
        check()
        assert version == run("onevpn", "--version").strip().split()[-1]
        cfg, now = app.read_state()
        assert now == credentials and profiles() == config and network == environment()
        assert policy(cfg) == policy(before)
        assert all(d.fingerprint(svc.LIVE/n) == h for n, h in native.items())
        assert d.fingerprint(downloads.QUOTA) == limit and downloads.limit() == 128 << 20
        check_links()
        for t in tokens:
            doc = yaml.safe_load(fetch(t, "clash.yaml"))
            assert doc["ipv6"] is True
            assert doc["rules"][-1] == ("MATCH,OneVPN" if version == "v2.7.0" else "MATCH,REJECT")
        for filename in ("clash.yaml", "windows", *RETIRED):
            fetch(token, filename, 404)
        public_assets(True)
        cached(200, size)
        verify(original, removed)
        print("PASS", version, "same WG and OpenVPN files, network, settings, quota and cache, served",
              len(original), "revoked", len(removed), flush=True)
    cli("cache", "clean")
    cli("cache", "quota", "1024")
    check()


def main(old, bundle):
    require_lab()
    safety()
    assert bundle.is_file() and not bundle.is_symlink()
    assert hashlib.sha256(bundle.read_bytes()).hexdigest() == PINS[old]
    assert run("bash", bundle, "--version").strip().split()[-1] == old
    assert app.VERSION in run("onevpn", "--version")
    check()
    assert app.read_state()[1]["devices"] and app.read_state()[0]["egress"] == "ipv4"
    if old == "v2.7.0":
        assert app.VERSION == "v2.7.1"
        return previous_patch(bundle)
    run("bash", "OneVPN.sh", *CACHE, "--mode", "recommended")
    cli("subscription", "--client-ipv6", "dual")
    cli("cache", "quota", "128")
    size = fixture()
    assert "discard" not in app.read_state()[1]["devices"]
    cli("device", "add", "discard")
    revoked = profiles()["discard"]
    revoked_token = app.read_state()[1]["devices"]["discard"]["token"]
    verify(revoked)
    cli("device", "remove", "discard")
    baseline, cred = app.read_state()
    assert baseline["naive"] and baseline["client_ipv6"] == "dual"
    tokens = [cred["token"], *[v["token"] for v in cred["devices"].values()]]
    nodes = profiles()
    exercise_version(nodes, revoked, revoked_token)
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
    exercise_version(nodes, revoked, revoked_token, legacy=old)
    print("PASS", old, "common identities, endpoints, original links, inactive assets and quota",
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
    assert current["host"] == baseline["host"] and current["ports"]["web"] == baseline["ports"]["web"]
    assert current["egress"] == then["egress"] == baseline["egress"]
    exercise_version(nodes, revoked, revoked_token, legacy=old, returned=True)
    if old == "v2.5.6":
        # Opting into Naive again must generate new identities. Restoring an
        # old credentials backup could undo a later device revocation.
        assert not current.get("naive")
        run("bash", "OneVPN.sh", *CACHE, "--mode", "recommended")
        check()
        reset, new = app.read_state()
        assert reset["naive"] and without_naive(new) == changed
        live = profiles()
        assert all(len(group) == 5 for group in live.values())
        lost = [n for group in nodes.values() for n in group if n["type"] == "naive"]
        assert len(lost) == 2*len(nodes)
        verify([n for group in live.values() for n in group], [*lost, *revoked])
        fetch(revoked_token, "clash.yaml", 404)
        cached(200, size)
        print("PASS explicit re-enable with fresh Naive identities and no revived devices", flush=True)
    cli("cache", "clean")
    cli("cache", "quota", "1024")
    print("PASS re-upgrade", old, "identities and cache quota, client field", current.get("client_ipv6"),
          "Naive before explicit re-enable", bool(current.get("naive")), flush=True)


if __name__ == "__main__":
    if len(sys.argv) != 4 or sys.argv[2] not in PINS:
        sys.exit("usage: --disposable-qemu {v2.5.6,v2.6.7,v2.7.0} /root/PINNED/OneVPN.sh")
    main(sys.argv[2], Path(sys.argv[3]))
