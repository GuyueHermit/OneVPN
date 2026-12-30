"""Upgrade v2.5.6, v2.6.7 or v2.7.0 in the lab, including a failed first attempt."""
import contextlib
import io
import json
import os
import sys
from unittest.mock import patch

import yaml

from deployment_vm import app, check, cli, d, perf, require_lab, snapshot, svc
from network_vm import fetch, run
from identity_vm import profiles, hy2, verify
from patch_vm import CACHE, safety
from subscription_paths import RETIRED, check_links
import exposure
import portal


def environment():
    # Router advertisements renew independently of OneVPN. Compare each
    # route, including the presence of a live expiry, without freezing its TTL.
    ipv6 = json.loads(run("ip", "-j", "-6", "route"))
    for route in ipv6:
        if route.get("protocol") == "ra" and "expires" in route:
            assert route["expires"] > 0
            route["expires"] = "active"
    return (run("nft", "-nn", "list", "table", "inet", exposure.NFT),
            run("ufw", "show", "added"), perf.limits(), app.bbr.current(),
            run("ip", "-4", "route"), ipv6)


def ids():
    return [run("systemctl", "show", "-p", "InvocationID", "--value", unit).strip()
            for unit in (svc.CORE, svc.WEB)]


def attempt():
    def abort(*unused, **kw):
        assert d.JOURNAL.exists()
        assert all((portal.ROOT / name).exists() for name in portal.ASSETS)
        raise RuntimeError("after asset switch")

    with patch.object(sys, "argv", ["onevpn", "install", *CACHE]), patch.object(svc, "health", abort), \
            patch.dict(os.environ), contextlib.redirect_stdout(io.StringIO()):
        try:
            app.main()
        except RuntimeError as error:
            assert str(error) == "after asset switch"
        else:
            raise AssertionError("failure injection missed")


def from_270():
    """Exercise both directions of the 2.7.0 -> candidate activation boundary."""
    from pathlib import Path
    import hashlib
    import http.client

    before, creds = app.read_state()
    assert {"wg", "hy2", "https"} <= set(before["nodes"]) and before["egress"] == "ipv4"
    assert before["hy2_hop"] and before["client_ipv6"] == "auto" and len(creds["devices"]) == 1
    current = snapshot()
    initial = environment()
    tokens = [creds["token"], *[c["token"] for c in creds["devices"].values()]]
    keys = {t: fetch(t, "clash.yaml") for t in tokens}
    profiles_old = profiles()
    active = [n for entries in profiles_old.values() for n in entries if n["type"] in ("wireguard", "hysteria2")]
    assert len(active) == 4 and all(yaml.safe_load(v)["rules"][-1] == "MATCH,OneVPN" for v in keys.values())
    verify(active)
    native = (svc.LIVE/"wg.conf").read_bytes()

    def assets():
        files = {}
        for f in portal.ROOT.iterdir():
            assert not f.is_symlink() and f.is_file() and portal.valid_name(f.name)
            files[f.name] = (d.fingerprint(f), f.stat().st_mode)
        return files

    def public(names):
        with contextlib.closing(http.client.HTTPSConnection(before["host"], before["ports"]["web"], timeout=8)) as c:
            for name in names:
                c.request("GET", "/assets/"+name)
                reply = c.getresponse()
                body = reply.read()
                assert reply.status == 200 and hashlib.sha256(body).hexdigest() == Path(name).stem
                assert all(t.encode() not in body for t in tokens)

    saved = assets()
    public(saved)
    active_assets = set(json.loads((svc.DATA/"managed.json").read_bytes())["_assets"])
    assert active_assets <= saved.keys()
    # This field is web-only. The installer must keep exactly the previous
    # generation's immutable files for pages which were already open.
    expected = dict(before, portal_previous=sorted(active_assets - portal.ASSETS.keys()))
    command = ["bash", "OneVPN.sh", *CACHE]
    plan = run(*command, "--plan")
    assert all(t not in plan for t in tokens) and "刷新订阅" in plan and "无需重新导入" in plan
    assert current == snapshot() and saved == assets()
    attempt()
    assert not d.JOURNAL.exists()
    check(current)
    assert saved == assets()
    compared = environment()
    assert initial == compared, [i for i, (x, y) in enumerate(zip(initial, compared)) if x != y]
    assert "v2.7.0" in run("onevpn", "--version")
    assert all(fetch(t, "clash.yaml") == doc for t, doc in keys.items())
    check()
    public(saved)
    verify(active)
    print("PASS v2.7.0 preview and rollback restored programs, assets, links, network, WG and HY2", flush=True)

    summary = run(*command)
    assert "刷新订阅" in summary and app.VERSION in run("onevpn", "--version")
    check()
    assert app.read_state() == (expected, creds)
    assert (svc.LIVE/"wg.conf").read_bytes() == native
    assert profiles() == profiles_old and environment() == initial
    check_links()
    for token in tokens:
        rules = yaml.safe_load(fetch(token, "clash.yaml"))["rules"]
        assert rules[-2:] == ["MATCH,OneVPN", "MATCH,REJECT"]
        assert all(rules[i+1] == rule.rsplit(",", 1)[0] + ",REJECT"
                   for i, rule in enumerate(rules) if rule.endswith(",OneVPN"))
    assert assets().keys() == active_assets | portal.ASSETS.keys()
    public(active_assets | portal.ASSETS.keys())
    verify(active)
    print("PASS v2.7.0 upgrade updated main and device routing, preserved native profile and credentials", flush=True)
    first = ids()
    updated = assets()
    run(*command)
    check()
    assert first == ids() and updated == assets()
    assert app.read_state() == (expected, creds)
    print("PASS identical reinstall preserved service invocations, identities and assets")


def main():
    require_lab()
    safety()
    check()
    old_version = run("onevpn", "--version").strip().split()[-1]
    if old_version == "v2.7.0":
        return from_270()
    assert old_version in ("v2.6.7", "v2.5.6")
    before, creds = app.read_state()
    assert before["egress"] == "ipv4" and "client_ipv6" not in before and len(creds["devices"]) == 1
    initial = snapshot()
    system = environment()
    tokens = [creds["token"], *[obj["token"] for obj in creds["devices"].values()]]
    old = profiles()
    verify([hy2(nodes) for nodes in old.values()])
    saved = {}
    if old_version == "v2.6.7":
        saved = {(t, n): fetch(t, n) for n in portal.LEGACY for t in tokens}
    command = ["bash", "OneVPN.sh", *CACHE]
    plan = run(*command, "--plan")
    assert all(t not in plan for t in tokens)
    assert snapshot() == initial
    assert "clash.yaml" in plan and "重新导入" in plan
    attempt()
    assert snapshot() == initial and environment() == system and not d.JOURNAL.exists()
    assert not any((portal.ROOT / name).exists() for name in portal.ASSETS)
    assert old_version in run("onevpn", "--version") and profiles() == old
    assert all(fetch(t, n) == body for (t, n), body in saved.items())
    check()
    print("PASS", old_version, "plan and injected rollback after publishing files, services, links and identities", flush=True)
    before_ids = ids()
    run(*command)
    check()
    cfg, after = app.read_state()
    assert app.VERSION in run("onevpn", "--version")
    assert after == creds and cfg.get("client_ipv6", "legacy") == "legacy"
    for field in ("host", "ports", "nodes", "egress", "hy2_hop", "hy2_client", "naive_port", "ads", "health_check"):
        assert before.get(field) == cfg.get(field), field
    assert environment() == system
    assert all(fetch(t, n) == body for (t, n), body in saved.items())
    check_links()
    for token in tokens:
        doc = yaml.safe_load(fetch(token, "clash.yaml"))
        assert doc["ipv6"] is False and doc["dns"]["ipv6"] is False
    verify([hy2(nodes) for nodes in old.values()])
    print("PASS", old_version, "upgrade, policies, endpoints, live client, unchanged network, retained assets", len(saved),
          "service changes", [old != new for old, new in zip(before_ids, ids())], flush=True)
    baseline = ids()
    run(*command)
    check()
    assert ids() == baseline and (cfg, after) == app.read_state()
    assert not any((svc.LIVE / name).exists() for name in RETIRED)
    assert all(fetch(t, n) == body for (t, n), body in saved.items())
    result = json.loads(run("onevpn", "doctor", "--json"))
    assert result["exit_code"] == 0
    cli("subscription", "--client-ipv6", "auto")
    assert ids()[0] == baseline[0] and creds == app.read_state()[1]
    assert all(yaml.safe_load(fetch(t, "clash.yaml"))["ipv6"] is True for t in tokens)
    cli("subscription", "--client-ipv6", "legacy")
    assert ids()[0] == baseline[0] and creds == app.read_state()[1] and system == environment()
    assert all(yaml.safe_load(fetch(t, "clash.yaml"))["ipv6"] is False for t in tokens)
    check()
    print("PASS repeated install kept both services, auto and legacy preserved core, identities and host settings")


if __name__ == "__main__":
    main()
