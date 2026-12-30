"""Upgrade a real v2.5.6 or v2.6.7 lab install, including a failed first attempt."""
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
from subscription_paths import RETIRED
import exposure
import portal


def environment():
    return (run("nft", "-nn", "list", "table", "inet", exposure.NFT),
            run("ufw", "show", "added"), perf.limits(), app.bbr.current(),
            run("ip", "-4", "route"), run("ip", "-6", "route"))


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


def main():
    require_lab()
    safety()
    check()
    old_version = run("onevpn", "--version").strip().split()[-1]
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
    assert not any((svc.LIVE / name).exists() for name in RETIRED)
    for token in tokens:
        for name in RETIRED:
            fetch(token, name, 404)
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
