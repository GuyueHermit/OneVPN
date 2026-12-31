"""Client IPv6 transitions on an installed full-mode QEMU fixture. No public endpoints."""
import contextlib
import copy
import io
import os
import sys
from unittest.mock import patch

import yaml

from deployment_vm import app, check, cli, d, require_lab, snapshot, svc
from migration_vm import ids
from network_vm import fetch, peer, run
from patch_vm import safety


def docs(tokens):
    return [yaml.safe_load(fetch(t, "clash.yaml")) for t in tokens]


def stable_files():
    return {k: (svc.LIVE / k).read_bytes() for k in ("server.json", "wg.conf", "client.ovpn", "hop.json")}


def inject(tokens, before):
    """Fail on both sides of the transaction boundary."""
    initial = snapshot()
    core = ids()[0]
    def fail(*args, **kwargs):
        assert d.JOURNAL.exists() and d.current() != initial[0]
        assert app.read_state()[0]["client_ipv6"] == "dual"
        raise RuntimeError("injected-after-switch")

    for setter, expected, message in (
            (patch.object(app.p, "CREDENTIAL_LIMIT", 16000), ValueError, "预算"),
            (patch.object(svc, "health", fail), RuntimeError, "injected-after-switch")):
        with patch.object(sys, "argv", ["onevpn", "subscription", "--client-ipv6", "dual"]), \
                patch.dict(os.environ), contextlib.redirect_stdout(io.StringIO()), setter:
            try:
                app.main()
            except expected as exc:
                assert message in str(exc)
            else:
                raise AssertionError("missing injected error")
        check(initial)
        assert ids()[0] == core and docs(tokens) == before
    print("PASS capacity refusal and post-switch health rollback, core and both subscriptions intact", flush=True)


def exercise(egress, revoked):
    cli("egress", egress)
    cfg, cred = app.read_state()
    assert cfg["egress"] == egress and cfg["client_ipv6"] == "auto"
    tokens = [cred["token"], peer("ipv6phone")]
    core = ids()[0]
    assert core
    before = docs(tokens)
    assert before[0]["proxies"] != before[1]["proxies"]
    files = stable_files()
    for mode in ("legacy", "auto", "dual", "ipv4", "auto"):
        current, old = app.read_state()
        initial = snapshot()
        services = ids()
        command = ["subscription", "--client-ipv6", mode]
        previous = current.get("client_ipv6", "legacy")
        plan = run("onevpn", *command, "--plan")
        assert f"{previous} → {mode}" in plan and "只重启订阅服务" in plan
        assert f"sudo onevpn subscription --client-ipv6 {previous} --plan" in plan
        assert all(t not in plan for t in [*tokens, revoked]) and "/s/" not in plan
        assert old == cred and services == ids() and snapshot() == initial
        if previous == "legacy" and egress == "ipv4":
            assert "dns.ipv6  false → true" in plan and "dns.default-nameserver" in plan
            for line in plan.splitlines():
                if line.startswith(("客户端 IPv6 策略", "  原策略", "  ipv6 ", "  dns.", "DNS 引导切换",
                                    "仅回退客户端", "  sudo onevpn subscription --client-ipv6",
                                    "代理出口、", "应用后请在使用", "需要加载新配置")):
                    assert not any(t in line for t in (*tokens, revoked, "onevpn.test", "/s/"))
                    print(line)
        cli(*command)
        target = dict(cfg, client_ipv6=mode)
        if mode == "legacy":
            del target["client_ipv6"]
        assert app.read_state() == (target, cred)
        assert ids()[0] == core and files == stable_files()
        assert not d.JOURNAL.exists()
        profiles = docs(tokens)
        for expected, actual in zip(copy.deepcopy(before), profiles):
            enabled = egress != "ipv4" if mode == "legacy" else mode != "ipv4"
            expected["ipv6"] = expected["dns"]["ipv6"] = enabled
            if mode == "dual":
                expected["dns"]["fake-ip-range6"] = "fdfe:dcba:9876::1/64"
            if mode == "legacy":
                expected["dns"]["default-nameserver"] = [
                    "https://223.5.5.5/dns-query", "https://223.6.6.6/dns-query"]
            assert actual == expected
        fetch(revoked, "clash.yaml", 404)
        stable = snapshot()
        services = ids()
        cli(*command)
        assert services == ids() and stable == snapshot()
    check()
    print("PASS", egress, "five previews, changes and repeats, both identities, revoked URL, native files", flush=True)
    if egress == "ipv4":
        inject(tokens, before)


def main():
    require_lab()
    safety()
    if not __debug__ or os.getenv("GITHUB_ACTIONS") or sys.argv[2:]:
        sys.exit("use a disposable, installed OneVPN lab with assertions enabled")
    os.umask(0o077)
    cfg, cred = app.read_state()
    assert not cred.get("devices") and {"wg", "ovpn", "hy2"} <= set(cfg["nodes"])
    assert cfg["egress"] == "ipv4" and cfg["client_ipv6"] == "auto" and cfg["hy2_hop"]
    check()
    cli("device", "add", "revoked")
    revoked = peer("revoked")
    cli("device", "remove", "revoked")
    cli("device", "add", "ipv6phone")
    for family in ("dual", "ipv6", "ipv4"):
        exercise(family, revoked)
    cli("device", "remove", "ipv6phone")
    check()
    restored, account = app.read_state()
    assert restored == cfg and not account.get("devices")
    assert {k: v for k, v in account.items() if k != "devices"} == {k: v for k, v in cred.items() if k != "devices"}
    print("PASS original configuration and main account restored", flush=True)


if __name__ == "__main__":
    main()
