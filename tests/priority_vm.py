"""Run the same eleven release checks in separate v2.7.0 / candidate lab guests.

Copy this file alone to tests/ in the old checkout. It intentionally uses shared
interfaces. An old build returning 1 is evidence only when the matching FAIL
identifiers are present and all fixtures, final recovery and cleanup succeeded.
"""
import contextlib
import fcntl
import io
import os
from pathlib import Path
import subprocess as sp
import sys
import tempfile
from unittest.mock import patch

import yaml

from deployment_vm import app, check, cli, d, require_lab, svc
from recovery_vm import expired
from test_onevpn import config
from test_kernel import KernelTests
import exposure as fw
import kernel
import profiles as p


def routing():
    # Models Mihomo's documented skip-on-unsupported behavior. Cross-check
    # actual packets separately with udp_routing_vm.py.
    rules = p.profile([{"name": p.PROTOCOLS["https"], "udp": False}])["rules"]
    yield "R01", rules[-2:] == ["MATCH,OneVPN", "MATCH,REJECT"]
    domains = [r for r in p.split_rules() if r.endswith(",OneVPN") and not r.startswith("MATCH,")]
    assert domains and all(r in rules for r in domains)
    yield "R02", all(rules[rules.index(r)+1] == r.rsplit(",", 1)[0]+",REJECT" for r in domains)

    settings = config("--only", "ss,https")
    cred = p.credentials(settings["host"], None, nodes=settings["nodes"])
    cred["devices"] = {"unit": p.new_device(3)}
    p.credentials(settings["host"], None, nodes=settings["nodes"], existing=cred)
    core, main = p.server_and_clients(settings, cred, "crt", "key")
    device, _, exports = next(p.device_profiles(settings, cred, "crt", "key", core, main))
    assert device["nodes"] == ["https"] and set(exports) == {"clash.yaml"}
    with contextlib.redirect_stdout(io.StringIO()) as out:
        app.show_checks(settings)
    profile = yaml.safe_load(exports["clash.yaml"])
    assert len(profile["proxies"]) == 1
    yield "R03", ("仅支持 TCP" in out.getvalue() and "独立设备" in out.getvalue()
                  and profile["rules"][-1] == "MATCH,REJECT")


def network():
    key, tag = "8443/tcp", "OneVPN-123456789abcdef0"
    outbound = ["ufw allow out 8443/tcp", "ufw allow from 192.0.2.0/24 port 8443 to any port 22 proto tcp"]
    scoped = ["ufw allow from 192.0.2.0/24 to any port 8443 proto tcp"]
    yield "N01", fw.matches(outbound+scoped, key) == scoped
    grant = f"ufw allow {key} comment '{tag}'"
    assert fw.owned([grant], key, tag)
    # Old mutators query 'show added'. Both versions can observe the missing
    # live grant through the independent, read-only inspection.
    def ufw(*cmd):
        return {("ufw", "show", "added"): grant, ("ufw", "status"): "Status: active"}[cmd]
    with patch.object(fw, "run", side_effect=ufw), patch.object(fw.shutil, "which", return_value="/sbin/ufw"), \
            patch.object(fw, "ufw_enabled", return_value=True, create=True), \
            patch.object(fw, "inspect_ufw", return_value=([grant], set())):
        drift = {"ufw": {key: tag}}
        assert fw.drift(drift, readonly=True)
        unloaded = fw.drift(drift).get("ufw:"+key, "").startswith("unloaded")
    yield "N02", unloaded


def confirmation():
    # Never touch a real bootloader. KernelTests redirects every path,
    # system command, health call, boot ID and session lookup.
    test = KernelTests()
    try:
        test.setUp()
        test.trial()
        test.login.return_value = True
        state = kernel.read_state()
        with patch.object(kernel, "text", return_value="601 0"), patch.dict(os.environ, SUDO_UID=state["uid"]):
            try:
                kernel.command("confirm", True)
            except RuntimeError:
                pass
        safe = kernel.read_state()["phase"] == "rollback" and not kernel.CUSTOM.exists()
    finally:
        test.doCleanups()
    return safe


def readers():
    cli("device", "add", "unit")
    with (d.DATA/"lock").open("rb") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        row = sp.run([svc.CLI, "device", "url", "unit"], capture_output=True, timeout=20)
    cli("device", "remove", "unit")
    return row.returncode != 0 and b"/s/" not in row.stdout + row.stderr


def limits():
    path = svc.UNITS / (svc.CORE + ".d")
    file = path/"lab-limits.conf"
    path.mkdir(mode=0o755)
    try:
        d.atomic(file, "[Service]\nMemoryMax=1G\nCPUQuota=150%\nLimitNOFILE=65535\n", 0o644, exclusive=True)
        svc.ctl("daemon-reload")
        loaded = svc.runtime_state(svc.CORE)
    finally:
        file.unlink(missing_ok=True)
        path.rmdir()
        svc.ctl("daemon-reload")
    check()
    return loaded[0] == "ok"


def unknown():
    token = app.read_state()[1]["token"]
    with patch.object(svc, "runtime_state", return_value=("unknown", "access")), \
            patch.object(sys, "argv", ["onevpn", "rotate-link"]), contextlib.redirect_stdout(io.StringIO()) as output:
        try:
            app.main()
        except RuntimeError as exc:
            honest = "已提交" in str(exc) or "已写入磁盘" in str(exc)
        else:
            honest = False
    assert token != app.read_state()[1]["token"]
    check()
    return honest and "本机检查通过" not in output.getvalue()


def revoke():
    cli("device", "add", "unit")
    cli("device", "add", "other")
    cfg, cred = app.read_state()
    cert = Path(cfg["cert"])
    valid = cert.read_bytes()
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder)/"expired.crt"
        expired(path)
        body = path.read_text()
        d.verify_chain(cfg["host"], body, expired=True)
        try:
            with (d.DATA/"lock").open("rb") as lock:
                fcntl.flock(lock, fcntl.LOCK_EX)
                originals = app.live_pem()
                for name, data in p.render(cfg, cred, body, originals["key"]).items():
                    d.atomic(svc.LIVE/name, data)
                svc.validate(svc.LIVE)
                svc.ctl("restart", svc.CORE, svc.WEB)
                cert.write_bytes(path.read_bytes())
            attempt = sp.run([svc.CLI, "device", "remove", "unit"], timeout=120, capture_output=True)
            remaining = app.read_state()[1]["devices"]
            assert remaining["other"] == cred["devices"]["other"]
            success = attempt.returncode == 0 and "unit" not in remaining
        finally:
            cert.write_bytes(valid)
    cli("renew")
    if "unit" in app.read_state()[1]["devices"]:
        cli("device", "remove", "unit")
    cli("device", "remove", "other")
    check()
    return success


def repair():
    name = next(k for k in app.portal.ASSETS if k.endswith(".js"))
    path = app.portal.ROOT/name
    assert path.read_bytes() == app.portal.ASSETS[name]
    path.unlink()
    try:
        attempt = sp.run([svc.CLI, "rotate-link"], timeout=160, capture_output=True)
        success = not attempt.returncode and path.is_file() and path.read_bytes() == app.portal.ASSETS[name]
    finally:
        if not path.exists():
            d.atomic(path, app.portal.ASSETS[name], 0o644, exclusive=True)
    if d.JOURNAL.exists():
        sp.run([svc.CLI, "renew"], timeout=120, capture_output=True)
    check()
    return success


def tests():
    yield from routing()
    yield from network()
    yield "D01", confirmation()
    yield "I05", readers()
    yield "I04", limits()
    yield "I03", unknown()
    yield "I01", revoke()
    yield "I02", repair()


if __name__ == "__main__":
    require_lab()
    os.umask(0o077)
    if (not __debug__ or os.uname().nodename != "onevpn-lab" or os.getenv("GITHUB_ACTIONS") or
            not Path("/root/ca.key").is_file()):
        sys.exit("Requires an isolated lab with a private test CA")
    cfg, account = app.read_state()
    assert cfg["cert"] == "/root/lab.crt" and cfg["key"] == "/root/lab.key" and "wg" in cfg["nodes"]
    assert not account.get("devices")
    check()
    results = {}
    for key, passed in tests():
        assert key not in results
        results[key] = passed
        print("PASS" if passed else "FAIL", key, flush=True)
    check()
    assert not app.read_state()[1].get("devices") and len(results) == 11
    print("COMPLETE", app.VERSION, len(results))
    sys.exit(int(not all(results.values())))
