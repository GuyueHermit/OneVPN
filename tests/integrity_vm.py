"""I02–I05/I09. Deployment consistency, shared resources and live identities in the lab."""
import contextlib
import fcntl
import io
import json
import os
import subprocess as sp
import sys
from unittest.mock import patch

from deployment_vm import app, check, cli, d, require_lab, snapshot, svc
from identity_vm import profiles, verify
from network_vm import fetch
from revocation_vm import wireguard


def command(*args, ok=False):
    result = sp.run([svc.CLI, *args], capture_output=True, text=True, timeout=120)
    assert (result.returncode == 0) == ok, args[:2]
    return result.stdout + result.stderr


def report(key, expected):
    result = sp.run([svc.CLI, "doctor", "--json"], capture_output=True, text=True, timeout=90)
    checks = {item["object"]: item["status"] for item in json.loads(result.stdout)["checks"]}
    assert checks[key] == expected, (key, checks[key])


def pids():
    return sp.check_output(["systemctl", "show", svc.WEB, svc.CORE, "--property=MainPID"], timeout=8)


def queries():
    before = snapshot()
    cfg, creds = app.read_state()
    live = pids()
    args = ["status", "url", "device list", "device url unit", "check", "ports", "egress",
            "install --plan", "subscription --plan", "performance status", "kernel status"]
    for state in ("locked", "pending", "removing"):
        assert not d.TX.exists() and not app.removal.pending()
        with contextlib.ExitStack() as stack:
            if state == "locked":
                lock = stack.enter_context((d.DATA / "lock").open("rb"))
                fcntl.flock(lock, fcntl.LOCK_EX)
            elif state == "pending":
                d.TX.mkdir(mode=0o700)
                stack.callback(d.TX.rmdir)
                d.atomic(d.JOURNAL, '{"test":true}', exclusive=True)
                stack.callback(d.JOURNAL.unlink)
            else:
                d.atomic(app.removal.JOURNAL, json.dumps({"step": "ufw", "set": d.current(), "schema": 1}),
                         exclusive=True)
                stack.callback(app.removal.JOURNAL.unlink)
            for cmd in args:
                output = command(*cmd.split())
                assert "/s/" not in output and creds["token"] not in output
                assert creds["devices"]["unit"]["token"] not in output
                assert any(m in output for m in ("稍后重试", "查询不会恢复", "卸载")), (cmd, state)
                assert pids() == live
            if state == "pending":
                assert json.loads(d.JOURNAL.read_text()) == {"test": True}
        check(before)
    print("PASS 33 reads under locks / unfinished activation / removal, no disclosure or restart", flush=True)


def units():
    path = svc.UNITS / (svc.CORE + ".d")
    path.mkdir(mode=0o755)
    file = path / "lab-limits.conf"
    config = "[Service]\nMemoryMax=1G\nCPUQuota=150%\nLimitNOFILE=65535\n"
    try:
        before = snapshot()
        d.atomic(file, config, 0o644)
        assert "daemon-reload" in command("rotate-link")
        assert snapshot() == before and not d.JOURNAL.exists()
        svc.ctl("daemon-reload")
        assert "资源限制" in command("rotate-link", ok=True)
        check()
        report("core", "pass")
        before = snapshot()
        d.atomic(file, "[Service]\nExecStart=\nExecStart=/usr/bin/false\n", 0o644)
        svc.ctl("daemon-reload")
        pid = pids()
        assert "附加定义" in command("install", "--plan")
        assert "附加定义" in command("rotate-link")
        assert "附加定义" in command("device", "remove", "unit")
        report("core", "fail")
        assert file.read_text().endswith("/usr/bin/false\n") and pids() == pid
        assert before == snapshot() and not d.JOURNAL.exists()
    finally:
        file.unlink(missing_ok=True)
        path.rmdir()
        svc.ctl("daemon-reload")
    check()
    print("PASS reload pending and ExecStart rejected before switch, resource limits accepted", flush=True)


def assets():
    script = next(name for name in app.portal.ASSETS if name.endswith(".js"))
    image = next(name for name in app.portal.ASSETS if name.endswith(".webp"))
    js, art = (app.portal.ROOT / name for name in (script, image))
    old = app.read_state()[1]["token"]
    for operation in [("rotate-link",), ("renew",), ("install", "--cache", "/root/cache", "--no-bbr"),
                      ("device", "remove", "unit")]:
        prior = snapshot()
        for tamper, mode in [(b"/* replaced */", 0o644), (app.portal.ASSETS[script], 0o600)]:
            d.atomic(js, tamper, mode)
            try:
                msg = command(*operation)
                assert "门户资源内容或权限发生变化" in msg
                assert prior == snapshot() and not d.JOURNAL.exists()
                assert js.read_bytes() == tamper
            finally:
                d.atomic(js, app.portal.ASSETS[script], 0o644)
        assert art.read_bytes() == app.portal.ASSETS[image]
        art.unlink()
        try:
            assert "将从同版资源补齐" in command("install", "--plan", ok=True)
            assert not art.exists()
            assert "已从同版资源补齐" in command(*operation, ok=True)
            assert art.read_bytes() == app.portal.ASSETS[image]
        finally:
            if not art.exists():
                d.atomic(art, app.portal.ASSETS[image], 0o644)
        assert not d.JOURNAL.exists()
        check()
    fetch(old, "clash.yaml", 404)
    fetch(app.read_state()[1]["token"], "clash.yaml")
    print("PASS missing image, replaced script and wrong mode across rotation, renewal, install, withdrawal", flush=True)


def native():
    for name in ("wg.conf", "client.ovpn"):
        path = svc.LIVE / name
        before = path.read_bytes()
        path.unlink()
        try:
            assert "原生文件" in command("check")
            assert name + " 缺失" in command("url", ok=True)
            report("candidate", "fail")
            assert "无需重启" not in command("renew", ok=True)
            assert path.read_bytes() == before and not d.JOURNAL.exists()
        finally:
            if not path.exists():
                d.atomic(path, before)
        report("candidate", "pass")
        check()
    print("PASS missing native files reported by check, url and doctor, renew restored exact files", flush=True)


def unknown():
    cli("device", "add", "fresh")
    peer = wireguard(profiles()["fresh"])
    verify([peer])
    original = app.read_state()[1]["devices"]["fresh"]["token"]
    for args in [("rotate-link",), ("device", "remove", "fresh")]:
        old = app.read_state()[1]["token"]
        with patch.object(svc, "runtime_state", return_value=("unknown", "access")), \
                patch.object(sys, "argv", ["onevpn", *args]), contextlib.redirect_stdout(io.StringIO()) as output:
            try:
                app.main()
            except RuntimeError as exc:
                assert "已提交" in str(exc) or "已写入磁盘" in str(exc), type(exc)
            else:
                raise AssertionError("unverified credentials reported as success")
        assert "本机检查通过" not in output.getvalue() and "已撤销设备链接" not in output.getvalue()
        assert not d.JOURNAL.exists()
        current = app.read_state()[1]
        fetch(old, "clash.yaml", 404 if args[0] == "rotate-link" else 200)
        fetch(current["token"], "clash.yaml")
        if args[0] == "device":
            fetch(original, "clash.yaml", 404)
            verify([wireguard(profiles()["main"])], [peer])
        check()
    print("PASS simulated unknown process evidence reports partial commit, real old links and peer rejected")


def burst():
    """Force an actual socket start-limit hit on an otherwise healthy lab host."""
    foreign = "onevpn-lab-unrelated.service"
    assert not d.GUARD.exists() and not d.JOURNAL.exists()
    assert not app.read_state()[1].get("devices")
    assert sp.check_output(["systemctl", "show", "-p", "LoadState", "--value", foreign],
                           text=True).strip() == "not-found"

    def limit_socket():
        # PartOf=web: charging the socket's start budget in isolation leaves
        # the main service healthy. No host-wide unit limits are changed.
        for _ in range(12):
            attempt = sp.run(["systemctl", "restart", svc.DOWNLOAD_SOCKET], timeout=8, capture_output=True)
            if attempt.returncode:
                break
        assert sp.check_output(["systemctl", "show", "-p", "Result", "--value", svc.DOWNLOAD_SOCKET],
                               text=True, timeout=8).strip() == "start-limit-hit"
        assert svc.active(svc.WEB) and not svc.active(svc.DOWNLOAD_SOCKET)

    def verified():
        assert svc.active(svc.DOWNLOAD_SOCKET)
        assert sp.run(["systemctl", "is-failed", "--quiet", foreign], timeout=8).returncode == 0
        check()

    sp.run(["systemd-run", "--unit="+foreign, "--quiet", "--wait", "/bin/false"], timeout=15, capture_output=True)
    try:
        limit_socket()
        command("rotate-link", ok=True)
        verified()
        print("PASS real socket start limit, rotation and unrelated failure state", flush=True)
        limit_socket()
        current = d.current()
        with patch.object(svc, "health", side_effect=RuntimeError("burst after switch")), \
                patch.object(sys, "argv", ["onevpn", "rotate-link"]), contextlib.redirect_stdout(io.StringIO()):
            try:
                app.main()
            except RuntimeError as exc:
                assert str(exc) == "burst after switch"
            else:
                raise AssertionError("injected undo did not run")
        assert d.current() == current
        verified()
        print("PASS web-only rollback restored socket and link", flush=True)
        cli("device", "add", "withdraw")
        key = app.read_state()[1]["devices"]["withdraw"]["token"]
        limit_socket()
        cli("device", "remove", "withdraw")
        fetch(key, "clash.yaml", 404)
        verified()
        print("PASS forward revocation after socket start limit, link rejected", flush=True)
        limit_socket()
        cli("restart")
        verified()
        print("PASS explicit restart after socket start limit without global reset", flush=True)
    finally:
        sp.run(["systemctl", "reset-failed", foreign], timeout=8, capture_output=True)


if __name__ == "__main__":
    require_lab()
    if sys.argv[2:] == ["--burst"]:
        os.umask(0o077)
        check()
        burst()
        sys.exit(0)
    cfg, cred = app.read_state()
    assert {"wg", "ovpn"} <= set(cfg["nodes"]) and not cred.get("devices")
    assert cfg["cert"] == "/root/lab.crt" and cfg["key"] == "/root/lab.key"
    os.umask(0o077)
    check()
    cli("device", "add", "unit")
    queries()
    units()
    assets()
    native()
    unknown()
