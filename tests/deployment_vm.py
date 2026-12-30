"""Destructive fault suite for a DISPOSABLE QEMU guest only. See TESTING.md."""
import contextlib
import errno
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess as sp
import sys
import tempfile
import time
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import deployment as d
import onevpn as app
import performance as perf
import release
import services as svc


def require_lab():
    if (sys.argv[1:2] != ["--disposable-qemu"] or os.geteuid() or
            "QEMU" not in Path("/sys/class/dmi/id/sys_vendor").read_text()
            or not Path("/root/lab.crt").is_file() or app.read_state()[0]["host"] != "onevpn.test"):
        sys.exit("Requires a disposable test VM with the onevpn.test fixture")


def snapshot():
    paths = [svc.CLI, svc.DATA/"managed.json", perf.CONF, perf.STATE, app.kernel.STATE]
    paths += [svc.UNITS/n for n in svc.service_files()]
    paths += [svc.APP/n for n in app.MODULES] + list(svc.BIN.iterdir()) + list(svc.LIVE.iterdir())
    return d.current(), {str(p): d.fingerprint(p) for p in paths}, perf.limits()


def cli(*args):
    sp.run([svc.CLI, *args], stdout=sp.DEVNULL, check=True, timeout=120)


def check(original=None):
    if original:
        current = snapshot()
        assert current == original, (current[0] == original[0], current[2], original[2], [
            k for k in current[1].keys() | original[1].keys() if current[1].get(k) != original[1].get(k)])
    assert not d.JOURNAL.exists()
    assert len(list(svc.DATA.glob("set-*"))) == 1, "old credentials retained"
    assert (svc.LIVE/"state.json").stat().st_mode & 0o077 == 0
    cli("check")


def old_marker():
    # The synthetic candidate accepts Lite but rejects one inbound from the old
    # installation. Reject an unsuitable fixture before changing anything.
    old = {v["type"] for v in json.loads((svc.LIVE / "server.json").read_bytes())["inbounds"]}
    for name in ("tuic", "trojan"):
        if name in old:
            return name
    print("The incompatible-core test requires a previous Trojan or TUIC inbound.", file=sys.stderr)
    raise SystemExit(2)


def inject(case):
    """Hooks change only this candidate process. The old-health check imports real restored files."""
    sys.argv = ["onevpn.py", "install", "--cache", "/root/cache", "--no-bbr", "--mode", "lite", "--udp-tuning"]
    with contextlib.ExitStack() as stack:
        def mock(module, name, fn):
            stack.enter_context(patch.object(module, name, side_effect=fn))
        def fail(*args, **kwargs):
            raise RuntimeError("injected " + case)

        original_bins = release.install_bins
        original_files = app.install_files
        original_ctl = d.ctl
        original_health = svc.health
        original_web = svc.verify_web
        original_publish = d.publish
        original_validate = svc.validate

        def bins(folder, cache, **kw):
            if case == "download":
                real_run = sp.run

                def interrupted(cmd, **opts):
                    if cmd[0] == "curl":
                        Path(cmd[cmd.index("--output")+1]).write_bytes(b"partial")
                        raise ConnectionResetError("injected download")
                    return real_run(cmd, **opts)
                mock(sp, "run", interrupted)
                return original_bins(folder, None)
            if case == "checksum":
                tmp = Path(stack.enter_context(tempfile.TemporaryDirectory()))
                for file in Path(cache).glob("*.tar.gz"):
                    (tmp/file.name).write_bytes(b"truncated")
                return original_bins(folder, tmp)
            original_bins(folder, cache, **kw)
            if case in ("caddy", "sing-box", "incompatible", "subscription", "kill", "boot", "disk", "systemd", "rollback"):
                for name in release.PACKAGES:
                    path = folder/name
                    real = Path("/opt")/("lab-real-" + name)
                    if not real.exists():
                        shutil.copy2(path, real)
                    path.unlink()  # reused artifacts are hard links
                    checks = ""
                    if case == name:
                        checks = 'if [ "$1" = run ]; then exit 42; fi\n'
                    if case == "incompatible" and name == "sing-box":
                        marker = old_marker()
                        checks = ('if [ "$1" = check ]; then grep -q \'"type":[[:space:]]*"' +
                                  marker + '"\' "$3" && exit 43; fi\n')
                    path.write_text('#!/bin/sh\n' + checks + f'exec {real} "$@"\n')
                    path.chmod(0o755)
                if case == "incompatible":
                    result = sp.run([folder/"sing-box", "check", "-c", svc.LIVE/"server.json"], capture_output=True)
                    assert result.returncode == 43

        def files(folder):
            result = original_files(folder)
            return [(path, src+"\n# candidate only\n" if isinstance(src, str) and path.name != "managed.json"
                     else src, mode) for path, src, mode in result]

        def invalid(folder, binaries):
            (folder/"server.json").write_text("{invalid")
            original_validate(folder, binaries)

        def control(*args):
            if args == ("daemon-reload",) and d.JOURNAL.exists():
                return original_ctl("start", "onevpn-lab-missing.service")
            original_ctl(*args)

        def disk(log):
            original_publish(dict(log, files=log["files"][:3]))
            raise OSError(errno.ENOSPC, "injected disk")

        def wrong_doc(cfg, token, docs, **kwargs):
            original_web(cfg, token, {**docs, "clash.yaml": "mismatched subscription"}, **kwargs)

        def kill(*args, **kwargs):
            assert d.JOURNAL.exists()
            if case == "boot":
                # Prevent immediate recovery in order to test the enabled boot path.
                d.ctl("stop", d.GUARD.name)
            os.kill(os.getpid(), signal.SIGKILL)

        mock(release, "install_bins", bins)
        mock(app, "install_files", files)
        if case == "invalid":
            mock(svc, "validate", invalid)
        elif case == "systemd":
            mock(d, "publish", lambda log: publish_bad(log, original_publish, control))
        elif case == "disk":
            mock(d, "publish", disk)
        elif case in ("caddy", "sing-box", "subscription"):
            mock(svc, "health", lambda *a, **k: original_health(*a, seconds=2, **k))
            if case == "subscription":
                mock(svc, "verify_web", wrong_doc)
        elif case in ("rollback", "incompatible"):
            mock(svc, "health", fail)
            if case == "rollback":
                mock(d, "old_health", fail)
        elif case in ("kill", "boot"):
            mock(svc, "health", kill)
        elif case == "kill-udp":
            set_value = perf.set_value

            def partial(key, value):
                set_value(key, value)
                if value == perf.LIMIT:
                    assert perf.record()["armed"] == [key]
                    kill()

            mock(perf, "set_value", partial)
        else:
            assert case in ("download", "checksum")

        try:
            app.main()
        except (RuntimeError, OSError, sp.SubprocessError) as exc:
            reason = str(exc)
            if case == "rollback":
                assert "联合回滚失败" in reason and d.JOURNAL.exists(), reason
            else:
                assert "联合回滚失败" not in reason and not d.JOURNAL.exists(), reason
                want = {"download": "injected download", "checksum": "SHA-256", "invalid": "配置未通过",
                        "disk": "injected disk", "incompatible": "injected incompatible",
                        "systemd": "onevpn-lab-missing", "subscription": "订阅"}
                if case in want:
                    assert want[case] in reason, (case, reason)
            print("expected exception", case, type(exc).__name__, flush=True)
            return
        raise AssertionError("candidate committed unexpectedly")


def publish_bad(log, publish, control):
    with patch.object(d, "ctl", side_effect=control):
        publish(log)


def fault(case):
    before = snapshot()
    result = sp.run([sys.executable, "-B", __file__, "--disposable-qemu", "child", case],
                    capture_output=True, timeout=180)
    try:
        if case in ("kill", "kill-udp"):
            assert result.returncode == -signal.SIGKILL
        else:
            assert result.returncode == 0 and b"expected exception" in result.stdout
        deadline = time.monotonic()+50
        while d.TX.exists() and time.monotonic() < deadline:
            time.sleep(.2)
        assert not d.TX.exists(), "rollback did not complete"
        import fcntl
        with (svc.DATA / "lock").open() as lock:
            fcntl.flock(lock, fcntl.LOCK_SH)
            assert not d.JOURNAL.exists()
        check(before)
    except BaseException:
        print(case, result.returncode, result.stderr.decode(errors="replace")[-1200:])
        raise
    print("PASS", case, flush=True)


def suite():
    check()
    assert not perf.saved()
    for case in ("download", "checksum", "invalid", "disk", "systemd", "incompatible",
                 "caddy", "sing-box", "subscription", "kill", "kill-udp", "rollback"):
        fault(case)
        time.sleep(2)
    for _ in range(3):
        cli("install", "--cache", "/root/cache", "--no-bbr", "--mode", "full")
        check()
        time.sleep(3)
    print("PASS repeated updates and cleanup")
    fault("subscription")
    old = app.read_state()[1]
    cli("rotate-link")
    new = app.read_state()[1]
    assert old["token"] != new["token"] and old["uuid"] == new["uuid"]
    time.sleep(3)
    cli("rotate-all")
    latest = app.read_state()[1]
    assert new["token"] != latest["token"] and new["uuid"] != latest["uuid"]
    time.sleep(3)
    fault("kill")
    assert app.read_state()[1] == latest
    print("PASS restore latest identity after rotation")
    for op in ("status", "ports", "url", "renew", "restart", "check", "egress"):
        cli(op)
    cli("kernel", "status")
    print("PASS management commands")


if __name__ == "__main__":
    require_lab()
    if not sys.argv[2:] or "incompatible" in sys.argv[2:]:
        old_marker()
    if sys.argv[2:3] == ["child"]:
        inject(sys.argv[3])
    elif sys.argv[2:] == ["stage-boot"]:
        check()
        Path("/root/lab-baseline.json").write_text(json.dumps(snapshot()))
        result = sp.run([sys.executable, "-B", __file__, "--disposable-qemu", "child", "boot"],
                        capture_output=True, timeout=120)
        assert result.returncode == -signal.SIGKILL and d.JOURNAL.exists()
        d.ctl("is-enabled", "--quiet", d.GUARD.name)
        print("Boot recovery armed in disposable VM. Reboot this guest and run verify-boot.")
    elif sys.argv[2:] == ["verify-boot"]:
        check(tuple(json.loads(Path("/root/lab-baseline.json").read_text())))
        print("PASS interrupted deployment across boot")
    elif sys.argv[2:]:
        for test in sys.argv[2:]:
            fault(test)
            time.sleep(3)
    else:
        suite()
