"""Retry rollback with persistent failures. Destructive. One isolated QEMU guest only."""
from contextlib import contextmanager
import errno
import fcntl
import json
import os
from pathlib import Path
import signal
import subprocess as sp
import sys
import tempfile
from unittest.mock import patch

from deployment_vm import app, check, d, perf, require_lab, snapshot, svc
import exposure as fw
from patch_vm import safety

CASES = {"external": "受管文件", "readonly": "受管文件", "udp": "UDP 参数", "network": "网络规则",
         "full": "配置与身份", "web": "服务与运行凭据", "core": "服务与运行凭据", "verify": "服务与运行凭据"}


def arm():
    def interrupt(*args, **kwargs):
        assert d.JOURNAL.is_file()
        d.ctl("stop", d.GUARD.name)
        os.kill(os.getpid(), signal.SIGKILL)

    # Publish actual changed files with a correct candidate manifest. Only
    # comments differ, so neither release needs a test executable or unit.
    with patch.object(svc, "health", interrupt):
        sys.argv = ["onevpn", "install", "--mode", "lite", "--no-bbr", "--cache", "/root/cache",
                    "--udp-tuning", "--hy2-hop", "23450-23457"]
        app.main()
    raise AssertionError("activation was not interrupted")


def start():
    assert not d.JOURNAL.exists()
    with tempfile.TemporaryDirectory() as staging:
        for name in app.MODULES:
            (Path(staging)/name).write_bytes((app.SOURCE/name).read_bytes() + b"\n# retry fixture\n")
        child = sp.run([sys.executable, "-B", __file__, "--disposable-qemu", "arm", staging],
                       capture_output=True, timeout=150)
    assert child.returncode == -signal.SIGKILL and d.JOURNAL.exists()
    log = json.loads(d.JOURNAL.read_bytes())
    assert d.current() == log["new"] and log["udp"] and log["files"] and log["network"][1]["hop"]
    assert fw.nft_owned(log["network"][1]["hop"]) and perf.saved()
    return log


@contextmanager
def outage(case, record):
    def full(*args, **kwargs):
        raise OSError(errno.ENOSPC, "injected-storage")

    def readonly(*args, **kwargs):
        raise OSError(errno.EROFS, "injected-locked")

    if case == "external":
        changed = next(r for r in record["files"] if r["target"] == str(svc.APP/"profiles.py"))
        target = Path(changed["target"])
        candidate = target.read_bytes()
        marker = candidate + b"\n# external change in temporary guest\n"
        d.atomic(target, marker, changed["after"][1])
        try:
            yield
        finally:
            assert target.read_bytes() == marker
            d.atomic(target, candidate, changed["after"][1])
    elif case == "readonly":
        # Restore one file successfully, then hit the same error on each retry.
        files = [item for item in reversed(record["files"]) if item["before"]]
        victim = Path(files[1]["target"])
        move = Path.replace

        def replace(src, target):
            if target == victim:
                readonly()
            return move(src, target)

        with patch.object(Path, "replace", replace):
            yield
        assert d.fingerprint(Path(files[0]["target"])) == files[0]["before"]
        assert d.fingerprint(victim) == files[1]["after"]
    elif case == "udp":
        with patch.object(perf, "set_value", readonly):
            yield
    elif case == "network":
        with patch.object(fw, "redirect", readonly):
            yield
        assert fw.nft_present()
    elif case == "full":
        # No free space even for a progress record. Retrying must still be
        # possible with the transaction log committed before deployment.
        with patch.object(d, "switch_to", full), patch.object(d, "atomic", full):
            yield
        assert record == json.loads(d.JOURNAL.read_bytes())
    elif case == "verify":
        with patch.object(d, "old_health", full):
            yield
    else:
        unit = {"web": svc.WEB, "core": svc.CORE}[case]
        folder = Path("/run/systemd/system")/(unit+".d")
        folder.mkdir()
        path = folder/"onevpn-test.conf"
        # Prevent automatic restarts from racing the failed-state observation.
        # The test explicitly requests a fresh restart on both retries.
        body = "[Service]\nRestart=no\nExecStartPre=/usr/bin/false\n"
        try:
            d.atomic(path, body, 0o644, True)
            yield
            assert sp.run(["systemctl", "is-failed", "--quiet", unit]).returncode == 0
        finally:
            assert path.read_text() == body
            path.unlink()
            folder.rmdir()
            d.ctl("daemon-reload")


def exercise(case):
    check()
    saved = snapshot()
    record = start()
    with (d.DATA/"lock").open("rb") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        with outage(case, record):
            for _ in range(2):
                try:
                    d.recover()
                except RuntimeError as exc:
                    assert "待处理" in str(exc) and CASES[case] in str(exc)
                else:
                    raise AssertionError("recovery ignored a persistent fault")
                log = json.loads(d.JOURNAL.read_bytes())
                assert not any("injected-" in s for s in log.get("recovery", {}).values())
                if case != "full":
                    assert log["recovery"][CASES[case]] not in ("ok", "skipped")
                if case in ("external", "readonly", "full"):
                    assert d.current() == record["new"]
                    if case != "full":
                        assert log["recovery"]["服务与运行凭据"] == "skipped"
                else:
                    assert d.current() == record["old"]
                if case in ("udp", "network"):
                    assert log["recovery"]["服务与运行凭据"] == "ok"
                    svc.assert_loaded()
                if case in ("udp", "full"):
                    # ENOSPC also blocks the durable UDP undo marker. The
                    # refused write must leave the original undo data intact.
                    pending = perf.record()
                    assert pending["before"] == record["udp"] and pending["nonce"] == record["udp_id"]
                    assert pending["phase"] == ("restoring" if case == "udp" else "committed")
                else:
                    assert not perf.saved() and perf.limits() == saved[2]
                if case != "network":
                    assert not fw.nft_present()
        assert d.recover() and not d.recover()
    assert not fw.nft_present() and not d.TX.exists()
    svc.assert_loaded()
    check(saved)
    print("PASS", case, "two failures, converged, second recovery no-op", flush=True)


if __name__ == "__main__":
    require_lab()
    safety()
    if not __debug__ or not Path("/root/.onevpn-lab").is_file():
        sys.exit("isolated guest with assertions required")
    os.umask(0o077)
    if sys.argv[2:3] == ["arm"]:
        app.SOURCE = Path(sys.argv[3]).resolve()
        assert app.SOURCE.parent == Path(tempfile.gettempdir()).resolve()
        arm()
    assert not (fw.load(svc.LIVE) or fw.nft_present() or perf.saved() or d.TX.exists())
    assert max(perf.limits().values()) < perf.LIMIT
    for name in sys.argv[2:] or CASES:
        assert name in CASES
        exercise(name)
