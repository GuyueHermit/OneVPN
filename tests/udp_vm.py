"""Real UDP sysctl interruptions in the disposable onevpn.test QEMU guest only."""
import fcntl
import json
from pathlib import Path
import signal
import subprocess as sp
import sys
import time

from deployment_vm import app, check, cli, d, perf, require_lab, snapshot, svc
from udp_faults import POINTS


def kill(point):
    result = sp.run([sys.executable, "-B", Path(__file__).with_name("udp_faults.py"),
                     "--disposable-qemu", point, "kill"], capture_output=True, timeout=20)
    assert result.returncode == -signal.SIGKILL, (point, result.returncode, result.stderr[-240:])


def readonly():
    commands = [
        ["performance"], ["performance", "apply", "--plan"], ["performance", "restore", "--plan"],
        ["diagnose", "--duration", "1"], ["status"], ["install", "--plan"]]
    before = snapshot()
    for args in commands:
        out = sp.check_output([svc.CLI, *args], text=True)
        assert "未完成" in out and "performance restore" in out, args
        assert snapshot() == before
    print("PASS read-only status, diagnose, performance, apply/restore/install previews")


def install(*args):
    sp.run(["bash", "OneVPN.sh", "--cache", "/root/cache", "--no-bbr", *args],
           stdin=sp.DEVNULL, stdout=sp.DEVNULL, check=True, timeout=120)


def suite():
    assert not perf.saved()
    before = snapshot()
    original = perf.limits()
    for point in POINTS:
        if point.startswith("restore-"):
            cli("performance", "apply")
        kill(point)
        if point == "before-state":
            assert not perf.record()
        elif point == "after-commit":
            assert perf.saved() == original
        else:
            assert perf.incomplete(perf.record())
        if point == "after-rmem_max":
            readonly()
        if point == "after-state":
            cli("performance", "apply")
            assert perf.saved() == original
        cli("performance", "restore")
        assert snapshot() == before, point
        print("PASS SIGKILL", point, flush=True)
    with (d.DATA/"lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        apply = sp.Popen([svc.CLI, "performance", "apply"], stdout=sp.DEVNULL)
        time.sleep(.7)
        assert apply.poll() is None and not perf.record()
    assert apply.wait(timeout=15) == 0 and perf.saved() == original
    cli("performance", "restore")
    kill("after-rmem_max")
    install("--no-udp-tuning")
    assert perf.limits() == original and not perf.record()
    kill("after-config")
    install("--udp-tuning")
    assert perf.saved() == original
    cli("performance", "restore")
    check()
    print("PASS flock, interrupted UDP + installation with and without tuning")
    kill("after-verify")
    cli("uninstall")
    assert not svc.CLI.exists() and not perf.record() and perf.limits() == original
    install()
    check()
    print("PASS interrupted UDP + uninstall + reinstall")


if __name__ == "__main__":
    require_lab()
    mark = Path("/root/udp-reboot-test.json")
    if sys.argv[2:] == ["stage-boot"]:
        assert not perf.record()
        mark.write_text(json.dumps([perf.boot_id(), perf.limits()]))
        kill("after-config")
        assert perf.incomplete(perf.record())
        print("Ready for test VM reboot")
    elif sys.argv[2:] == ["verify-boot"]:
        old, before = json.loads(mark.read_text())
        assert perf.boot_id() != old and perf.incomplete(perf.record())
        assert set(perf.limits().values()) == {perf.LIMIT}
        readonly()
        cli("performance", "restore")
        assert perf.limits() == before and not perf.record()
        mark.unlink()
        check()
        print("PASS cross-boot early interruption, real sysctl reload and recovery")
    else:
        suite()
