"""Crash points for a synthetic proc tree or a verified, disposable QEMU test VM."""
import contextlib
import os
from pathlib import Path
import signal
import sys
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import deployment as d
import performance as pf

POINTS = ("before-state", "after-state", "before-config", "after-config", "before-rmem_max",
          "after-rmem_max", "before-wmem_max", "after-wmem_max", "after-verify", "before-commit",
          "after-commit", "restore-rmem_max", "restore-wmem_max", "restore-before-conf",
          "restore-after-conf", "restore-before-state")


@contextlib.contextmanager
def simulated(root):
    if not (root/"fixture").is_file():
        raise RuntimeError("not a fixture")
    with contextlib.ExitStack() as stack:
        for name, path in (("STATE", "udp.json"), ("CONF", "udp.conf"), ("PROC", "proc")):
            stack.enter_context(patch.object(pf, name, root/path))
        stack.enter_context(patch.object(pf, "custom", return_value=False))
        stack.enter_context(patch.object(d, "JOURNAL", root/"pending.json"))
        if os.name != "posix":
            stack.enter_context(patch.object(os, "fchmod", create=True))
            stack.enter_context(patch.object(d, "sync"))
        yield


def inject(point, method):
    if point not in POINTS:
        raise ValueError(point)

    def fault(where):
        if point == where:
            if method == "kill":
                os.kill(os.getpid(), signal.SIGKILL)
            os._exit(73)

    atomic, write, remove, save = d.atomic, pf.set_value, pf.remove, pf.save

    def store(path, data, *args):
        if path == pf.CONF:
            step = "config"
        elif '"phase": "pending"' in data:
            step = "state"
        elif '"phase": "committed"' in data:
            step = "commit"
        else:
            step = "other"
        fault("before-"+step)
        atomic(path, data, *args)
        fault("after-"+step)

    def set_value(key, value):
        fault("before-"+key)
        write(key, value)
        fault(("after-" if value == pf.LIMIT else "restore-")+key)

    def unlink(path):
        key = "conf" if path == pf.CONF else "state"
        fault("restore-before-"+key)
        remove(path)
        fault("restore-after-"+key)

    def saving(data, stage):
        if stage == "committed":
            fault("after-verify")
        save(data, stage)

    with patch.object(d, "atomic", store), patch.object(pf, "set_value", set_value), \
            patch.object(pf, "remove", unlink), patch.object(pf, "save", saving):
        if point.startswith("restore-"):
            pf.restore()
        else:
            pf.apply(pf.limits())
    raise RuntimeError("fault was not reached")


if __name__ == "__main__":
    scope, point, method = sys.argv[1:]
    if scope == "--disposable-qemu":
        from deployment_vm import require_lab
        require_lab()
        import fcntl
        with (d.DATA/"lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            assert not d.JOURNAL.exists()
            if not point.startswith("restore-"):
                assert not pf.record() and pf.plan({"nodes": ["hy2"]})[0] == pf.limits()
            inject(point, method)
    else:
        with simulated(Path(scope)):
            inject(point, method)
