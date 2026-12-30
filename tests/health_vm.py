"""Measure update and recovery with 0/1/8/32 devices, in a disposable QEMU guest only."""
import copy
import json
import math
import os
import signal
import statistics
import subprocess
import sys
import time
from unittest.mock import patch

from capacity_vm import replace_devices
from deployment_vm import app, check, d, require_lab, svc


def sample(cfg, devices, rollback):
    web = cfg["ports"]["web"]
    # Count only initial IPv4 SYNs to the isolated subscription listener. No payloads or tokens.
    capture = subprocess.Popen(["tcpdump", "-qnli", "lo", "-s", "64",
                                f"ip and dst host 127.0.0.1 and tcp dst port {web} and tcp[13] & 18 = 2"],
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        assert any(b"listening on" in capture.stderr.readline() for _ in range(3))
        before = d.current()
        start = time.monotonic()
        if rollback:
            with patch.object(svc, "health", side_effect=RuntimeError("injected-after-switch")):
                try:
                    replace_devices(copy.deepcopy(devices))
                except RuntimeError as exc:
                    assert str(exc) == "injected-after-switch", type(exc)
                else:
                    raise AssertionError("injected failure did not fire")
            assert d.current() == before
        else:
            replace_devices(copy.deepcopy(devices))
            assert before != d.current()
        elapsed = time.monotonic() - start
        assert not d.JOURNAL.exists()
        time.sleep(.2)
    finally:
        capture.send_signal(signal.SIGINT)
        output, _ = capture.communicate(timeout=6)
    count = len(output.splitlines())
    expected = len(app.portal.ASSETS) + 1 + (2 + bool(cfg.get("naive_port"))) * (len(devices) + 1)
    assert count >= expected, (count, expected)
    return round(elapsed, 3), count


def main():
    require_lab()
    os.umask(0o077)
    repeats = int(sys.argv[sys.argv.index("--repeat")+1]) if "--repeat" in sys.argv else 5
    assert 1 <= repeats <= 30
    cfg, cred = app.read_state()
    assert cfg.get("naive_port") and not cred.get("devices")
    check()
    try:
        for size in (0, 1, 8, 32):
            devices = {f"bench-{i}": app.p.new_device(i + 3) for i in range(size)}
            replace_devices(devices)
            check()
            for mode in ("update", "rollback"):
                values = [sample(cfg, devices, mode == "rollback") for _ in range(repeats)]
                seconds, connections = zip(*values)
                print(json.dumps(dict(devices=size, mode=mode, p50=round(statistics.median(seconds), 3),
                                      p95=sorted(seconds)[math.ceil(.95*repeats)-1], maximum=max(seconds),
                                      seconds=seconds, connections=connections)), flush=True)
                check()
    finally:
        replace_devices({})
        check()


if __name__ == "__main__":
    main()
