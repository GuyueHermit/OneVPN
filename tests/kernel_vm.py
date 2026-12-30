"""Signed offline kernel trial for the disposable, isolated QEMU lab only.

Use the current archive.asc, InRelease, Packages.gz and linux.deb from kernel.download.
This fixture replaces only the network transfer. All trust, host and boot checks remain.
Only 'arm' writes the trial menu. No reboot is requested by this fixture.
"""
import fcntl
import json
import os
from pathlib import Path
import platform
import shutil
import sys
import tempfile
import threading
import time
from unittest.mock import patch

from deployment_vm import check, d, require_lab
import kernel as k

BASE = Path("/root/xan")
EVIDENCE = BASE / "lab-measurements.json"


def offline(url, path, limit):
    assert url.startswith(("https://dl.xanmod.org/", k.BASE))
    source = BASE / path.name
    assert source.is_file() and not source.is_symlink() and source.stat().st_size <= limit
    shutil.copyfile(source, path)


def sample(done, rows):
    while not done.is_set():
        rows.append([int(shutil.disk_usage(folder).free // k.MIB) for folder in ("/boot", "/var/tmp", "/lib/modules")])
        done.wait(.5)


def trial(arm):
    assert not d.JOURNAL.exists() and k.read_state().get("phase") not in ("active", "trial")
    start = time.monotonic()
    original = platform.release()
    boot = Path("/boot")
    images = [boot / (name + "-" + original) for name in ("vmlinuz", "initrd.img")]
    hashes = [k.sha(file) for file in images]
    done = threading.Event()
    measurements = []
    worker = threading.Thread(target=sample, args=(done, measurements), daemon=True)
    worker.start()
    try:
        code, grub = k.preflight()
        with tempfile.TemporaryDirectory(prefix="onevpn-kernel-", dir="/var/tmp") as temp:
            root = Path(temp)
            with patch.object(k, "fetch", side_effect=offline):
                ver, deb = k.download(root, code)
            print("PASS signed package", ver, flush=True)
            folder = k.prepare(root, ver, deb)
            assert folder == k.IMAGES / ver
            print("PASS staged image and initrd", flush=True)
        assert not root.exists() and k.preflight(prepared=True) == (code, grub)
        assert [k.sha(file) for file in images] == hashes
        assert not k.CUSTOM.exists() and not k.grub_env().get("next_entry")
        if arm:
            k.arm(ver, grub)
            assert k.grub_env()["next_entry"] == k.ENTRY
            assert k.read_state()["phase"] == "trial" and k.DEFAULT not in k.CUSTOM.read_text()
    finally:
        done.set()
        worker.join(5)
    final = [int(shutil.disk_usage(folder).free // k.MIB) for folder in ("/boot", "/var/tmp", "/lib/modules")]
    data = dict(original=original, version=ver, before=measurements[0], minimum=list(map(min, zip(*measurements))),
                final=final, seconds=round(time.monotonic()-start, 2), armed=arm)
    EVIDENCE.write_text(json.dumps({"hashes": hashes, "data": data}))
    print("PASS", json.dumps(data), flush=True)


def verify(phase):
    record = json.loads(EVIDENCE.read_text())
    data = record["data"]
    for name, digest in zip(("vmlinuz", "initrd.img"), record["hashes"]):
        assert k.sha(Path("/boot") / (name + "-" + data["original"])) == digest
    assert k.read_state()["phase"] == phase and not k.grub_env().get("next_entry")
    if phase == "active":
        k.healthy(k.read_state())
        assert k.remote_login(k.read_state()["uid"])
        assert k.managed(k.read_state()).endswith(k.DEFAULT)
    else:
        assert not k.CUSTOM.exists() and platform.release() == data["original"]
    print("PASS", phase, platform.release(), "original kernel and initrd preserved")


if __name__ == "__main__":
    require_lab()
    if (len(sys.argv) != 3 or sys.argv[2] not in ("prepare", "arm", "active", "rollback")
            or os.uname().nodename != "onevpn-lab" or os.environ.get("GITHUB_ACTIONS")
            or not BASE.is_dir() or BASE.is_symlink()
            or Path("/root/.onevpn-lab").read_text().strip() != "disposable-QEMU-v271"):
        sys.exit("dedicated QEMU lab with an offline signed repository required")
    os.umask(0o077)
    check()
    with (d.DATA / "lock").open("rb") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if sys.argv[2] in ("arm", "prepare"):
            trial(sys.argv[2] == "arm")
        else:
            verify(sys.argv[2])
