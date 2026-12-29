"""Test local, release, mirror and tampered downloads using a private fake curl."""
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

import onevpn

ROOT = Path(__file__).resolve().parents[1]


def test():
    src = ROOT / "OneVPN.sh"
    checksum = hashlib.sha256(src.read_bytes()).hexdigest()
    version = onevpn.VERSION
    release = f"https://github.com/GuyueHermit/OneVPN/releases/download/{version}/OneVPN.sh"
    mirror = f"https://raw.githubusercontent.com/GuyueHermit/OneVPN/{version}/OneVPN.sh"
    launcher = (ROOT / "install.sh").read_text()
    assert checksum in launcher and release in launcher and mirror in launcher
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        shutil.copyfile(ROOT / "install.sh", root / "install.sh")
        fake = root / "curl"
        fake.write_text("""#!/usr/bin/env bash
set -eu
url="${@: -3:1}"
printf '%s\\n' "$url" >> called
case "$MODE" in
  corrupt) printf 'echo bad > executed\\n' > "${!#}" ;;
  mirror) [[ "$url" == "$MIRROR" ]] || exit 22 ; cp "$ORIGINAL" "${!#}" ;;
  offline) exit 7 ;;
  release) cp "$ORIGINAL" "${!#}" ;;
  *) exit 3 ;;
esac
""")
        fake.chmod(0o700)
        for mode, expected in (("release", [release]), ("mirror", [release, mirror]),
                               ("corrupt", [release]), ("offline", [release, mirror]), ("local", [])):
            called = root / "called"
            called.write_text("")
            if mode == "local":
                shutil.copyfile(src, root / src.name)
            env = dict(os.environ, MODE=mode, MIRROR=mirror, ORIGINAL=str(src),
                       PATH=str(root) + os.pathsep + os.environ["PATH"])
            p = subprocess.run(["bash", "install.sh", "--version"], cwd=root, env=env,
                               stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=10)
            assert called.read_text().splitlines() == expected and not (root / "executed").exists()
            if mode in ("corrupt", "offline"):
                assert p.returncode and version not in p.stdout
            else:
                assert not p.returncode and p.stdout.splitlines()[-1] == "OneVPN " + version


if __name__ == "__main__":
    test()
