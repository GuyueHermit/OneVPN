"""Test local, release, mirror and tampered downloads using a private fake curl."""
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]


def shell():
    # Windows CreateProcess can resolve the WSL launcher in System32 before
    # looking at PATH. Choose the Git Bash executable explicitly for these tests.
    preferred = os.environ.get("ONEVPN_TEST_BASH")
    if preferred or os.name != "nt":
        return shutil.which(preferred or "bash")
    git = shutil.which("git")
    if git:
        candidate = Path(git).resolve().parents[1] / "bin/bash.exe"
        if candidate.is_file():
            return str(candidate)
    return None


def environment(root):
    env = dict(os.environ)
    env.pop("BASH_ENV", None)
    if os.name == "nt":
        # Only the Windows --version test maps the absolute interpreter name.
        # Run the real Python modules extracted by the unmodified installer.
        init = root / "test-bash-env"
        init.write_bytes(b'function /usr/bin/python3() { "$ONEVPN_TEST_PYTHON" "$@"; }\n')
        env.update(BASH_ENV=init.as_posix(), ONEVPN_TEST_PYTHON=Path(sys.executable).as_posix())
    return env


def test():
    import onevpn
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
        fake.write_bytes(b"""#!/usr/bin/env bash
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
            env = dict(environment(root), MODE=mode, MIRROR=mirror, ORIGINAL=src.as_posix())
            # Check resolution *inside* the shell before the very first curl.
            # Git Bash prepends its own directories on Windows startup.
            script = ('export PATH="$PWD:$PATH"\n'
                      'test "$(command -v curl)" = "$PWD/curl" || exit 90\n'
                      'source ./install.sh')
            p = subprocess.run([shell(), "-c", script, "launcher", "--version"], cwd=root, env=env,
                               stdin=subprocess.DEVNULL, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=10)
            assert called.read_text().splitlines() == expected and not (root / "executed").exists()
            if mode in ("corrupt", "offline"):
                assert p.returncode and version not in p.stdout
            else:
                assert not p.returncode and p.stdout.splitlines()[-1] == "OneVPN " + version


if __name__ == "__main__":
    test()
