"""Ubuntu service timing and APT contention, with no actual package or service changes."""
import contextlib
import io
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import performance


class NetworkStartup(unittest.TestCase):
    def observe(self, details):
        out = io.StringIO()
        with patch.object(performance, "run", return_value=details) as cmd, contextlib.redirect_stdout(out):
            performance.network_startup()
        self.assertEqual(cmd.call_count, 1)
        self.assertEqual(cmd.call_args.args[:2], ("systemctl", "show"))
        return out.getvalue()

    def test_ubuntu_network_wait(self):
        for unit in ("networking", "systemd-networkd-wait-online", "NetworkManager-wait-online"):
            status = f"LoadState=loaded\nId={unit}.service\nActiveState=active\nResult=success\n"
            status += "ExecMainStartTimestampMonotonic=3000000\nExecMainExitTimestampMonotonic="
            with self.subTest(unit=unit):
                self.assertNotIn("建议关注", self.observe(status+"4000000"))
                msg = self.observe("Id=other.service\nLoadState=not-found\n\n"+status+"123000000")
                self.assertIn("120.0 秒", msg)
                self.assertIn("journalctl -b -u "+unit+".service", msg)
                self.assertIn("建议关注", self.observe(status+"0\nActiveState=failed"))

    def test_missing_units_and_zero_timestamps(self):
        for fields in ("", "LoadState=not-found\nActiveState=failed",
                       "LoadState=loaded\nExecMainStartTimestampMonotonic=0\nExecMainExitTimestampMonotonic=0"):
            self.assertEqual(self.observe("Id=networking.service\n"+fields), "")


class Packages(unittest.TestCase):
    def simulate(self, mode, python=True, yaml=True):
        bash = shutil.which("bash")
        if os.name == "nt":
            portable = Path(os.environ.get("ProgramFiles", "C:/Program Files"))/"Git/bin/bash.exe"
            bash = str(portable) if portable.exists() else None
        if not bash:
            self.skipTest("Bash required for installer tests")
        code = (Path(__file__).resolve().parents[1]/"bootstrap.sh").read_text(encoding="utf-8")
        block = code[code.index("onevpn_dependencies()"):code.index("\npreview=0")]
        block = block.replace("! -x /usr/bin/python3", "0 = 1" if python else "1 = 1")
        block = block.replace("/usr/bin/python3 -EsB -c 'import yaml'", "true" if yaml else "false")
        for path in ("/usr/bin/curl", "/usr/bin/openssl", "/etc/ssl/certs/ca-certificates.crt"):
            block = block.replace(path, "/usr/bin/bash")
        # Only run this function, shadow both apt-get and sleep, count the calls.
        script = r"""set -euo pipefail
unset NEEDRESTART_MODE
n=0
sleep() { echo WAIT; }
apt-get() {
    echo "CALL:$*:$NEEDRESTART_MODE"
    if [[ $1 == update ]]; then
        n=$((n+1))
        case TEST_MODE in
            busy) if (( n == 1 )); then echo "E: Could not get lock /var/lib/apt/lists/lock" >&2; return 100; fi ;;
            timeout) echo "E: Unable to lock directory /var/lib/apt/lists/" >&2; return 100 ;;
            error) echo "E: repository failure" >&2; return 100 ;;
        esac
    fi
}
""".replace("TEST_MODE", mode)
        with tempfile.TemporaryDirectory() as work:
            return subprocess.run([bash, "--noprofile", "--norc", "-s"], cwd=work,
                                  input=script+block+"\nonevpn_dependencies\n", capture_output=True,
                                  encoding="utf-8", timeout=15, env={k:v for k,v in os.environ.items() if k != "BASH_ENV"})

    def test_only_missing_packages(self):
        ready = self.simulate("ready")
        self.assertEqual(ready.returncode, 0, ready.stderr)
        self.assertNotIn("CALL:", ready.stdout)
        missing = self.simulate("ready", python=False, yaml=False)
        self.assertEqual(missing.returncode, 0, missing.stderr)
        self.assertIn("python3 python3-yaml:l", missing.stdout)

    def test_busy_then_ready(self):
        result = self.simulate("busy", yaml=False)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.count("CALL:update"), 2)
        self.assertEqual(result.stdout.count("WAIT"), 1)
        self.assertIn("CALL:-o DPkg::Lock::Timeout=60 install -y --no-install-recommends python3-yaml:l",
                      result.stdout)

    def test_bounded_wait_and_other_errors(self):
        for mode, waits in (("timeout", 12), ("error", 0)):
            result = self.simulate(mode, yaml=False)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(result.stdout.count("WAIT"), waits)
            self.assertNotIn(" install ", result.stdout)
