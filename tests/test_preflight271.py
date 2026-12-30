"""One grammar for both launchers. Query snapshots never recover a pending transaction."""
import contextlib
import io
import itertools
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import launcher
from test_v255 import args
import onevpn as app
import release
import removal


class Plans(unittest.TestCase):
    def setUp(self):
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        self.root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        self.out = stack.enter_context(contextlib.redirect_stdout(io.StringIO()))

    def test_no_prefix_matching(self):
        with contextlib.redirect_stderr(io.StringIO()):
            for argv in (["install", "--pla"], ["--vers"], ["subscription", "--pla"], ["install", "--por", "web=80"]):
                with self.assertRaises(SystemExit) as err:
                    args(*argv)
                self.assertEqual(err.exception.code, 2)

    def test_shell_gate_is_complete_and_precedes_elevation(self):
        commands = app.parser()._subparsers._group_actions[0].choices["install"]
        options = [k for k in commands._option_string_actions]
        shell = launcher.shell()
        if not shell:
            self.skipTest("Bash required")
        for file in ("bootstrap.sh", "install.sh"):
            source = Path(app.SOURCE / file).read_text(encoding="utf-8")
            gate = source[source.index("onevpn_options()"):].split("\n}", 1)[0] + "\n}"
            self.assertLess(source.index('onevpn_options "$@"'), source.index("if (( EUID"))
            lines = [gate]
            for name in options:
                extra = "" if commands._option_string_actions[name].nargs == 0 else " example"
                preview = int(name in ("--plan", "--version", "--help", "-h"))
                lines.append(f'preview=0; onevpn_options {name}{extra} && [[ $preview == {preview} ]] || exit 87')
                if extra:
                    lines.append(f'onevpn_options {name}=value || exit 88')
            lines.extend(['onevpn_options ' + text + ' && exit 89' for text in
                          ('--pla', '--plna', '--host', '--plan=true', '--helpful', '--host --plan', '--port=')])
            lines.extend(['preview=0; onevpn_options --host example --plan --mode=lite && [[ $preview == 1 ]] || exit 90',
                          'exit 0'])
            subprocess.run([shell, "-c", "\n".join(lines)], capture_output=True, timeout=10, check=True)

    def test_contacts_paths_and_duplicate_ports(self):
        for flag in ("--email=hi", "--email=a@b", "--email=-foo@vpn.test"):
            with self.assertRaisesRegex(ValueError, "邮箱"):
                app.check_params(args("install", "--plan", flag), None)
        with self.assertRaisesRegex(ValueError, "冲突"):
            app.check_params(args("install", "--plan", "--port", "web=8443", "--port", "web=7443"), None)
        cfg = app.check_params(args("install", "--plan", "--port", "web=443", "--port", "web=443",
                                    "--port", "hy2=443"), None)
        self.assertEqual(cfg["ports"]["web"], cfg["ports"]["hy2"])
        cfg.update(cert=str(self.root / "chain"), key=str(self.root / "private"))
        app.certificate_inputs(cfg, limited=True)
        with self.assertRaisesRegex(ValueError, "--cert"):
            app.certificate_inputs(cfg, limited=False)
        Path(cfg["cert"]).touch()
        with self.assertRaisesRegex(ValueError, "--key"):
            app.certificate_inputs(dict(cfg, key=str(self.root)), limited=False)
        Path(cfg["key"]).write_text("dummy")
        with patch.object(Path, "read_bytes", side_effect=AssertionError), patch.object(Path, "read_text", side_effect=AssertionError):
            app.certificate_inputs(cfg, limited=False)
        with patch.object(os, "access", return_value=False), self.assertRaises(ValueError):
            app.certificate_inputs(cfg, limited=False)
        self.assertNotIn("dummy", self.out.getvalue())

    def test_dual_also_requires_a_confirmed_outbound(self):
        for a, b in itertools.product((True, False, None), repeat=2):
            available = dict(ipv4=a, ipv6=b)
            with patch.object(app, "network_status", return_value=available):
                for family in ("dual", "ipv4", "ipv6"):
                    expected = app.egress_plan("ipv4", family, available)
                    if expected.effective:
                        app.check_egress(family)
                    else:
                        with self.assertRaisesRegex(ValueError, "保留现有配置"):
                            app.check_egress(family)

    def test_offline_only_checks_needed_archives(self):
        with patch.object(release.platform, "machine", return_value="other"), self.assertRaises(ValueError):
            release.preview(None, self.root)
        with patch.object(release.platform, "machine", return_value="x86_64"), patch.object(subprocess, "run") as run:
            before = list(self.root.iterdir())
            release.preview(None, self.root)
            self.assertEqual(before, list(self.root.iterdir()))
            for name, (_, version, pattern, pins) in release.PACKAGES.items():
                binary = self.root / name
                binary.write_bytes(b"test")
                stamp = self.root / (name + ".sha256")
                stamp.write_text(pins["amd64"] + " " + release.digest(binary))
            release.preview(self.root, self.root)
            stamp.unlink()
            filename = pattern.format(v=version, arch="amd64")
            with self.assertRaisesRegex(ValueError, filename):
                release.preview(self.root, self.root)
            (self.root / filename).write_bytes(b"bad")
            with self.assertRaisesRegex(ValueError, "SHA-256"):
                release.preview(self.root, self.root)
            run.assert_not_called()

    def test_all_interrupted_removal_steps(self):
        for step in removal.STEPS:
            with patch.object(app, "CLI", self.root / "absent"), patch.object(removal, "pending", return_value={"step": step}), \
                 patch.object(removal, "finish") as finish:
                for preview in (True, False):
                    if step == "files":
                        app.interrupted_removal("install", preview=preview)
                        self.assertEqual(finish.call_count, int(not preview))
                    else:
                        with self.assertRaisesRegex(RuntimeError, "onevpn uninstall"):
                            app.interrupted_removal("install", preview=preview)
                        finish.assert_not_called()

    @unittest.skipUnless(sys.platform.startswith("linux"), "needs flock")
    def test_queries_cannot_see_an_uncommitted_set(self):
        import fcntl
        commands = ["url", "check", "status", "ports", "device url office", "device list", "egress",
                    "install --plan", "subscription", "performance", "diagnose", "kernel status"]
        with patch.object(app, "DATA", self.root), patch.object(app, "LIVE", self.root / "current"), \
             patch.object(os, "geteuid", return_value=0), patch.object(app.deployment, "JOURNAL", self.root / "pending"), \
             patch.object(removal, "pending", return_value=None), patch.object(app, "setup_dirs") as setup, \
             patch.object(app.deployment, "recover") as recovery, patch.object(app, "preflight_installation"), \
             patch.object(app, "execute") as run:
            for cmd in commands:
                with patch.object(sys, "argv", ["onevpn", *cmd.split()]):
                    app.main()
            self.assertEqual(list(self.root.iterdir()), [])
            self.assertEqual(run.call_count, len(commands))
            run.reset_mock()
            with (self.root / "lock").open("wb") as lock:
                fcntl.flock(lock, fcntl.LOCK_EX)
                for pending in (False, True):
                    if pending:
                        app.deployment.JOURNAL.touch()
                        fcntl.flock(lock, fcntl.LOCK_UN)
                    for cmd in commands:
                        with patch.object(sys, "argv", ["onevpn", *cmd.split()]), self.assertRaises(RuntimeError):
                            app.main()
            setup.assert_not_called()
            recovery.assert_not_called()
            run.assert_not_called()
