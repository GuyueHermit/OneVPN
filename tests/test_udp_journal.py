"""The real writer, fake proc/sys. No tests in this module touch host sysctls."""
import contextlib
import errno
import io
import json
import os
from pathlib import Path
import signal
import subprocess as sp
import sys
import tempfile
import unittest
from unittest.mock import patch

from udp_faults import d, pf, POINTS, simulated
import onevpn
import profiles
from installer_fixture import isolated_preflight


class Journal(unittest.TestCase):
    def setUp(self):
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        self.root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        (self.root/"fixture").touch()
        isolated_preflight(stack, self.root)
        stack.enter_context(simulated(self.root))
        stack.enter_context(patch.object(onevpn.exposure, "LIVE", self.root / "current"))
        stack.enter_context(patch.object(onevpn, "LIVE", self.root / "current"))
        stack.enter_context(patch.object(onevpn, "DATA", self.root))
        stack.enter_context(patch.object(onevpn.portal, "ROOT", self.root / "assets"))
        self.out = stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
        self.original = dict(rmem_max=196608, wmem_max=212992)
        for k, v in pf.knobs().items():
            v.parent.mkdir(parents=True, exist_ok=True)
            pf.set_value(k, self.original[k])
        self.boot = pf.PROC/"sys/kernel/random/boot_id"
        self.boot.parent.mkdir(parents=True)
        self.boot.write_text("boot-1")

    def crash(self, point, method="exit"):
        result = sp.run([sys.executable, "-B", Path(__file__).with_name("udp_faults.py"),
                         self.root, point, method], text=True, capture_output=True, timeout=15)
        self.assertEqual(result.returncode, -signal.SIGKILL if method == "kill" else 73, result.stderr)

    def clean(self):
        self.assertEqual(pf.limits(), self.original)
        self.assertFalse(pf.CONF.exists() or pf.STATE.exists())

    def check_interruptions(self, method):
        for point in POINTS:
            with self.subTest(point=point, method=method):
                if point.startswith("restore-"):
                    self.assertTrue(pf.apply(self.original))
                self.crash(point, method)
                if point == "before-state":
                    self.clean()
                elif point == "after-commit":
                    self.assertEqual(pf.saved(), self.original)
                    self.assertTrue(pf.recover())
                    self.assertTrue(pf.saved())
                    pf.restore()
                else:
                    self.assertTrue(pf.incomplete(pf.record()))
                    frozen = {p: p.read_bytes() for p in self.root.rglob("*") if p.is_file()}
                    self.assertIn("未完成", pf.plan({"nodes": ["hy2"]})[1])
                    pf.notice()
                    pf.restore(preview=True)
                    self.assertEqual(frozen, {p: p.read_bytes() for p in self.root.rglob("*") if p.is_file()})
                    self.assertTrue(pf.recover())
                self.assertTrue(pf.recover())
                pf.restore()
                self.clean()
                self.assertTrue(pf.apply(self.original))
                pf.restore()
                self.clean()

    def test_abrupt_exit(self):
        self.check_interruptions("exit")

    @unittest.skipUnless(hasattr(signal, "SIGKILL"), "SIGKILL requires POSIX")
    def test_sigkill(self):
        self.check_interruptions("kill")

    def test_second_crash_during_recovery(self):
        self.crash("after-verify")
        for stage in ("restore-rmem_max", "restore-wmem_max", "restore-after-conf", "restore-before-state"):
            self.crash(stage)
            self.assertTrue(pf.incomplete(pf.record()))
        self.assertTrue(pf.recover())
        self.clean()

    def test_cross_boot_loads_config_before_first_write(self):
        for stage in ("after-config", "after-rmem_max"):
            self.crash(stage)
            self.boot.write_text(self.boot.read_text()+"-next")
            for k in pf.KEYS:
                pf.set_value(k, pf.LIMIT)
            self.assertIn("曾重启", pf.plan({})[1])
            self.assertTrue(pf.recover())
            self.clean()

    def test_external_runtime_change_and_unarmed_key(self):
        self.crash("after-rmem_max")
        pf.set_value("wmem_max", pf.LIMIT)
        pf.set_value("rmem_max", 4000000)
        self.assertTrue(pf.recover())
        self.assertEqual(pf.limits(), dict(rmem_max=4000000, wmem_max=pf.LIMIT))

    def test_recovery_does_not_reapply_over_user_edits(self):
        cfg = dict(host="onevpn.test", ports=dict(profiles.PORTS), nodes=["hy2"], egress="ipv4",
                   cert="/root/lab.crt", key="/root/lab.key")
        for op in ("performance", "install"):
            self.crash("after-rmem_max")
            pf.set_value("rmem_max", 4000000)
            args = onevpn.parser().parse_args([op, "apply"] if op == "performance" else
                                               [op, "--udp-tuning", "--no-bbr", "--only", "hy2"])
            with contextlib.ExitStack() as stack:
                def mock(obj, key, value):
                    return stack.enter_context(patch.object(obj, key, return_value=value, create=True))

                stack.enter_context(patch("platform.release", return_value="fixture"))
                stack.enter_context(patch("socket.getaddrinfo"))
                mock(onevpn, "read_state", (cfg, {}))
                mock(onevpn.kernel, "read_state", {})
                mock(onevpn, "network_status", {"ipv4": True, "ipv6": False})
                mock(onevpn.svc, "preflight", None)
                mock(onevpn.exposure, "plan", {})
                mock(onevpn.bbr, "current", "cubic")
                mock(onevpn, "staging", contextlib.nullcontext(self.root))
                mock(onevpn.release, "install_bins", None)
                mock(onevpn.certs, "obtain", ("c", "k"))
                mock(profiles, "credentials", {})
                mock(profiles, "render", {})
                activate = mock(onevpn, "activate", None)
                mock(onevpn, "urls", None)
                mock(pf, "memory", 2 << 30)
                mock(pf.subprocess, "run", sp.CompletedProcess([], 1, b"none\n"))
                stack.enter_context(patch.object(os, "ST_RDONLY", 1, create=True))
                mock(os, "statvfs", type("Flags", (), {"f_flag": 0}))
                onevpn.execute(args)
                expected = {"wmem_max": self.original["wmem_max"]}
                if op == "performance":
                    self.assertEqual(pf.saved(), expected)
                    pf.restore()
                else:
                    self.assertEqual(activate.call_args.kwargs["udp"], expected)
            self.assertEqual(pf.limits()["rmem_max"], 4000000)
            pf.set_value("rmem_max", self.original["rmem_max"])
            self.clean()

    def test_delete_or_replace_config_keeps_evidence(self):
        self.crash("after-rmem_max")
        before, live = pf.STATE.read_bytes(), pf.limits()
        pf.CONF.unlink()
        for body in (None, b"# manual\n", pf.body(self.original).encode()):
            if body:
                pf.CONF.write_bytes(body)
            self.assertFalse(pf.recover())
            pf.restore()
            self.assertEqual(pf.STATE.read_bytes(), before)
            self.assertEqual(pf.limits(), live)
            self.assertEqual(pf.CONF.read_bytes() if body else None, body)

    def test_commit_cannot_be_removed_on_missing_file(self):
        self.assertTrue(pf.apply(self.original))
        pf.CONF.unlink()
        self.assertFalse(pf.recover())
        pf.restore()
        self.assertTrue(pf.STATE.exists())
        self.assertEqual(pf.limits(), dict.fromkeys(pf.KEYS, pf.LIMIT))

    def test_legacy_missing_and_valid(self):
        pf.STATE.write_text(json.dumps(self.original))
        self.assertFalse(pf.recover())
        pf.restore()
        self.assertTrue(pf.STATE.exists())
        pf.CONF.write_bytes(pf.body(self.original).encode())
        pf.set_value("wmem_max", pf.LIMIT)
        self.assertEqual(pf.saved(), self.original)
        pf.restore()
        self.clean()

    def test_unknown_journal_permissions_are_not_success(self):
        with patch.object(pf, "record", side_effect=PermissionError):
            pf.notice()
            self.assertIn("权限不足", self.out.getvalue())
            self.assertFalse(pf.plan({"nodes": ["hy2"]})[0])

    def test_missing_file_in_the_middle_keeps_state(self):
        self.crash("after-config")
        real = pf.save

        def delete_after_intent(data, phase):
            real(data, phase)
            if phase == "restoring":
                pf.CONF.unlink()

        with patch.object(pf, "save", delete_after_intent):
            self.assertFalse(pf.recover())
        self.assertTrue(pf.STATE.is_file())
        self.assertEqual(pf.limits(), self.original)

    def test_corrupt_record_and_unmanaged_config(self):
        for data in ("null", "[0]", '{"rmem_max": true}', '{"phase":"pending"}', "{"):
            pf.STATE.write_text(data)
            self.assertFalse(pf.recover())
            pf.restore()
            self.assertEqual(pf.STATE.read_text(), data)
            self.assertEqual(pf.limits(), self.original)

    def test_disk_full_readonly_permission_before_and_during_apply(self):
        atomic = d.atomic
        for code in (errno.ENOSPC, errno.EROFS, errno.EACCES):
            for n in range(1, 6):
                count = 0

                def fail_once(*args):
                    nonlocal count
                    count += 1
                    if count == n:
                        raise OSError(code, "injected")
                    return atomic(*args)

                with self.subTest(code=code, write=n), patch.object(d, "atomic", fail_once):
                    self.assertFalse(pf.apply(self.original))
                    self.clean()

    def test_retry_after_io_failure_during_restore(self):
        self.assertTrue(pf.apply(self.original))
        with patch.object(pf, "set_value", side_effect=OSError(errno.EROFS, "injected")):
            with self.assertRaises(OSError):
                pf.restore()
        self.assertTrue(pf.incomplete(pf.record()))
        self.assertTrue(pf.recover())
        self.clean()

    def test_new_file_appears_during_publish(self):
        real = d.atomic

        def race(path, *args):
            if path == pf.CONF:
                pf.CONF.write_bytes(b"external\n")
            real(path, *args)

        with patch.object(d, "atomic", race):
            self.assertFalse(pf.apply(self.original))
        self.assertEqual(pf.CONF.read_bytes(), b"external\n")
        self.assertEqual(pf.limits(), self.original)
        self.assertTrue(pf.STATE.exists())

    def test_rollback_matches_deployment_id(self):
        self.assertTrue(pf.apply(self.original, "a"*32))
        pf.undo(self.original, "b"*32)
        self.assertEqual(pf.saved(), self.original)
        pf.undo(self.original, "a"*32)
        self.clean()
