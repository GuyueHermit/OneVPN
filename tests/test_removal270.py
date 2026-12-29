"""B11. Exercise the durable checkpoints without touching system services."""
import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import bbr
import deployment
import exposure
import removal as r


class Removal(unittest.TestCase):
    def setUp(self):
        self.stack = contextlib.ExitStack()
        self.addCleanup(self.stack.close)
        self.stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
        self.stack.enter_context(contextlib.redirect_stderr(io.StringIO()))
        self.base = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        for name in ("DATA", "APP", "UNITS"):
            directory = self.base / name
            directory.mkdir()
            self.stack.enter_context(patch.object(r, name, directory))
        self.stack.enter_context(patch.object(r, "JOURNAL", r.DATA / "removal.json"))
        self.stack.enter_context(patch.object(r, "CLI", self.base / "onevpn"))
        self.stack.enter_context(patch.object(r, "sync"))
        self.stack.enter_context(patch.object(r, "inspect_units"))
        self.stack.enter_context(patch.object(deployment, "current", return_value="set-12345678"))
        self.log = dict(step="ufw", schema=1, set="set-12345678", rules={"443/tcp": "OneVPN-0000000000000000"},
                        hop={"port": 443}, units={}, programs={})

    def test_ufw_failure_before_hop_or_other_changes(self):
        with patch.object(exposure, "ufw_state", side_effect=RuntimeError("inactive")), \
                patch.object(exposure, "redirect") as nft, patch.object(r, "stop") as stop:
            with self.assertRaisesRegex(RuntimeError, "inactive"):
                r.step(self.log)
            nft.assert_not_called()
            stop.assert_not_called()

    def test_resume_each_failed_step(self):
        def persist(path, payload, **kwargs):
            path.write_text(payload)
        for stage in r.STEPS:
            with self.subTest(stage=stage), patch("kernel.check_uninstall"), \
                    patch.object(r, "preflight", return_value=dict(self.log)) as verify, \
                    patch.object(deployment, "atomic", persist), patch.object(r, "step") as work:
                def interrupt(log):
                    if log["step"] == stage:
                        raise OSError("simulated interruption")
                work.side_effect = interrupt
                with self.assertRaises(OSError):
                    r.run([], lambda: None)
                self.assertEqual(r.pending()["step"], stage)
                work.reset_mock()
                work.side_effect = None
                r.run([], self.fail)
                self.assertEqual([call.args[0]["step"] for call in work.call_args_list],
                                 list(r.STEPS)[list(r.STEPS).index(stage):])
                verify.assert_called_once()
                r.JOURNAL.unlink()

    def test_final_cli_survives_changed_or_unexpected_paths(self):
        r.CLI.write_bytes(b"standalone")
        path = r.APP / "profiles.py"
        path.write_bytes(b"original")
        log = dict(self.log, step="files", helper=r.fingerprint(r.CLI), programs={str(path): r.fingerprint(path)})
        r.JOURNAL.write_text(json.dumps(log))
        path.write_bytes(b"modified")
        with self.assertRaisesRegex(RuntimeError, "被修改"):
            r.finish(log)
        self.assertTrue(r.CLI.is_file() and r.pending())
        another = r.DATA / "state.json"
        another.write_text("preserved")
        with self.assertRaisesRegex(ValueError, "未知路径"):
            r.finish(dict(log, programs={str(another): r.fingerprint(another)}))
        self.assertEqual(another.read_text(), "preserved")
        path.unlink()
        r.finish(log)
        self.assertFalse(r.CLI.exists() or r.JOURNAL.exists())

    def test_bbr_restore_failure_is_retryable(self):
        sysctl, module = self.base / "sysctl", self.base / "module"
        sysctl.write_bytes(bbr.SYSCTL_TEXT.encode())
        module.write_bytes(bbr.MODULE_TEXT.encode())
        with patch.object(bbr, "SYSCTL", sysctl), patch.object(bbr, "MODULE", module), \
                patch.object(bbr, "current", return_value="bbr"), patch.object(bbr, "_set") as write:
            write.side_effect = OSError("read-only")
            with self.assertRaises(OSError):
                bbr.uninstall(strict=True)
            self.assertTrue(sysctl.exists() and module.exists())
            write.side_effect = None
            bbr.uninstall(strict=True)
            self.assertFalse(sysctl.exists() or module.exists())
