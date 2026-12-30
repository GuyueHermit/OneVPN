"""Exit policy is user state. Detection can block its use, never rewrite it."""
import contextlib
import copy
import io
import itertools
import os
import sys
import tempfile
from pathlib import Path
import unittest
from unittest.mock import patch

import onevpn as app
import profiles
from installer_fixture import isolated_preflight


def link(v4, v6):
    return {"ipv4": v4, "ipv6": v6}


class Egress(unittest.TestCase):
    def setUp(self):
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        self.log = stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
        self.old = dict(host="onevpn.test", ports=dict(profiles.PORTS, web=7443), nodes=["hy2", "ss"])
        self.cred = dict(token="fixture")
        self.tty = stack.enter_context(patch.object(sys.stdin, "isatty", return_value=False))
        self.network = stack.enter_context(patch.object(app, "network_status"))
        self.ask = stack.enter_context(patch("builtins.input", side_effect=AssertionError("unexpected prompt")))
        stack.enter_context(patch.object(app, "read_state", return_value=(self.old, self.cred)))
        stack.enter_context(patch.object(app.kernel, "read_state", return_value={}))
        stack.enter_context(patch.object(app.release, "architecture", return_value="amd64"))
        stack.enter_context(patch.object(app.bbr, "current", return_value="cubic"))
        stack.enter_context(patch.object(app.exposure, "plan", return_value={}))
        self.journal = Path(stack.enter_context(tempfile.TemporaryDirectory())) / "pending.json"
        isolated_preflight(stack, self.journal.parent)
        stack.enter_context(patch.object(app, "LIVE", self.journal.parent / "current"))
        stack.enter_context(patch.object(app, "DATA", self.journal.parent))
        stack.enter_context(patch.object(app.exposure, "LIVE", app.LIVE))
        stack.enter_context(patch.object(app.portal, "ROOT", self.journal.parent / "assets"))
        stack.enter_context(patch.object(app.performance, "STATE", self.journal.parent / "udp.json"))
        stack.enter_context(patch.object(app.performance, "CONF", self.journal.parent / "udp.conf"))
        stack.enter_context(patch.object(app.deployment, "JOURNAL", self.journal))
        self.calls = []
        for module, key in ((app.svc, "preflight"), (app, "staging"), (app.release, "install_bins"),
                            (app.certs, "obtain"), (app, "activate"), (app, "firewall"),
                            (app.performance, "apply"), (app.deployment, "prepare"), (app.svc, "ctl")):
            self.calls.append(stack.enter_context(patch.object(module, key)))

    def args(self, *flags):
        return app.parser().parse_args(["install", *flags])

    def test_policy_matrix_including_explicit_override_and_unknown(self):
        for original, v4, v6, override in itertools.product(
                (None, *profiles.EGRESS), (False, True, None), (False, True, None), (None, *profiles.EGRESS)):
            with self.subTest(old=original, up=(v4, v6), override=override):
                plan = app.egress_plan(original, override, link(v4, v6))
                target = override or original or "dual"
                effective = [k for k, up in link(v4, v6).items() if up and target in ("dual", k)]
                self.assertEqual(plan.previous, original)
                self.assertEqual(plan.target, target)
                self.assertEqual(list(plan.effective), effective)
                self.assertEqual(bool(plan.reason), not effective)
                self.assertEqual(plan.needs_choice, bool((v4 or v6) and not effective and override is None))

    def test_enter_never_widens(self):
        self.ask.side_effect = None
        self.ask.return_value = ""
        for family, v4, v6 in itertools.product(profiles.EGRESS, (True, False, None), (True, False, None)):
            self.assertEqual(app.choose_egress(family, link(v4, v6)), family)

    def test_explicit_switch_or_restore(self):
        self.tty.return_value = True
        for old, fall in (("ipv4", "ipv6"), ("ipv6", "ipv4")):
            self.old["egress"] = old
            self.network.return_value = {old: False, fall: True}
            for choice, expected in (("2", fall), ("3", "dual")):
                self.ask.side_effect = ["invalid", choice]
                cfg, _ = app.install_plan(self.args("--only", "ss"), self.old)
                self.assertEqual(cfg["egress"], expected)
                self.assertEqual(self.old["egress"], old)

    def test_plan_refuses_pending_deployment(self):
        self.network.return_value = link(True, True)
        self.journal.touch()
        with self.assertRaisesRegex(RuntimeError, "软件更新尚未提交"):
            app.install_plan(self.args("--plan", "--only", "ss"), self.old)
        for call in self.calls:
            call.assert_not_called()

    def test_plan_and_apply_match_for_all_links(self):
        for family, v4, v6 in itertools.product(profiles.EGRESS, (True, False), (True, False)):
            self.old["egress"] = family
            self.network.return_value = link(v4, v6)
            self.log.seek(0)
            self.log.truncate()
            with patch.object(sys, "platform", "linux"), patch.object(os, "geteuid", return_value=0, create=True):
                code = app.execute(self.args("--plan", "--only", "ss"))
            message = self.log.getvalue()
            self.assertIn("目标策略 " + family, message)
            if app.egress_plan(family, None, self.network.return_value).reason:
                self.assertIn("本次不能继续", message)
                self.assertEqual(code, 1)
                self.assertNotIn("可以继续", message)
                with self.assertRaisesRegex(ValueError, "保留原配置"):
                    app.execute(self.args("--only", "ss"))
            else:
                self.assertIn("可以继续", message)
                self.assertFalse(code)
                cfg, _ = app.install_plan(self.args("--only", "ss"), self.old)
                self.assertEqual(cfg["egress"], family)
            self.calls[1].assert_not_called()

    def test_blocked_before_staging_acme_and_existing_cert(self):
        for family, acme, interactive in itertools.product(("ipv4", "ipv6"), (True, False), (True, False)):
            self.tty.return_value = interactive
            self.old["egress"] = family
            self.old.update(cert="/root/lab.crt", key="/root/lab.key")
            if acme:
                del self.old["cert"], self.old["key"]
            self.network.return_value = dict(ipv4=family != "ipv4", ipv6=family != "ipv6")
            before = copy.deepcopy((self.old, self.cred))
            for response in ("", "1"):
                self.ask.side_effect = [response] if interactive else AssertionError("noninteractive")
                with self.assertRaisesRegex(ValueError, "停止"):
                    app.execute(self.args("--only", "hy2", "--ufw", "--udp-tuning"))
                self.assertEqual((self.old, self.cred), before)
                for call in self.calls:
                    call.assert_not_called()

    def test_unverified_probe(self):
        with patch("socket.socket", side_effect=PermissionError):
            self.assertIsNone(app.family_probe("ipv4", None)[0])
        self.network.return_value = link(None, False)
        with self.assertRaisesRegex(ValueError, "未确认"):
            app.execute(self.args("--egress", "ipv4"))

    def test_migrate_legacy_and_override(self):
        self.network.return_value = link(True, False)
        cfg, _ = app.install_plan(self.args(), self.old)
        self.assertEqual(cfg["egress"], "dual")
        self.old["egress"] = "ipv6"
        for key in ("ipv4", "dual"):
            cfg, _ = app.install_plan(self.args("--egress", key), self.old)
            self.assertEqual(cfg["egress"], key)
        with self.assertRaises(ValueError):
            app.install_plan(self.args("--egress", "ipv6"), self.old)
        self.ask.assert_not_called()
