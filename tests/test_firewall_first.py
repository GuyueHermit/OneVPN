"""First activation: prompts, grant boundaries and the durable SSH trial."""
import contextlib
import io
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import firewall as fw
import onevpn


PORTS = {("tcp", 443), ("udp", 443), ("udp", 13731)}
PROPOSAL = dict(ssh=[24447], vpn=fw.keys(PORTS), missing=["24447/tcp", *fw.keys(PORTS)], other=[])
SSH = "OneVPN-0123456789abcdef"
VPN = "OneVPN-0123456789abcdee"


class FirewallPlan(unittest.TestCase):
    def setUp(self):
        self.stack = contextlib.ExitStack()
        self.addCleanup(self.stack.close)
        self.out = self.stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
        self.stack.enter_context(patch.object(fw.exposure, "ufw_enabled", return_value=False))
        self.stack.enter_context(patch.object(fw, "pending", return_value=False))
        self.stack.enter_context(patch.object(fw.shutil, "which", return_value=None))

    def test_explicit_flags_are_exclusive_and_firewall_queries_are_read_only(self):
        p = onevpn.parser()
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            p.parse_args(["install", "--enable-ufw", "--no-ufw"])
        for operation in ("plan", "status", "enable", "confirm", "rollback"):
            args = p.parse_args(["firewall", operation])
            self.assertEqual(onevpn.readonly(args), operation in ("plan", "status"))

    def test_default_decline_no_noninteractive_prompt_and_no_preview_mutation(self):
        with patch.object(fw, "plan", return_value=PROPOSAL), patch.object(fw, "activate") as enable, \
                patch("builtins.input", side_effect=["", "no", "是"]) as ask:
            self.assertIsNone(fw.offer(PORTS))
            self.assertIsNone(fw.offer(PORTS, preview=True, interactive=True))
            self.assertIsNone(fw.offer(PORTS, interactive=True))
            self.assertIsNone(fw.offer(PORTS, interactive=True))
            self.assertEqual(fw.offer(PORTS, interactive=True), PROPOSAL)
            fw.command("plan", {}, PORTS)
            self.assertEqual(ask.call_count, 3)
            enable.assert_not_called()
            self.assertIn("24447", self.out.getvalue())
            self.assertIn("443/udp", self.out.getvalue())
            self.assertIn("firewall confirm", self.out.getvalue())

    def test_active_rules_take_existing_path(self):
        with patch.object(fw.exposure, "ufw_enabled", return_value=True), patch.object(fw, "plan") as plan:
            self.assertIsNone(fw.offer(PORTS, explicit=True))
            plan.assert_not_called()

    def test_ambiguous_configuration_is_skipped_or_explicitly_refused(self):
        with patch.object(fw, "plan", side_effect=RuntimeError("not safe")), patch("builtins.input") as ask:
            self.assertIsNone(fw.offer(PORTS, interactive=True))
            with self.assertRaisesRegex(RuntimeError, "not safe"):
                fw.offer(PORTS, explicit=True)
            ask.assert_not_called()

    def test_dormant_scoped_rules_and_unrelated_grants_never_reactivated(self):
        for rule in ("deny 443/tcp", "allow 443", "limit 24447/tcp", "allow from 192.0.2.1 to any port 443",
                     "allow OpenSSH", "allow 6543/tcp", "allow out 443/tcp", "allow 443:449/tcp"):
            with self.subTest(rule=rule), patch.object(fw, "configured", return_value=["ufw " + rule]), \
                    self.assertRaisesRegex(RuntimeError, "旧规则"):
                fw.existing(set(PROPOSAL["missing"]))

    def test_inactive_skeleton_strictly_limited_to_empty_chains(self):
        skeleton = ":INPUT ACCEPT [0:0]\n-A INPUT -j ufw-before-input\n-A OUTPUT -j ufw6-track-output\n"
        self.assertTrue(fw.idle_filters(skeleton))
        for line in (":INPUT DROP [0:0]", "-A INPUT -j DROP", "-A INPUT -j ufw-before-output",
                     "-A ufw-before-input -j ACCEPT", "-A FORWARD -j DOCKER-USER"):
            self.assertFalse(fw.idle_filters(skeleton + line))
        jump = dict(family="ip", table="filter", chain="INPUT",
                    expr=[{"counter": {"packets": 3}}, {"jump": {"target": "ufw-before-input"}}])
        self.assertTrue(fw.idle_nft(jump))
        self.assertFalse(fw.idle_nft(dict(jump, chain="OTHER")))
        self.assertFalse(fw.idle_nft(dict(jump, expr=[*jump["expr"], {"accept": None}])))

    def test_package_install_rejects_preseed_and_unknown_answers(self):
        with patch("shutil.which", return_value=None), patch.object(subprocess, "run") as call:
            for code, answer in ((0, "0 true\n"), (1, ""), (10, "error")):
                call.return_value = subprocess.CompletedProcess([], code, answer)
                with self.assertRaisesRegex(RuntimeError, "debconf"):
                    fw.install_package()
            self.assertTrue(all(c.args[0][0] == "debconf-communicate" for c in call.call_args_list))

    def test_preflight_change_aborts_before_any_installer_or_firewall_write(self):
        with patch.object(fw, "plan", return_value=dict(PROPOSAL, ssh=[22])), patch.object(fw, "pending",
                return_value=False), patch.object(fw, "install_package") as install:
            with self.assertRaisesRegex(RuntimeError, "改变"):
                fw.activate(PORTS, PROPOSAL)
            install.assert_not_called()


class FirewallTrial(unittest.TestCase):
    def setUp(self):
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        folder = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
        for attr, value in {"DATA": folder, "TRIAL": folder / "trial", "OWNED": folder / "ownership"}.items():
            stack.enter_context(patch.object(fw, attr, value))
        stack.enter_context(patch.object(fw, "exclusive", contextlib.nullcontext))
        if not hasattr(fw.os, "fchmod"):
            stack.enter_context(patch.object(fw.os, "fchmod", create=True))
        stack.enter_context(patch.object(fw.deployment, "sync"))
        stack.enter_context(patch.object(fw.exposure, "ufw_enabled", return_value=False))
        self.boot = stack.enter_context(patch.object(fw, "boot", return_value="boot-A"))
        self.time = stack.enter_context(patch.object(fw, "now", return_value=123))
        self.login = stack.enter_context(patch.object(fw, "login", return_value="1000"))
        self.ssh = stack.enter_context(patch.object(fw, "ssh_info", return_value=([24447], ["52"], {"52"})))
        self.verify = stack.enter_context(patch.object(fw, "verify"))
        self.run = stack.enter_context(patch.object(fw, "run", return_value=""))
        self.record = dict(ssh=[24447], vpn=fw.keys(PORTS), boot="boot-A", old=["22", "42"], end=423,
                           login="1000", added={"24447/tcp": SSH, "443/tcp": VPN})
        fw.save(self.record, "setup")
        fw.save(self.record, "waiting")

    def test_no_confirmation_by_same_transport_mux_user_or_non_ssh_session(self):
        for ports, current, account in (([24447], {"22"}, "1000"), ([24447], set(), "1000"),
                                        ([24447], {"52"}, "0"), ([22], {"52"}, "1000")):
            self.ssh.return_value = ports, [], current
            self.login.return_value = account
            with self.assertRaisesRegex(RuntimeError, "SSH"):
                fw.confirm(PORTS, self.record)
        self.run.assert_not_called()
        self.assertTrue(fw.pending())
        self.assertFalse(fw.OWNED.exists())

    def test_success_commits_only_new_vpn_grants(self):
        fw.confirm(PORTS, self.record)
        self.assertFalse(fw.pending())
        self.assertEqual(json.loads(fw.OWNED.read_text()), {"443/tcp": VPN})
        self.verify.assert_called_once()
        self.run.assert_called_once_with("systemctl", "disable", "--now", fw.TIMER)

    def test_guard_never_disables_after_crash_between_commit_and_cleanup(self):
        self.time.return_value = 424
        fw.OWNED.write_text(json.dumps({"443/tcp": VPN}))
        fw.guard()
        self.run.assert_called_once_with("systemctl", "disable", "--now", fw.TIMER)
        self.assertFalse(fw.pending())

    def test_rollback_checks_ownership_even_when_ufw_is_inactive(self):
        old = ["ufw allow 24447/tcp comment 'kept'", f"ufw allow 443/tcp comment '{VPN}'"]
        with patch.object(fw, "configured", side_effect=[old, old, old[:1]]):
            fw.restore(self.record)
        self.assertEqual([c.args for c in self.run.call_args_list if c.args[0] == "ufw"],
                         [("ufw", "--force", "disable"), ("ufw", "--force", "delete", "allow",
                                                         "443/tcp", "comment", VPN)])
        self.assertFalse(fw.pending())

    def test_guard_retries_when_rollback_fails(self):
        self.time.return_value = 423
        self.run.side_effect = OSError("failed to disable")
        with self.assertRaises(OSError):
            fw.guard()
        self.assertTrue(fw.pending())
        self.run.side_effect = None
        fw.guard()
        self.assertFalse(fw.pending())

    def test_expiry_uses_boottime_and_reboot_invalidates_confirmation(self):
        fw.guard()
        self.run.assert_not_called()
        self.boot.return_value = "boot-B"
        fw.guard()
        self.assertEqual(self.run.call_args_list[0].args, ("ufw", "--force", "disable"))
        self.assertFalse(fw.pending())

    def test_verification_cannot_extend_the_trial(self):
        self.verify.side_effect = lambda _: setattr(self.time, "return_value", 423)
        with self.assertRaisesRegex(RuntimeError, "过期"):
            fw.confirm(PORTS, self.record)
        self.assertFalse(fw.pending())
        self.assertFalse(fw.OWNED.exists())

    def test_abandoned_handoff_expires_and_cannot_be_activated_later(self):
        self.record.update(phase="setup", handoff=130)
        fw.TRIAL.write_text(json.dumps(self.record))
        fw.guard()
        self.run.assert_not_called()
        self.time.return_value = 131
        with self.assertRaisesRegex(RuntimeError, "授权已过期"):
            fw.apply()
        fw.guard()
        self.assertFalse(fw.pending())
        self.assertFalse(any("enable" in c.args for c in self.run.call_args_list))

    def test_approval_excludes_new_listeners_but_tolerates_removed_ones(self):
        plan = dict(PROPOSAL, other=["123/udp"])
        with patch.object(fw, "plan", return_value=plan):
            self.assertFalse(fw.approved(PORTS, PROPOSAL))
        with patch.object(fw, "plan", return_value=PROPOSAL):
            self.assertTrue(fw.approved(PORTS, plan))

    def test_aborted_activation_recovers_without_waiting_full_window(self):
        fw.save(self.record, "activating")
        fw.guard()
        self.assertEqual(self.run.call_args_list[0].args, ("ufw", "--force", "disable"))
        self.assertFalse(fw.pending())
