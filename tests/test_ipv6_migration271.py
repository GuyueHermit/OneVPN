"""IPv6 settings are subscription inputs. They must not silently change outbound policy."""
import copy
import json
import sys
from unittest.mock import patch

import yaml

from test_v255 import Local, args
from test_onevpn import example_keys
import onevpn as app
import profiles as p


LEGACY_DOH = ["https://223.5.5.5/dns-query", "https://223.6.6.6/dns-query"]
MODES = (None, "legacy", "auto", "dual", "ipv4")


class AddressMigration(Local):
    def native(self):
        self.cfg["nodes"].extend(["wg", "ovpn"])
        ovpn = {k: k for k in ("client.crt", "client.key", "server.crt", "server.key", "ca.crt", "wrap")}
        with patch.object(p, "keypair", side_effect=example_keys), patch.object(p, "ovpn_identity", return_value=ovpn):
            p.credentials(self.cfg["host"], None, nodes=self.cfg["nodes"], existing=self.cred)

    def save(self):
        for name, data in self.files().items():
            (self.live / name).write_bytes(data.encode())

    def snapshot(self):
        return {path.name: (path.read_bytes(), path.stat().st_mtime_ns) for path in self.live.iterdir()}

    def clear(self):
        self.out.seek(0)
        self.out.truncate()

    def test_effect_matches_all_fifteen_states_and_both_real_documents(self):
        self.native()
        original = copy.deepcopy(self.cred)
        for family in p.EGRESS:
            self.cfg["egress"] = family
            self.cfg.pop("client_ipv6", None)
            baseline, mobile = self.both()
            controls = [yaml.safe_load(docs["clash.yaml"]) for docs in (baseline, mobile)]
            self.assertNotEqual(controls[0]["proxies"], controls[1]["proxies"])
            server = json.loads(baseline["server.json"])
            if family == "ipv4":
                self.assertEqual(server["route"]["rules"][0], {"action": "resolve", "strategy": "ipv4_only"})
                self.assertIn({"ip_cidr": ["::/0"], "action": "reject"}, server["route"]["rules"])
                self.assertIn("block-ipv6", baseline["client.ovpn"])
            for state in MODES:
                with self.subTest(family=family, state=state):
                    if state is not None:
                        self.cfg["client_ipv6"] = state
                    updated = app.check_params(args("install", "--plan"), self.cfg)
                    self.assertEqual(updated, self.cfg)
                    mode = state or "legacy"
                    enabled = family != "ipv4" if mode == "legacy" else mode != "ipv4"
                    lookup = LEGACY_DOH if mode == "legacy" else ["system"]
                    pool = "fdfe:dcba:9876::1/64" if mode == "dual" else None
                    self.assertEqual(app.client_policy(self.cfg), (mode, enabled, enabled, pool, tuple(lookup)))
                    main, device = self.both()
                    for name in ("server.json", "wg.conf", "client.ovpn"):
                        self.assertEqual(main[name], baseline[name])
                    for expected, data in zip(copy.deepcopy(controls), (main, device)):
                        expected["ipv6"] = enabled
                        expected["dns"].update(ipv6=enabled, **{"default-nameserver": lookup})
                        if pool:
                            expected["dns"]["fake-ip-range6"] = pool
                        actual = yaml.safe_load(data["clash.yaml"])
                        self.assertEqual(actual, expected)
                        self.assertEqual(actual["dns"], p.split_dns(family, mode))
                        self.assertEqual(actual["dns"]["proxy-server-nameserver"], p.CN_DOH)
                        self.assertTrue(all(x.endswith("#OneVPN") for x in actual["dns"]["nameserver"]))
                        self.assertEqual(actual["dns"]["nameserver-policy"]["+.lan"], ["system"])
                    self.assertEqual(self.cred, original)

    def test_reject_unknown_families_and_client_modes(self):
        for family, mode in (("legacy", "dual"), ("ipv4", ""), (None, "dual"), ("dual", None), ("dual", [])):
            with self.subTest(family=family, mode=mode):
                for fn in (p.client_ipv6_effect, p.split_dns):
                    with self.assertRaises(ValueError):
                        fn(family, mode)
                with self.assertRaises(ValueError):
                    app.show_client_policy(dict(self.cfg, egress=family, client_ipv6=mode))

    def test_default_and_old_choices_in_attended_and_scripted_installs(self):
        for tty in (True, False):
            with patch.object(sys.stdin, "isatty", return_value=tty), patch("builtins.input", side_effect=["", "y"]):
                opts = ["--host", "node.example"] + ([] if tty else ["--accept-tos"])
                new = app.check_params(args("install", *opts), None)
                self.assertEqual((new["egress"], new["client_ipv6"]), ("dual", "auto"))
            for mode in MODES:
                old = dict(self.cfg, egress="ipv4")
                old.pop("client_ipv6")
                if mode is not None:
                    old["client_ipv6"] = mode
                with patch.object(sys.stdin, "isatty", return_value=tty), patch("builtins.input", return_value=""):
                    self.assertEqual(app.check_params(args("install"), old), old)
        plan = app.egress_plan(None, "ipv4", {"ipv4": True, "ipv6": False})
        self.assertEqual(plan.target, "ipv4")
        self.assertFalse(plan.reason)
        explicit = app.check_params(args("install", "--plan", "--egress", "ipv4", "--client-ipv6", "auto"), None)
        self.assertTrue(app.client_policy(explicit).ipv6)
        self.assertEqual(explicit["egress"], "ipv4")

    def test_status_separates_legacy_and_explicit_ipv4(self):
        for state in MODES:
            cfg = dict(self.cfg, egress="ipv4")
            cfg.pop("client_ipv6")
            if state:
                cfg["client_ipv6"] = state
            self.clear()
            app.subscription(args("subscription"), cfg, self.cred)
            output = self.out.getvalue()
            self.assertIn("客户端 IPv6  " + (state or "legacy"), output)
            self.assertIn("设备上核对", output)
            self.assertEqual("旧策略关闭了两处" in output, state in (None, "legacy"))
            self.assertEqual("显式的客户端限制" in output, state == "ipv4")
            self.assertEqual("地址池由客户端决定" in output, state == "auto")
            self.assertEqual("fdfe:dcba:9876::1/64" in output, state == "dual")
            self.assertEqual("dns.default-nameserver=[system]" in output, state not in (None, "legacy"))
            self.assertEqual("dns.ipv6=true" in output, state in ("auto", "dual"))
            if state in (None, "legacy"):
                self.assertIn("sudo onevpn subscription --client-ipv6 auto --plan", output)

    def test_read_only_transition_displays_real_yaml_and_scoped_rollback(self):
        self.cfg["egress"] = "ipv4"
        self.cfg.pop("client_ipv6")
        self.save()
        before = self.snapshot()
        saved = copy.deepcopy((self.cfg, self.cred))
        apply = self.mock(app, "activate")
        self.mock(app.svc, "running_matches", return_value=True)
        self.mock(app.svc, "ctl", side_effect=AssertionError)
        request = args("subscription", "--plan", "--client-ipv6", "auto")
        self.assertTrue(app.readonly(request))
        app.subscription(request, self.cfg, self.cred)
        output = self.out.getvalue()
        for text in ("legacy → auto", "  ipv6  false → true", "dns.ipv6  false → true",
                     "dns.default-nameserver  [" + ", ".join(LEGACY_DOH) + "] → [system]",
                     "sudo onevpn subscription --client-ipv6 legacy --plan",
                     "sudo onevpn subscription --client-ipv6 legacy\n", "只重启订阅服务",
                     "原生 WireGuard 和 OpenVPN 配置保持不变", "主账号或独立设备"):
            self.assertIn(text, output)
        for who in (self.cred, self.cred["devices"]["phone"]):
            for value in (who["token"], *who["pw"].values(), *who["uuid"].values()):
                self.assertNotIn(value, output)
        self.assertNotIn("/s/", output)
        self.assertNotIn(self.cfg["host"], output)
        self.assertNotIn("重新导入", output)
        self.assertEqual((self.cfg, self.cred), saved)
        self.assertEqual(before, self.snapshot())
        apply.assert_not_called()
        dual = dict(self.cfg, client_ipv6="dual")
        auto = dict(self.cfg, client_ipv6="auto")
        for a, b in ((dual, auto), (auto, dual)):
            diff = app.client_changes(a, b)
            self.assertIn("dns.fake-ip-range6", diff[1])
            self.assertEqual(sum("→" in row for row in diff), 2)
            self.assertIn("sudo onevpn subscription --client-ipv6 " + a["client_ipv6"], diff[-1])

    def test_install_changes_explain_exit_family_and_native_impact(self):
        self.native()
        self.cfg.pop("client_ipv6")
        self.cfg["egress"] = "ipv4"
        new = dict(self.cfg, egress="dual")
        self.mock(app.bbr, "current", return_value="cubic")
        app.changes(args("install", "--egress", "dual", "--plan"), self.cfg, new)
        for text in ("legacy → legacy", "dns.ipv6  false → true", "重新导入 wg.conf",
                     "重新导入 client.ovpn", "完整升级", "连接可能中断"):
            self.assertIn(text, self.out.getvalue())
        self.assertNotIn("仅回退客户端", self.out.getvalue())

    def test_capacity_journal_and_running_mismatch_block_policy_change(self):
        self.save()
        before = self.snapshot()
        active = self.mock(app.svc, "running_matches", return_value=True)
        apply = self.mock(app, "activate")
        for plan in ([], ["--plan"]):
            request = args("subscription", *plan, "--client-ipv6", "dual")
            with patch.object(p, "CREDENTIAL_LIMIT", 16000), self.assertRaisesRegex(ValueError, "预算"):
                app.subscription(request, self.cfg, self.cred)
            self.pending.touch()
            with self.assertRaisesRegex(RuntimeError, "尚未提交"):
                app.subscription(request, self.cfg, self.cred)
            self.pending.unlink()
            active.return_value = False
            with self.assertRaisesRegex(RuntimeError, "运行中的核心"):
                app.subscription(request, self.cfg, self.cred)
            active.return_value = True
        self.assertEqual(before, self.snapshot())
        (self.live / "server.json").write_bytes(b"{}")
        for mode in ("auto", "dual"):
            with self.assertRaisesRegex(RuntimeError, "代理配置"):
                app.subscription(args("subscription", "--plan", "--client-ipv6", mode), self.cfg, self.cred)
        apply.assert_not_called()

    def test_explicit_revert_and_repeat_never_restart_core_or_reissue_credentials(self):
        self.native()
        saved = copy.deepcopy(self.cred)
        self.save()
        running = self.mock(app.svc, "running_matches", return_value=True)
        self.mock(app.svc, "active", return_value=True)
        self.mock(app, "verify_endpoints")
        activate = self.mock(app, "activate")
        app.subscription(args("subscription", "--client-ipv6", "legacy"), self.cfg, self.cred)
        updated, credentials, files = activate.call_args.args
        self.assertNotIn("client_ipv6", updated)
        self.assertEqual(credentials, saved)
        self.assertTrue(activate.call_args.kwargs["web_only"])
        running.assert_called()
        for name in ("server.json", "wg.conf", "client.ovpn"):
            self.assertEqual(files[name], (self.live / name).read_bytes().decode())
        self.cfg = updated
        self.save()
        before = self.snapshot()
        for extra in ([], ["--plan"]):
            app.subscription(args("subscription", "--client-ipv6", "legacy", *extra), self.cfg, self.cred)
        self.assertIn("无需刷新订阅", self.out.getvalue())
        self.assertEqual(before, self.snapshot())
        self.assertEqual(activate.call_count, 1)
        self.assertEqual(self.cred, saved)
