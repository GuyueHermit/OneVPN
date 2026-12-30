"""R01–R03 and R08–R09. Compare actual exports and their user-facing summaries."""
import io
import itertools
import unittest
from contextlib import redirect_stdout
from unittest import mock

import yaml
from test_onevpn import config
from subscription_paths import RETIRED
import onevpn as app
import profiles as p


class Policy(unittest.TestCase):
    def test_every_proxy_condition_has_immediate_guard_when_needed(self):
        for ads in (True, False):
            policy = {"ads": ads, "allow_domains": ["allow.example.cn"]}
            baseline = p.split_rules(policy)
            for keys in (["https"], ["https", "ss"], ["hy2", "https", "wg"]):
                nodes = [{"name": p.PROTOCOLS[k], "udp": k != "https"} for k in keys]
                rules = iter(p.profile(nodes, policy=policy)["rules"])
                for rule in baseline:
                    self.assertEqual(next(rules), rule)
                    if rule.endswith(",OneVPN"):
                        self.assertEqual(next(rules), rule.rsplit(",", 1)[0] + ",REJECT")
                self.assertEqual(list(rules), [])
            self.assertEqual(p.profile([{"name": "SS", "udp": True}], policy=policy)["rules"], baseline)

    def test_device_filter_and_disclosure(self):
        for bits, check in itertools.product(itertools.product([False, True], repeat=3), ("default", "all", "off")):
            keys = [k for k, keep in zip(("ss", "snell", "ovpn"), bits) if keep] + ["https"]
            with self.subTest(keys=keys, check=check):
                cfg = config("--only", ",".join(keys), "--health-check", check)
                with mock.patch.object(p, "ovpn_identity", return_value={
                        k: "fixture" for k in ("ca.crt", "server.crt", "server.key", "client.crt", "client.key", "wrap")}):
                    cred = p.credentials(cfg["host"], None, nodes=keys)
                cred["devices"] = {"tablet": p.new_device(3)}
                p.credentials(cfg["host"], None, nodes=keys, existing=cred)
                server, main = p.server_and_clients(cfg, cred, "crt", "key")
                device, token, docs = next(p.device_profiles(cfg, cred, "crt", "key", server, main))
                self.assertEqual(device["nodes"], ["https"])
                self.assertEqual(set(docs), {"clash.yaml"})
                self.assertNotIn(cred["pw"]["https"], docs["clash.yaml"])
                self.assertNotEqual(token, cred["token"])
                log = io.StringIO()
                with redirect_stdout(log):
                    app.show_checks(cfg)
                for settings, doc in [(cfg, p.subscriptions(main, health_check=check)), (device, docs)]:
                    actual = yaml.safe_load(doc["clash.yaml"])
                    groups = actual["proxy-groups"]
                    summary = p.selection_summary(settings)
                    self.assertIn(summary, log.getvalue())
                    self.assertIn("仅支持 TCP", summary)
                    self.assertIn("首次选择 " + groups[0]["proxies"][0], summary)
                    self.assertIn("自动候选 " + ("、".join(groups[1]["proxies"]) if len(groups) > 1 else "无"), summary)
                    self.assertEqual(actual["rules"][-2:], ["MATCH,OneVPN", "MATCH,REJECT"])
                    page = p.import_route(settings, token)["handle"][0]["body"]
                    self.assertIn(summary, page)
                self.assertNotIn("Shadowsocks 2022", page)
                self.assertEqual(len(groups), 3 if check == "all" else 1)

    def test_retained_preferences_are_explicit(self):
        for selected in ("hy2", "naive"):
            previous = config("--only", "trojan," + selected, "--health-check", selected)
            if selected == "hy2":
                previous["hy2_client"] = "fixed"
            current = {**previous, "nodes": ["trojan"]}
            current.pop("naive", None)
            current.pop("naive_port", None)
            self.assertEqual(p.selection(current)[1], [])
            self.assertIn("候选已清空", app.migration_notice(previous, current))
            self.assertIn("--health-check default --plan", app.migration_notice(previous, current))
            self.assertNotIn("候选已清空", app.migration_notice(current, current))
            self.assertNotIn("候选已清空", app.migration_notice(previous, dict(current, health_check="off")))
            self.assertTrue(p.selection(previous)[1])
            if selected == "hy2":
                self.assertIn("重新生效", app.migration_notice(current, previous))
        old = config("--only", "hy2,ss,trojan", "--health-check", "hy2,ss")
        new = dict(old, nodes=["ss", "trojan"])
        self.assertIn("独立设备的测速候选已清空", app.migration_notice(old, new))
        self.assertNotIn("主订阅的测速候选已清空", app.migration_notice(old, new))

    def test_migration_does_not_print_secrets_or_advertise_legacy_links(self):
        old = config("--only", "trojan")
        for cfg in (old, dict(old, ports={**old["ports"], "web": 6443}), dict(old, host="vpn2.example.com")):
            notice = app.migration_notice(old, cfg)
            self.assertIn("clash.yaml", notice)
            self.assertIn("重新导入", notice)
            if cfg == old:
                self.assertIn("刷新订阅", notice)
                self.assertIn("无需重新导入", notice)
                self.assertIn("其他旧订阅地址", notice)
            else:
                self.assertNotIn("无需重新导入", notice)
                self.assertIn("获取新链接", notice)
            self.assertNotIn("https://", notice)
            for path in RETIRED:
                self.assertNotIn(path, notice)
