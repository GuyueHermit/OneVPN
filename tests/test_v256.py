"""Client port selection is independent of the managed Hysteria 2 redirect."""
import copy
import subprocess

import yaml

from test_v255 import Local, app, args, config, p, renewal, svc


class RenewalLimit(Local):
    def test_blocked_start_is_not_another_failed_certificate_attempt(self):
        with renewal.track(self.root, lambda: (self.cfg, self.cred)):
            pass
        previous = renewal.read(self.root, self.cfg)
        self.assertEqual(previous["failures"], 0)
        result = ("LoadState=loaded\nActiveState=failed\nSubState=failed\nResult=start-limit-hit\n"
                  "ExecMainExitTimestampMonotonic=1234\n")
        show = self.mock(subprocess, "run", return_value=subprocess.CompletedProcess([], 0, stdout=result))
        self.mock(renewal.ssl, "cert_time_to_seconds", return_value=renewal.time.time() + 600)
        issue = renewal.report(self.root, self.cfg, "test", app.RENEW)
        self.assertIn("严重", issue)
        self.assertIn("本次未执行检查", issue)
        self.assertIn("reset-failed " + app.RENEW, issue)
        self.assertIn("启动次数达到上限", self.out.getvalue())
        self.assertEqual(renewal.read(self.root, self.cfg), previous)
        self.assertEqual(show.call_count, 1)
        self.assertEqual(show.call_args.args[0][:2], ["systemctl", "show"])


class Hy2Client(Local):
    def setUp(self):
        super().setUp()
        self.cfg["hy2_hop"] = [24120, 24127]

    def test_only_client_hopping_fields_change_and_restore(self):
        state = copy.deepcopy((self.cfg, self.cred))
        original = self.both()
        self.policy("--hy2-client", "fixed")
        fixed = self.both()
        for before, after in zip(original, fixed):
            for key in ("clash.yaml", "proxies.yaml", "mihomo-bdp.yaml"):
                expected = yaml.safe_load(before[key])
                hy = next(x for x in expected["proxies"] if x["type"] == "hysteria2")
                self.assertEqual(hy.pop("ports"), f"{hy['port']},24120-24127")
                self.assertEqual(hy.pop("hop-interval"), 30)
                self.assertEqual(yaml.safe_load(after[key]), expected)
            for key in before.keys() - {"clash.yaml", "proxies.yaml", "mihomo-bdp.yaml", "web.json"}:
                self.assertEqual(after[key], before[key], key)
        self.assertNotEqual(original[0]["web.json"], fixed[0]["web.json"])
        self.assertEqual(app.previous_ports(self.cfg), app.previous_ports(state[0]))
        self.assertEqual(app.hop_ports(self.cfg), app.hop_ports(state[0]))
        self.policy("--hy2-client", "auto")
        self.assertEqual((self.cfg, self.cred), state)
        self.assertEqual(self.both(), original)

    def test_follow_retains_stored_preferences_and_limits(self):
        self.policy("--hy2-client", "fixed", "--health-check", "hy2,tuic", "--ads", "off",
                    "--probe", "cloudflare")
        current = app.check_params(args("install", "--plan"), self.cfg)
        self.assertEqual(current, self.cfg)
        changed = app.check_params(args("install", "--plan", "--hy2-hop", "22500-22505"), current)
        self.assertEqual(changed["hy2_hop"], [22500, 22505])
        self.assertEqual(changed["hy2_client"], "fixed")
        self.assertNotIn("hop-interval", self.files()["clash.yaml"])
        sizes, _ = p.estimate(self.cfg, self.cred, self.pem)
        self.assertEqual(sizes, {k: len(self.files()[k].encode()) for k in sizes})
        self.policy("--hy2-client", "auto")
        self.assertEqual(self.cfg, {k: v for k, v in current.items() if k != "hy2_client"})
        self.assertIn("hop-interval", self.files()["clash.yaml"])

    def test_fixed_without_hopping_never_creates_rules(self):
        self.cfg.pop("hy2_hop")
        before = self.both()
        for mode in ("fixed", "auto"):
            self.policy("--hy2-client", mode)
            self.assertNotIn("hy2_hop", self.cfg)
            self.assertEqual(self.both(), before)
        self.assertNotIn("hy2_client", self.cfg)

    def test_bad_target_and_disabled_node(self):
        cfg = config("--only", "reality")
        with self.assertRaisesRegex(ValueError, "启用 hy2"):
            app.set_policy(args("subscription", "--hy2-client", "fixed"), cfg)
        saved = copy.deepcopy(cfg)
        app.set_policy(args("subscription", "--hy2-client", "auto"), cfg)
        self.assertEqual(saved, cfg)
        with self.assertRaises(ValueError):
            config("--only", "ss", "--hy2-client", "fixed")

    def test_installer_only_routes_client_policy_to_subscription(self):
        self.set(app, "APP", app.SOURCE)
        self.assertTrue(app.policy_install(args("install", "--hy2-client", "fixed")))
        for change in (("--hy2-hop", "auto"), ("--no-hy2-hop",), ("--port", "hy2=443")):
            self.assertFalse(app.policy_install(args("install", "--hy2-client", "auto", *change)))
        self.set(app, "APP", self.root / "previous")
        self.assertFalse(app.policy_install(args("install", "--hy2-client", "fixed")))

    def test_preview_and_repeat_leave_runtime_untouched(self):
        before = copy.deepcopy((self.cfg, self.cred))
        for name in ("web.json", "server.json"):
            (self.live / name).write_bytes(self.files()[name].encode())
        self.mock(svc, "running_matches", return_value=True)
        self.mock(svc, "active", return_value=True)
        self.mock(app.exposure, "verify")
        apply = self.mock(app, "activate")
        for module, name in ((app.certs, "obtain"), (app.exposure, "transition"), (app.bbr, "enable")):
            self.mock(module, name, side_effect=AssertionError(name))
        app.subscription(args("subscription", "--plan", "--hy2-client", "fixed"), self.cfg, self.cred)
        self.assertIn("保留原跳跃范围", self.out.getvalue())
        apply.assert_not_called()
        switch = args("subscription", "--hy2-client", "fixed")
        app.subscription(switch, self.cfg, self.cred)
        self.assertTrue(apply.call_args.kwargs["web_only"])
        candidate, identity, docs = apply.call_args.args
        self.assertEqual(identity, self.cred)
        self.assertEqual(candidate, dict(self.cfg, hy2_client="fixed"))
        self.assertEqual(docs["server.json"], self.files()["server.json"])
        with self.assertRaisesRegex(RuntimeError, "磁盘配置"):
            app.subscription(switch, candidate, self.cred)
        for name, body in docs.items():
            (self.live / name).write_bytes(body.encode())
        health = self.mock(svc, "health")
        self.mock(svc, "verify_web")
        app.subscription(switch, candidate, self.cred)
        health.assert_called_once()
        self.assertEqual(apply.call_count, 1)
        self.assertEqual((self.cfg, self.cred), before)

    def test_fixed_and_follow_status(self):
        app.show_hy2_client(self.cfg)
        self.assertIn("主端口和跳跃范围", self.out.getvalue())
        self.policy("--hy2-client", "fixed")
        app.show_hy2_client(self.cfg)
        self.assertIn("固定主端口", self.out.getvalue())
        self.policy("--hy2-client", "auto")
        self.cfg.pop("hy2_hop")
        app.show_hy2_client(self.cfg)
        self.assertIn("当前仅使用主端口", self.out.getvalue())
        current = self.out.getvalue()
        app.show_hy2_client(config("--only", "ss"))
        self.assertEqual(current, self.out.getvalue())
