"""OneVPN 2.2.1 regression coverage. No external routes or host firewall required."""
import contextlib
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import deployment as d
import exposure as fw
import onevpn as app
import profiles as p
import services as svc
from test_onevpn import config, example_keys
from installer_fixture import isolated_preflight


def args(*options):
    return app.parser().parse_args(["install", *options])


class Isolated(unittest.TestCase):
    def setUp(self):
        self.stack = contextlib.ExitStack()
        self.addCleanup(self.stack.close)
        self.out = self.stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
        self.tmp = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        isolated_preflight(self.stack, self.tmp)
        for mod in (fw, app, svc, d):
            self.mock(mod, "LIVE", self.tmp / "current")
        self.mock(d, "JOURNAL", self.tmp / "pending.json")
        self.mock(app, "DATA", self.tmp)
        self.mock(app.portal, "ROOT", self.tmp / "assets")
        self.mock(app.kernel, "read_state", return_value={})
        self.mock(app.release, "architecture", return_value="amd64")
        self.mock(app.bbr, "current", return_value="cubic")
        self.mock(app, "network_status", return_value={"ipv4": True, "ipv6": True})
        self.mock(sys.stdin, "isatty", return_value=False)

    def mock(self, obj, key, *pos, **kw):
        return self.stack.enter_context(patch.object(obj, key, *pos, **kw))


class History(Isolated):
    # The old four-node selection deliberately includes both dormant ports.
    with_legacy_ports = ("--only", "hy2,reality,snell,ss")

    def setUp(self):
        super().setUp()
        self.table = self.mock(svc, "proc_ports", return_value={})
        self.mock(svc, "service_sockets", return_value=set())
        self.mock(svc, "bindable", return_value=True)
        self.mock(svc, "reserved_ports", return_value=set())
        self.mock(svc, "ephemeral", return_value=range(32768, 61000))
        self.mock(svc, "port_order", return_value=range(15100, 15300))
        # Port previews must not inspect UFW on a developer's machine or CI runner.
        self.mock(fw, "shutil").which.return_value = None

    @staticmethod
    def step(previous, *flags, cred=None):
        parsed = args("--host", "onevpn.test", "--accept-tos", *flags)
        cfg = app.check_params(parsed, previous)
        svc.preflight(cfg, previous, app.fixed_ports(parsed), cred)
        return json.loads(json.dumps(cfg))

    def install(self, previous=None, *flags):
        parsed = args("--host", "onevpn.test", "--accept-tos", *flags)
        return app.install_plan(parsed, previous)[0]

    def test_default_web_and_random_hop(self):
        self.mock(fw, "redirect")
        first = self.install()
        self.assertEqual(first["ports"]["web"], 443)
        self.assertNotIn("web_h3", first)
        self.assertTrue(all(10000 <= first["ports"][n] < 30000 for n in first["nodes"]))
        lo, hi = first["hy2_hop"]
        self.assertEqual(hi - lo, 7)
        self.assertTrue(set(range(lo, hi+1)).isdisjoint(first["ports"].values()))
        self.assertEqual(self.install(first), first)
        preview = self.install(None, "--plan")
        # Only a real ACME install saves the account email.
        self.assertEqual(preview, {k: v for k, v in first.items() if k != "email"})

    def test_web_only_requires_tcp(self):
        for net, expected in (("tcp", 15101), ("udp", 443)):
            self.table.return_value = {(net, 443): {123}, ("udp", 15100): {456}}
            cfg = self.step(None)
            self.assertEqual(cfg["ports"]["web"], expected)
            self.assertNotIn("web_h3", cfg)
            self.assertNotIn(("udp", expected), p.bindings(cfg))
            if expected != 443:
                self.assertIn(":15101/", p.subscription_base(cfg, "test"))
        self.assertEqual(self.step(None, "--port", "web=443")["ports"]["web"], 443)
        self.assertEqual(self.install(None, "--no-http3", "--no-hy2-hop")["ports"]["web"], 443)

    def test_keep_legacy_443_and_disabled_hop(self):
        old = self.step(None, "--port", "web=443", "--port", "hy2=443")
        self.assertEqual(self.install(old), old)
        self.assertNotIn("hy2_hop", self.install(None, "--no-hy2-hop"))
        self.assertNotIn("hy2_hop", self.install(None, "--only", "ss"))
        self.mock(fw, "redirect")
        self.assertIn("hy2_hop", self.install(old, "--hy2-hop", "auto"))
        self.assertEqual(self.install(old, "--hy2-hop", "21110-21111")["hy2_hop"], [21110, 21111])

    def test_auto_hop_avoids_busy_ranges(self):
        self.table.return_value = {("tcp", 15105): {123}, ("udp", 15110): {456}}
        self.mock(svc, "reserved_ports", return_value={15115})
        self.mock(svc, "ephemeral", return_value=range(15116, 15121))
        self.mock(svc, "bindable", side_effect=lambda net, port: port != 15123)
        self.assertEqual(svc.random_hop({"ports": {"web": 15130}}), [15131, 15138])
        self.mock(svc, "port_order", return_value=[29997])
        with self.assertRaises(RuntimeError):
            svc.random_hop({"ports": {}})

    def test_default_hop_fallback_but_explicit_requires_nft(self):
        self.mock(fw, "redirect", side_effect=RuntimeError("missing nft"))
        self.assertNotIn("hy2_hop", self.install())
        with self.assertRaisesRegex(RuntimeError, "missing nft"):
            self.install(None, "--hy2-hop", "auto")

    def test_upgrade_h3_preserves_links_ports_and_hop(self):
        self.mock(fw, "redirect")
        for port in (443, 18443):
            active = self.install(None, "--port", f"web={port}", "--hy2-hop", "21110-21117")
            old = dict(active, web_h3=True)
            for flags in ((), ("--plan",), ("--no-http3",)):
                self.assertEqual(self.install(old, *flags), active)
                self.assertTrue(old["web_h3"])
            self.assertNotIn(("udp", port), p.bindings(old))
            self.assertEqual(app.previous_ports(old) - set(p.bindings(active)), {("udp", port)})
            self.assertEqual(app.previous_ports(active), set(p.bindings(active)))
            web = p.web_config(old, "test", "cert", "key", {"clash.yaml": "proxies: []"})["apps"]["http"]["servers"]["subscription"]
            self.assertEqual(web["protocols"], ["h1", "h2"])

    def test_hy2_keeps_same_number_as_web(self):
        cfg = self.step(None, "--port", "web=443", "--port", "hy2=443")
        self.assertEqual(p.bindings(cfg)["udp", 443], "hy2")
        self.assertEqual(p.bindings(cfg)["tcp", 443], "web")
        self.assertEqual(self.install(cfg), cfg)

    def test_upgrade_retires_only_managed_web_udp(self):
        cfg = self.step(None, "--only", "reality")
        rules = {"443/udp": "web-old", "443/tcp": "keep"}
        self.mock(fw, "load", return_value={"ufw": rules})
        self.mock(fw, "ufw_state", return_value=[
            f"ufw allow {key} comment '{tag}'" for key, tag in rules.items()])
        docs = fw.plan(cfg, p.bindings(cfg))
        self.assertEqual(json.loads(docs["ufw.json"]), {"443/tcp": "keep"})

    def pause(self):
        first = self.step(None, *self.with_legacy_ports, "--port", "ss=17888", "--port", "snell=17889")
        return self.step(first, "--only", "reality,hy2")

    def test_fixed_pair_resumes_and_explicit_override_wins(self):
        pause = self.pause()
        for flags, expected in (((), 17888), (("--port", "ss=19222"), 19222)):
            restored = self.step(pause, *self.with_legacy_ports, *flags)
            self.assertEqual(restored["ports"]["ss"], expected)
            self.assertEqual(restored["ports"]["snell"], 17889)
        self.assertEqual(pause["ports"]["ss"], 17888)

    def test_first_enable_avoids_template_even_after_migration(self):
        for old in (None, config("--only", "reality")):
            for flags, nodes in ((("--mode", "recommended"), p.RECOMMENDED),
                                 (self.with_legacy_ports, ("hy2", "reality", "snell", "ss"))):
                target = self.step(old, *flags)
                for name in set(nodes) - {"reality"}:
                    self.assertNotIn(target["ports"][name], p.PORTS.values())
                self.assertEqual(set(target["port_history"]), set(nodes))

    def test_saved_random_ports_and_hop_survive_cycle(self):
        original = self.step(None, "--hy2-hop", "22220-22227", "--port", "hy2=18080")
        pause = self.step(original, "--mode", "lite")
        restored = self.step(pause, "--mode", "recommended")
        self.assertEqual(restored, original)

    def test_legacy_custom_and_credential_evidence(self):
        pause = self.pause()
        pause.pop("port_history")
        pause["ports"]["snell"] = p.PORTS["snell"]
        restored = self.step(pause, *self.with_legacy_ports, cred={"pw": {"snell": "test"}})
        self.assertEqual(restored["ports"]["ss"], 17888)
        self.assertEqual(restored["ports"]["snell"], p.PORTS["snell"])

    def test_only_conflict_reassigned_even_if_udp_only(self):
        pause = self.pause()
        self.table.return_value = {("udp", 17888): {"foreign"}}
        current = self.step(pause, *self.with_legacy_ports)
        self.assertNotEqual(current["ports"]["ss"], 17888)
        self.assertEqual(current["ports"]["snell"], 17889)
        with self.assertRaisesRegex(RuntimeError, "已占用"):
            self.step(pause, *self.with_legacy_ports, "--port", "ss=17888")

    def test_hop_range_displaces_only_dormant_port(self):
        pause = self.step(self.pause(), "--only", "reality,hy2", "--hy2-hop", "17880-17888")
        restored = self.step(pause, *self.with_legacy_ports)
        self.assertNotIn(restored["ports"]["ss"], range(17880, 17889))
        self.assertEqual(restored["ports"]["snell"], 17889)
        self.assertEqual(restored["hy2_hop"], [17880, 17888])
        with self.assertRaisesRegex(RuntimeError, "跳跃端口"):
            self.step(pause, *self.with_legacy_ports, "--port", "ss=17888")

    def test_new_explicit_beats_old_dormant(self):
        restored = self.step(self.pause(), *self.with_legacy_ports, "--port", "ss=17889")
        self.assertEqual(restored["ports"]["ss"], 17889)
        self.assertNotEqual(restored["ports"]["snell"], 17889)


class Capacity(Isolated):
    def test_budget_utf8_id_and_reserve(self):
        for name in ("web.json", "server.json"):
            room = (1 << 20) - p.CREDENTIAL_RESERVE - len(name)
            head = len(p.credential_json(name, ["汉"]).encode())
            data = ["汉" + "x" * (room - head)]
            self.assertEqual(len(p.credential_json(name, data).encode()), room)
            with self.assertRaisesRegex(ValueError, name):
                p.credential_json(name, [data[0] + "x"])

    def test_device_series_and_actual_bytes(self):
        cfg = config()
        with patch.object(p, "keypair", side_effect=example_keys):
            cred = p.credentials(cfg["host"], None, nodes=cfg["nodes"])
            cred["devices"] = {f"d{k}": p.new_device(k+3) for k in range(19)}
            p.credentials(cfg["host"], None, nodes=cfg["nodes"], existing=cred)
            with patch.object(p, "credential_json", wraps=p.credential_json) as encode:
                files = p.render(cfg, cred, "crt", "key")
            self.assertEqual([c.args[0] for c in encode.call_args_list], ["server.json", "web.json"])
            app.LIVE.mkdir()
            for name in ("web.json", "server.json"):
                path = app.LIVE / name
                path.write_bytes(files[name].encode())
                self.assertLessEqual(path.stat().st_size + len(name) + p.CREDENTIAL_RESERVE, 1 << 20)
                self.assertEqual(json.loads(path.read_bytes()), json.loads(files[name]))
            self.assertLess(len(json.dumps(json.loads(files["web.json"]), indent=2).encode()), 1 << 20)
            app.device(app.parser().parse_args(["device", "list"]), cfg, cred)
            for name in ("web.json", "server.json"):
                self.assertIn(f"{(app.LIVE / name).stat().st_size / 1024:.1f} KiB", self.out.getvalue())
            self.assertIn("19 / 32", self.out.getvalue())
            self.assertNotIn(cred["token"], self.out.getvalue())
            # Sharing non-secret policy sections now fits all 32 slots.
            for k in range(19, 32):
                cred["devices"][f"d{k}"] = p.new_device(k+3)
            p.credentials(cfg["host"], None, nodes=cfg["nodes"], existing=cred)
            web = p.render(cfg, cred, "crt", "key")["web.json"]
            self.assertLess(len(web.encode()) + p.CREDENTIAL_RESERVE + len("web.json"), 1 << 20)
            limit = len(web.encode()) + p.CREDENTIAL_RESERVE + len("web.json") - 1
            with patch.object(p, "CREDENTIAL_LIMIT", limit), self.assertRaisesRegex(ValueError, "web.json"):
                p.render(cfg, cred, "crt", "key")

    def test_server_rejected_independently(self):
        cfg = config("--only", "ss")
        cred = p.credentials(cfg["host"], None, nodes=cfg["nodes"])
        server, clients = p.server_and_clients(cfg, cred, "crt", "key")
        server["pad"] = "x" * (1 << 20)
        with patch.object(p, "server_and_clients", return_value=(server, clients)):
            with self.assertRaisesRegex(ValueError, "server.json"):
                p.render(cfg, cred, "crt", "key")


class Firewall(Isolated):
    tag = "OneVPN-0123456789abcdef"
    key = "80/tcp"

    def setUp(self):
        super().setUp()
        self.cfg = config()
        self.ports = {("tcp", 80): "acme"}
        self.lines = []
        self.read = self.mock(fw, "ufw_state", return_value=self.lines)
        self.mock(fw, "ufw_enabled", return_value=True)
        self.write = self.mock(fw, "run", return_value="Status: active\n")
        self.mock(fw.shutil, "which", return_value="/usr/sbin/ufw")
        fw.LIVE.mkdir()

    def record(self):
        (fw.LIVE / "ufw.json").write_text(json.dumps({self.key: self.tag}))

    def test_missing_managed_rule_requires_authorization(self):
        self.record()
        with self.assertRaisesRegex(RuntimeError, "--ufw"):
            fw.plan(self.cfg, self.ports)
        with self.assertRaisesRegex(RuntimeError, "--ufw"):
            fw.plan(self.cfg, self.ports, preview=True)
        self.assertEqual(fw.plan(self.cfg, self.ports, True, preview=True), {})
        docs = fw.plan(self.cfg, self.ports, True)
        replacement = json.loads(docs["ufw.json"])
        self.assertNotEqual(replacement[self.key], self.tag)
        self.assertEqual(fw.challenge_rules(self.ports, docs), replacement)
        self.assertEqual(fw.load(fw.LIVE)["ufw"][self.key], self.tag)
        self.assertEqual(fw.current_network(fw.LIVE, {"ufw": replacement})["ufw"], {})
        self.write.assert_not_called()

    def test_confirm_restoration_without_port_changes(self):
        for old in (False, True):
            if old:
                self.record()
            with patch("builtins.input", return_value="y") as prompt:
                docs = fw.plan(self.cfg, self.ports, interactive=True)
                prompt.assert_called_once()
            self.assertIn(self.key, json.loads(docs["ufw.json"]))

    def test_not_asked_if_matching(self):
        self.record()
        self.lines.append(f"ufw allow {self.key} comment '{self.tag}'")
        with patch("builtins.input", side_effect=AssertionError):
            docs = fw.plan(self.cfg, self.ports, interactive=True)
        self.assertEqual(fw.challenge_rules(self.ports, docs), {})
        self.assertEqual(json.loads(docs["ufw.json"]), {self.key: self.tag})
        self.lines.clear()
        with self.assertRaises(RuntimeError):
            fw.challenge_rules(self.ports, docs)
        with self.assertRaises(RuntimeError):
            fw.current_network(fw.LIVE, fw.load(fw.LIVE))

    def test_changed_records_are_preserved(self):
        self.record()
        for line in ("ufw deny 80/tcp", "ufw allow 80/tcp comment 'owner'", "ufw allow 80"):
            self.lines[:] = [line]
            with self.assertRaisesRegex(RuntimeError, "冲突"):
                fw.plan(self.cfg, self.ports, True)
            with self.assertRaises(RuntimeError):
                fw.verify()
            fw.allow_diff({self.key: self.tag}, {})
            self.assertEqual(self.lines, [line])
        self.write.assert_not_called()

    def test_existing_ranges_and_external_rules(self):
        for line in ("ufw allow 80", "ufw allow 79:81/tcp", "ufw allow 70,80,90/tcp",
                     "ufw allow from 192.0.2.1 to any port 80 proto tcp"):
            self.lines[:] = [line]
            self.assertEqual(fw.plan(self.cfg, self.ports, True), {})
        for line in ("ufw allow 80/udp", "ufw allow 180/tcp", "ufw allow 1800/tcp comment '80'"):
            self.lines[:] = [line]
            self.assertIn("ufw.json", fw.plan(self.cfg, self.ports, True))
        self.write.assert_not_called()

    def test_unmanaged_deny_blocks_preview_and_unattended_install(self):
        self.lines[:] = ["ufw deny 80/tcp"]
        for preview in (True, False):
            with self.assertRaisesRegex(RuntimeError, "规则冲突"):
                fw.plan(self.cfg, self.ports, preview=preview)
        for call in self.write.call_args_list:
            self.assertEqual(call.args, ("ufw", "status"))

    def test_challenge_selection_http_tls_and_owned_cert(self):
        for n in (80, 443):
            key = f"{n}/tcp"
            docs = {"ufw.json": json.dumps({key: self.tag, "8443/tcp": self.tag})}
            ports = {("tcp", n): "acme", ("tcp", 8443): "reality"}
            self.assertEqual(fw.challenge_rules(ports, docs), {key: self.tag})
            self.assertEqual(fw.challenge_rules({("tcp", n): "web"}, docs), {})

    def test_external_deny_not_overwritten_in_recovery(self):
        self.lines.append("ufw deny 80/tcp")
        fw.allow_diff({}, {self.key: self.tag}, restoring=True)
        self.write.assert_not_called()

    def test_verify_before_commit(self):
        self.record()
        with patch.object(app, "DATA", self.tmp), patch.object(app, "deployment") as dep, \
                patch.object(svc, "validate"), patch.object(svc, "ctl"), patch.object(svc, "health"), \
                patch.object(svc, "active", return_value=True):
            dep.prepare.return_value = {}
            with self.assertRaisesRegex(RuntimeError, "受管规则"):
                app.activate(self.cfg, {"token": "temporary"}, {})
            dep.close.assert_not_called()
            dep.recover.assert_called_once()


class Preview(Isolated):
    def setUp(self):
        super().setUp()
        self.mock(sys, "platform", "linux")
        self.mock(os, "geteuid", return_value=0, create=True)
        self.cfg = config()
        self.cfg["host"] = "onevpn.test"
        self.cred = {"token": "temp"}
        self.mock(app, "read_state", return_value=(self.cfg, self.cred))
        self.mock(svc, "preflight")
        self.mock(fw, "plan", return_value={})
        self.start = self.mock(app, "staging")
        self.mock(app.performance, "notice")

    def test_device_block_never_claims_success(self):
        self.cred["devices"] = {"phone": {}}
        for opts in (["--plan"], []):
            with self.assertRaisesRegex(ValueError, "全部失效"):
                app.execute(args("--only", "ss,snell", *opts))
        self.assertNotIn("可以继续", self.out.getvalue())
        self.start.assert_not_called()

    def test_trial_and_uncommitted_block(self):
        with patch.object(app.kernel, "read_state", return_value={"phase": "trial"}):
            with self.assertRaisesRegex(RuntimeError, "试启动"):
                app.execute(args("--plan"))
        d.JOURNAL.touch()
        with self.assertRaisesRegex(RuntimeError, "尚未提交"):
            app.execute(args("--plan"))
        self.assertNotIn("可以继续", self.out.getvalue())
        self.start.assert_not_called()

    def test_all_checks_before_success(self):
        with patch.object(app, "changes", side_effect=ValueError("late check")):
            with self.assertRaisesRegex(ValueError, "late check"):
                app.execute(args("--plan"))
        self.assertNotIn("可以继续", self.out.getvalue())
        self.assertFalse(app.execute(args("--plan")))
        self.assertEqual(self.out.getvalue().count("可以继续"), 1)

    def test_web_and_cli_default_label(self):
        page = p.import_route(self.cfg, self.cred["token"])
        self.assertIn("中国大陆直连 · 稳定优先", page["handle"][0]["body"])

    def test_rotation_only_announced_after_success(self):
        self.cred["devices"] = {"phone": p.new_device(3)}
        self.mock(app, "live_pem", return_value={"certificate": "fixture", "key": "fixture"})
        self.mock(p, "keypair", side_effect=example_keys)
        self.mock(app, "urls")
        activate = self.mock(app, "activate", side_effect=RuntimeError("activation failure"))
        op = app.parser().parse_args(["rotate-all"])
        with self.assertRaisesRegex(RuntimeError, "activation failure"):
            app.execute(op)
        self.assertNotIn("已更新", self.out.getvalue())
        activate.side_effect = None
        app.execute(op)
        self.assertEqual(self.out.getvalue().count("设备链接也已更新"), 1)


if __name__ == "__main__":
    unittest.main()
