"""v2.5.5. All identities, timers, service paths and network calls are local fixtures."""
import contextlib
import copy
import io
import json
from pathlib import Path
import ssl
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import deployment as d
import onevpn as app
import performance
import profiles as p
import renewal
import services as svc
from test_onevpn import config, example_keys
from installer_fixture import isolated_preflight


def args(*values):
    return app.parser().parse_args(values)


class Local(unittest.TestCase):
    def setUp(self):
        self.stack = contextlib.ExitStack()
        self.addCleanup(self.stack.close)
        self.out = self.stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
        self.root = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        isolated_preflight(self.stack, self.root)
        self.tx = self.root / ".transaction"
        self.tx.mkdir()
        self.pending = self.tx / "pending.json"
        self.live = self.root / "current"
        self.live.mkdir()
        for module in (app, d, svc):
            self.set(module, "LIVE", self.live)
            self.set(module, "DATA", self.root)
        self.set(d, "TX", self.tx)
        self.set(app, "CLI", self.root / "onevpn")
        self.mock(app.release, "architecture", return_value="amd64")
        self.set(app.portal, "ROOT", self.root / "assets")
        self.set(app.exposure, "LIVE", self.live)
        self.set(d, "JOURNAL", self.pending)
        self.set(d, "atomic", lambda path, body, *a: path.write_text(body, encoding="utf-8"))
        # Upgrade fixture from v2.5.6, independent of the current defaults.
        self.cfg = config("--only", "reality,hy2,trojan,anytls,tuic")
        with patch.object(p, "keypair", side_effect=example_keys):
            self.cred = p.credentials(self.cfg["host"], None, nodes=self.cfg["nodes"])
            self.cred["devices"] = {"phone": p.new_device(3)}
            p.credentials(self.cfg["host"], None, nodes=self.cfg["nodes"], existing=self.cred)
        self.pem = {"certificate": "crt", "key": "key"}

    def set(self, module, name, value):
        self.stack.enter_context(patch.object(module, name, value))

    def mock(self, module, name, **kw):
        return self.stack.enter_context(patch.object(module, name, **kw))

    def files(self):
        return p.render(self.cfg, self.cred, "crt", "key")

    def policy(self, *values):
        app.set_policy(args("subscription", *values), self.cfg)

    def both(self):
        server, clients = p.server_and_clients(self.cfg, self.cred, "crt", "key")
        _, _, phone = next(p.device_profiles(self.cfg, self.cred, "crt", "key", server, clients))
        return self.files(), phone


class Subscription(Local):
    def test_exceptions_priority_in_all_rule_profiles(self):
        self.policy("--allow-domain", "VPN.Example.com.", "--allow-domain", "vpn.example.com",
                    "--probe", "cloudflare")
        self.assertEqual(self.cfg["allow_domains"], ["vpn.example.com"])
        allow = "DOMAIN-SUFFIX,vpn.example.com,OneVPN"
        for docs in self.both():
            data = yaml.safe_load(docs["clash.yaml"])
            self.assertEqual(data["rules"].count(allow), 1)
            index = data["rules"].index(allow)
            self.assertGreater(index, 1)
            self.assertEqual(data["rules"][index+1], f"RULE-SET,{p.AD_RULESET},REJECT")
            for group in data["proxy-groups"][1:]:
                self.assertEqual(group["url"], p.CHECK_URLS["cloudflare"])

    def test_ad_off_has_no_provider_download_or_block_rule(self):
        original = self.files()
        self.policy("--ads", "off", "--allow-domain", "mail.example.com")
        for docs in self.both():
            for keyword in (p.AD_RULESET, "mail.example.com", "category-ads."):
                self.assertNotIn(keyword, docs["clash.yaml"])
        current = self.files()
        self.assertIn("过滤已关", current["web.json"])
        self.assertEqual(original["server.json"], current["server.json"])
        self.assertEqual(yaml.safe_load(original["clash.yaml"])["proxies"],
                         yaml.safe_load(current["clash.yaml"])["proxies"])
        self.policy("--ads", "on")
        self.assertIn("mail.example.com", self.files()["clash.yaml"])
        self.policy("--remove-domain", "mail.example.com")
        self.assertEqual(self.files(), original)

    def test_reject_invalid_domain_and_conflicting_changes(self):
        for value in ("https://a.example", "8.8.8.8", "*.example.com", "host:8080", ".com",
                      "", "localhost", "foo.example,DIRECT", "{http.vars.x}", "x.y\nMATCH,DIRECT"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                self.policy("--allow-domain", value)
        with self.assertRaises(ValueError):
            self.policy("--allow-domain", "x.test", "--remove-domain", "X.test")
        with self.assertRaises(ValueError):
            self.policy("--clear-allowlist", "--remove-domain", "x.test")
        with self.assertRaises(ValueError):
            self.policy(*[x for i in range(65) for x in ("--allow-domain", f"{i}.test")])

    def test_settings_inherit_and_reset(self):
        saved = copy.deepcopy(self.cfg)
        self.policy("--ads", "off", "--probe", "cloudflare", "--allow-domain", "mail.example.com",
                    "--health-check", "off")
        self.assertEqual(app.check_params(args("install", "--plan"), self.cfg), self.cfg)
        self.policy("--ads", "on", "--probe", "google", "--clear-allowlist", "--health-check", "default")
        self.assertEqual(self.cfg, saved)

    def test_install_policy_only_keeps_server_credentials_and_skips_system_operations(self):
        before = copy.deepcopy(self.cred)
        docs = self.files()
        for name in ("web.json", "server.json"):
            (self.live / name).write_bytes(docs[name].encode())
        self.set(app, "APP", app.SOURCE)
        self.mock(app, "read_state", return_value=(self.cfg, self.cred))
        self.mock(svc, "active", return_value=True)
        self.mock(svc, "running_matches", return_value=True)
        self.mock(app.exposure, "verify")
        apply = self.mock(app, "activate")
        blocked = [self.mock(module, name, side_effect=AssertionError(name))
                   for module, name in ((app.certs, "obtain"), (app.bbr, "enable"), (app.release, "install_bins"),
                                        (app, "network_status"), (app.performance, "plan"), (p, "credentials"))]
        app.execute(args("install", "--health-check", "off"))
        self.assertEqual(apply.call_count, 1)
        cfg, cred, files = apply.call_args.args
        self.assertTrue(apply.call_args.kwargs["web_only"])
        self.assertEqual(cfg["health_check"], "off")
        self.assertEqual(cred, before)
        self.assertEqual(files["server.json"], docs["server.json"])
        self.assertNotEqual(files["web.json"], docs["web.json"])
        self.assertNotIn(self.cred["token"], self.out.getvalue())
        for m in blocked:
            m.assert_not_called()

    def test_real_install_options_do_not_get_swallowed(self):
        self.set(app, "APP", self.root / "absent")
        self.assertFalse(app.policy_install(args("install", "--health-check", "off")))
        self.set(app, "APP", app.SOURCE)
        self.assertTrue(app.policy_install(args("install", "--ads", "off", "--no-bbr")))
        for flags in (("--mode", "lite"), ("--ufw",), ("--udp-tuning",), ("--bbr", "v3"),
                      ("--port", "web=7443"), ("--egress", "ipv4"), ("--acme",)):
            self.assertFalse(app.policy_install(args("install", "--health-check", "off", *flags)))

    def test_unchanged_preview_and_drift_cannot_switch(self):
        apply = self.mock(app, "activate")
        running = self.mock(svc, "running_matches", return_value=True)
        files = self.files()
        for name, body in files.items():
            (self.live / name).write_bytes(body.encode())
        self.mock(svc, "active", return_value=True)
        health = self.mock(svc, "health")
        self.mock(svc, "verify_web")
        app.subscription(args("subscription", "--ads", "on"), self.cfg, self.cred)
        health.assert_called_once()
        app.subscription(args("subscription", "--ads", "off", "--plan"), self.cfg, self.cred)
        self.assertIn("只重启订阅服务", self.out.getvalue())
        running.return_value = False
        with self.assertRaisesRegex(RuntimeError, "核心程序"):
            app.subscription(args("subscription", "--ads", "off"), self.cfg, self.cred)
        (self.live / "server.json").write_text("{}")
        with self.assertRaisesRegex(RuntimeError, "代理配置"):
            app.subscription(args("subscription", "--ads", "off"), self.cfg, self.cred)
        self.pending.touch()
        with self.assertRaisesRegex(RuntimeError, "尚未提交"):
            app.subscription(args("subscription", "--plan"), self.cfg, self.cred)
        apply.assert_not_called()

    def test_shared_sections_never_cross_tokens(self):
        primary, mobile = self.both()
        shared = {}
        for docs in (primary, mobile):
            body = p.subscription_body(docs["clash.yaml"], shared)
            for value, field in shared.items():
                body = body.replace("{http.vars." + field + "}", value)
            self.assertEqual(body, docs["clash.yaml"])
        self.assertTrue(shared)
        for identity in (self.cred, self.cred["devices"]["phone"]):
            for secret in (identity["token"], *identity["uuid"].values(), *identity["pw"].values()):
                self.assertNotIn(secret, "".join(shared))
        self.assertNotIn("proxies:\n- name:", "".join(shared))

    def test_rendered_capacity_and_bound_before_issuance(self):
        files = self.files()
        before = copy.deepcopy(self.cred)
        with patch.object(p, "credentials", side_effect=AssertionError), \
             patch.object(p, "keypair", side_effect=AssertionError), \
             patch.object(p, "ovpn_identity", side_effect=AssertionError):
            sizes, room = p.estimate(self.cfg, self.cred, self.pem)
            self.assertEqual(room, 31)
            self.assertEqual(sizes, {n: len(files[n].encode()) for n in ("server.json", "web.json")})
            p.estimate(config("--mode", "full"), self.cred, self.pem)
            self.assertEqual(p.estimate(config("--only", "snell"), None, {})[1], 0)
        self.assertEqual(self.cred, before)
        (self.live / "web.json").write_bytes(files["web.json"].encode())
        self.mock(app.kernel, "read_state", return_value={})
        self.mock(app, "network_status", return_value={"ipv4": True, "ipv6": True})
        self.mock(app.exposure, "plan")
        self.mock(svc, "preflight")
        issue = self.mock(app.certs, "obtain")
        with patch.object(p, "CREDENTIAL_LIMIT", sizes["web.json"]), self.assertRaisesRegex(ValueError, "预算"):
            app.install_plan(args("install", "--plan"), self.cfg, credentials=self.cred)
        issue.assert_not_called()

    def test_supplied_pem_sizes_are_included_without_opening_files(self):
        cert, key = self.root / "chain.pem", self.root / "key.pem"
        cert.write_bytes(b"c" * 8192)
        key.write_bytes(b"k" * 256)
        cfg = dict(self.cfg, cert=str(cert), key=str(key))
        with patch.object(Path, "open", side_effect=AssertionError), patch.object(p, "estimate",
                 return_value=({"web.json": 1}, 31)) as estimate:
            app.show_capacity(cfg, self.cred, supplied=True)
        self.assertEqual(estimate.call_args.args[2], {"certificate": "x" * 8192, "key": "x" * 256})
        with patch.object(p, "CREDENTIAL_LIMIT", 16000), self.assertRaisesRegex(ValueError, "web.json"):
            app.show_capacity(cfg, self.cred, supplied=True)

    def test_available_slots_drop_near_limit(self):
        # Price slots relative to the live templates rather than a hard-coded
        # byte count. The portal size changes independently of device identity.
        web = "web.json"
        current = p.estimate(self.cfg, self.cred, self.pem)[0][web]
        overhead = p.CREDENTIAL_LIMIT - p.budget(web)
        with patch.object(p, "CREDENTIAL_LIMIT", current + overhead + 1):
            self.assertEqual(p.estimate(self.cfg, self.cred, self.pem)[1], 0)
        with patch.object(p, "CREDENTIAL_LIMIT", current + overhead + 48000):
            sizes, room = p.estimate(self.cfg, self.cred, self.pem)
            self.assertLess(sizes[web], p.budget(web))
            self.assertGreater(room, 0)
            self.assertLess(room, 10)
            self.assertEqual(sizes[web], current)


class Renewal(Local):
    def test_tracking_namespaces_and_recovers(self):
        read = lambda: (self.cfg, self.cred)
        self.assertEqual(renewal.read(self.root, self.cfg), {})
        for i in (1, 2):
            with self.assertRaises(RuntimeError), renewal.track(self.root, read):
                self.assertEqual(renewal.read(self.root, self.cfg)["state"], "running")
                raise RuntimeError(self.cred["token"])
            entry = renewal.read(self.root, self.cfg)
            self.assertEqual(entry["failures"], i)
            self.assertFalse(entry["success"])
            self.assertNotIn(self.cred["token"], str(entry))
        with renewal.track(self.root, read):
            pass
        final = renewal.read(self.root, self.cfg)
        self.assertEqual((final["failures"], final["state"]), (0, "ok"))
        self.assertGreater(final["success"], 0)
        self.assertFalse(renewal.read(self.root, dict(self.cfg, cert="renewed")))
        self.assertFalse(renewal.read(self.root, dict(self.cfg, host="other.test")))

    def test_oneshot_distinguishes_failure_retry_and_idle(self):
        for active, sub, result, stamp, want in (
                ("inactive", "dead", "success", 0, "unseen"), ("inactive", "dead", "success", 42, "ok"),
                ("failed", "failed", "timeout", 1, "failed"), ("activating", "start", "success", 0, "running"),
                ("activating", "auto-restart", "exit-code", 1, "retrying")):
            text = (f"LoadState=loaded\nActiveState={active}\nSubState={sub}\nResult={result}\n"
                    f"ExecMainExitTimestampMonotonic={stamp}\n")
            with self.subTest(want=want), patch.object(subprocess, "run",
                    return_value=subprocess.CompletedProcess([], 0, stdout=text)):
                self.assertEqual(renewal.service_result(app.RENEW), want)
        with patch.object(subprocess, "run", side_effect=OSError):
            self.assertEqual(renewal.service_result(app.RENEW), "unknown")

    def test_expiry_thresholds_and_external_guidance(self):
        self.mock(renewal.time, "time", return_value=1000)
        end = self.mock(ssl, "cert_time_to_seconds")
        service = self.mock(renewal, "service_result", return_value="failed")
        for hours, want in ((1, "严重"), (24, "严重"), (48, "预警"), (49, "注意")):
            end.return_value = 1000 + hours * 3600
            issue = renewal.report(self.root, self.cfg, "test", app.RENEW)
            self.assertIn(want, issue)
            self.assertIn("TCP 80", issue)
        self.assertIn("TCP 443", renewal.report(self.root, dict(self.cfg, challenge="tls"), "test", app.RENEW))
        self.assertIn("外部", renewal.report(self.root, dict(self.cfg, cert="x"), "test", app.RENEW))
        renewal.mark_start(self.root, self.cfg)
        for good in ("ok", "unseen", "running"):
            service.return_value = good
            self.assertFalse(renewal.report(self.root, self.cfg, "test", app.RENEW))
        end.return_value = 800
        self.assertIn("严重", renewal.report(self.root, self.cfg, "test", app.RENEW))

    def test_no_false_check_success_after_failed_renewal_or_broken_socket(self):
        renewal.mark_start(self.root, self.cfg)
        for name, body in self.files().items():
            (self.live / name).write_bytes(body.encode())
        self.mock(renewal, "timer_status", return_value=dict(enabled=True, active=True, next="12:00 UTC"))
        self.mock(app, "read_state", return_value=(self.cfg, self.cred))
        self.mock(app, "live_pem", return_value=self.pem)
        self.mock(app, "expiry", return_value="Jan  1 00:00:00 2038 GMT")
        self.mock(app, "verify_devices")
        self.mock(app.kernel, "status")
        self.mock(app.exposure, "verify")
        self.mock(svc, "validate")
        self.mock(svc, "health")
        active = self.mock(svc, "active", return_value=True)
        result = self.mock(renewal, "service_result", return_value="failed")
        with self.assertRaisesRegex(RuntimeError, "续期检查异常"):
            app.execute(args("check"))
        result.return_value = "ok"
        active.side_effect = lambda unit: unit != svc.DOWNLOAD_SOCKET
        with self.assertRaisesRegex(RuntimeError, "onevpn-download.socket"):
            app.execute(args("check"))
        self.assertNotIn("本机检查通过", self.out.getvalue())
        active.side_effect = None
        app.execute(args("check"))
        self.assertIn("本机检查通过", self.out.getvalue())

    def test_unchanged_renew_verifies_live_instead_of_blind_success(self):
        for name, body in self.files().items():
            (self.live / name).write_bytes(body.encode())
        self.mock(app, "read_state", return_value=(self.cfg, self.cred))
        self.mock(app.certs, "obtain", return_value=("crt", "key"))
        self.mock(svc, "health", side_effect=ssl.SSLCertVerificationError("expired"))
        activate = self.mock(app, "activate")
        with self.assertRaises(ssl.SSLCertVerificationError):
            app.execute(args("renew"))
        activate.assert_not_called()
        self.assertNotIn("无需重启", self.out.getvalue())

    def test_bad_history_is_visible_then_repaired(self):
        (self.root / "renewal.json").write_bytes(b"{")
        self.mock(renewal, "service_result", return_value="ok")
        self.assertIn("无法读取", renewal.report(self.root, self.cfg, "Jan  1 00:00:00 2038 GMT", app.RENEW))
        with renewal.track(self.root, lambda: (self.cfg, self.cred)):
            pass
        self.assertEqual(renewal.read(self.root, self.cfg)["state"], "ok")


class Recovery(Local):
    def setUp(self):
        super().setUp()
        self.old = self.root / "set-abcdefgh"
        self.old.mkdir()
        (self.old / "web.json").write_bytes(b"old")
        self.log = dict(old=self.old.name, new="set-ijklmnop", installed=True, files=[], udp={},
                        baseline=d.snapshot(self.old))
        self.save()
        self.current = self.mock(d, "current", return_value=self.old.name)
        self.ctl = self.mock(d, "ctl")
        self.switch = self.mock(d, "switch_to")
        self.health = self.mock(d, "old_health", return_value=False)
        self.repair = self.mock(d, "repair_certificate")
        self.close = self.mock(d, "close")

    def save(self):
        self.pending.write_text(json.dumps(self.log), encoding="utf-8")

    def test_guard_never_orders_certificates(self):
        with self.assertRaisesRegex(RuntimeError, "证书已过期"):
            d.recover()
        self.close.assert_not_called()
        self.repair.assert_not_called()
        self.assertTrue(self.pending.exists())

    def test_repair_allowed_only_on_recognized_expiry(self):
        self.assertEqual(d.recover(repair_tls=True), d.TLS_REPAIRED)
        self.repair.assert_called_once()
        self.close.assert_called_once()
        self.repair.reset_mock()
        self.close.reset_mock()
        self.health.side_effect = ssl.SSLCertVerificationError("wrong hostname")
        with self.assertRaisesRegex(RuntimeError, "wrong hostname"):
            d.recover(repair_tls=True)
        self.repair.assert_not_called()
        self.close.assert_not_called()

    def test_restored_check_exits_only_for_expiration(self):
        self.mock(app, "read_state", return_value=(self.cfg, self.cred))
        self.mock(svc, "validate")
        exc = ssl.SSLCertVerificationError("test")
        self.mock(svc, "health", side_effect=exc)
        with patch.object(sys, "path", sys.path.copy()):
            for error in (9, 18, 20, 62, 64):
                exc.verify_code = error
                with self.assertRaises(ssl.SSLCertVerificationError):
                    d.restored_check()
            exc.verify_code = 10
            self.assertEqual(d.restored_check(), d.EXPIRED)

    def test_tampered_rollback_set_stays_pending(self):
        (self.old / "web.json").write_bytes(b"changed")
        with self.assertRaisesRegex(RuntimeError, "外部修改"):
            d.recover(repair_tls=True)
        self.switch.assert_not_called()
        self.repair.assert_not_called()
        self.close.assert_not_called()

    def test_interrupted_switch_verifies_staged_files(self):
        staged = self.root / "set-newertls"
        staged.mkdir()
        (staged / "server.json").write_bytes(b"repaired")
        self.log.update(repair=staged.name, repaired_files=d.snapshot(staged))
        self.save()
        self.current.return_value = staged.name
        self.health.return_value = True
        self.assertEqual(d.recover(), d.TLS_REPAIRED)
        self.switch.assert_not_called()
        self.repair.assert_not_called()
        self.close.assert_called_once()
        (staged / "server.json").write_bytes(b"changed")
        with self.assertRaisesRegex(RuntimeError, "已被修改"):
            d.recover(repair_tls=True)

    def test_web_only_rollback_leaves_core_and_timer(self):
        self.log["web_only"] = True
        self.save()
        self.health.return_value = True
        self.assertTrue(d.recover())
        self.ctl.assert_any_call("restart", svc.WEB)
        for call in self.ctl.call_args_list:
            self.assertNotIn(svc.CORE, call.args)
            self.assertNotIn(svc.TIMER, call.args)


class MigrationAndDiagnosis(Local):
    def test_hop_ranges_change_and_listener_reuse(self):
        before = dict(self.cfg, hy2_hop=[23000, 23007])
        after = dict(self.cfg, hy2_hop=[23004, 23011])
        add, keep, retire = app.hop_changes(before, after)
        self.assertEqual(list(map(app.ranges, (add, keep, retire))), ["23008-23011", "23004-23007", "23000-23003"])
        app.show_hop_changes(before, self.cfg)
        self.assertIn("可核对撤销 23000-23007", self.out.getvalue())
        changed = dict(self.cfg, ports=dict(self.cfg["ports"], tuic=23002))
        self.assertEqual([app.ranges(x) for x in app.hop_changes(before, changed)],
                         ["无", "23002", "23000-23001,23003-23007"])
        self.assertEqual(app.ranges(app.hop_changes(changed, before)[0]), "23000-23001,23003-23007")

    def test_retire_experimental_flags_and_ports(self):
        previous = dict(self.cfg, ports=dict(self.cfg["ports"], hy2=25555),
                        naive=True, naive_port=20998, web_h3=True, health_check="off")
        new = app.check_params(args("install", "--plan", "--no-naive"), previous)
        for key in ("naive", "naive_port", "web_h3"):
            self.assertNotIn(key, new)
        self.assertEqual(new["health_check"], "off")
        ports = app.previous_ports(previous) - set(svc.ports_for(new))
        self.assertEqual(ports, {("tcp", 20998), ("udp", 20998), ("udp", 443)})
        reused = dict(new, ports=dict(new["ports"], hy2=443))
        self.assertNotIn(("udp", 443), app.previous_ports(previous) - set(svc.ports_for(reused)))
        self.assertNotIn("naive", p.NODES)
        self.assertFalse(any("naive" in name for name in p.render(new, self.cred, "crt", "key")))

    def test_no_naive_retires_only_obsolete_identity_fields(self):
        original = copy.deepcopy(self.cred)
        for obj in [self.cred, self.cred["devices"]["phone"]]:
            obj["pw"]["naive"] = "old-experimental-key"
        previous = dict(self.cfg, naive=True, naive_port=20997)
        self.mock(app, "read_state", return_value=(previous, self.cred))
        self.mock(app, "install_plan", return_value=(self.cfg, False))
        self.mock(app, "changes", return_value={})
        self.mock(app, "staging", return_value=contextlib.nullcontext(self.root))
        self.mock(app.socket, "getaddrinfo")
        self.mock(app.exposure, "plan", return_value={})
        self.mock(app.exposure, "challenge_rules", return_value={})
        self.mock(app.performance, "recover")
        self.mock(app.release, "install_bins")
        self.mock(app.certs, "obtain", return_value=("crt", "key"))
        self.mock(app, "urls")
        activate = self.mock(app, "activate")
        app.execute(args("install", "--no-bbr", "--no-naive"))
        self.assertEqual(activate.call_args.args[1], original)
        self.assertEqual(activate.call_args.kwargs["retired"], {("tcp", 20997), ("udp", 20997)})

    def test_ip_migration_uses_actual_old_sni(self):
        old = config("--host", "8.8.8.8")
        self.mock(app.kernel, "read_state", return_value={})
        self.mock(app, "network_status", return_value={"ipv4": True, "ipv6": True})
        self.mock(app, "show_capacity")
        self.mock(svc, "preflight")
        self.mock(app.exposure, "plan")
        for sni in ("", "onevpn.invalid"):
            self.out.truncate(0)
            self.out.seek(0)
            (self.live / "server.json").write_text(json.dumps(
                {"inbounds": [{"tag": "reality", "tls": {"server_name": sni}}]}))
            app.install_plan(args("install", "--plan"), old)
            self.assertEqual("握手名称会改变" in self.out.getvalue(), bool(sni))

    def test_schema_accepts_existing_and_rejects_unknown(self):
        state = {"credentials": self.cred, "settings": self.cfg}
        path = self.live / "state.json"
        path.write_text(json.dumps(state))
        self.assertEqual(app.read_state(), (self.cfg, self.cred))
        path.write_text(json.dumps(dict(state, schema=99)))
        with self.assertRaisesRegex(RuntimeError, "配置格式"):
            app.read_state()

    def test_connectivity_uses_two_lightweight_targets_only(self):
        for current, other in (("google", "cloudflare"), ("cloudflare", "google")):
            with patch.object(performance, "probe", side_effect=[None, 4]) as probe:
                self.assertFalse(performance.connectivity("ipv4", p.CHECK_URLS[current]))
                self.assertEqual([a.args[0][1] for a in probe.call_args_list],
                                 [p.CHECK_URLS[current], p.CHECK_URLS[other]])
                self.assertTrue(all(a.args[0][2:] == (204, 0) and a.args[1] == "ipv4"
                                    for a in probe.call_args_list))
                self.assertIn("--probe " + other, self.out.getvalue())
        with patch.object(performance, "probe", return_value=1):
            self.assertTrue(performance.connectivity("dual", None))

    def test_diagnose_is_passive_unless_explicit(self):
        self.mock(app, "read_state", return_value=(self.cfg, self.cred))
        self.mock(app.kernel, "read_state", return_value={})
        self.mock(performance, "diagnose")
        self.mock(performance, "notice")
        probe = self.mock(performance, "probe", return_value=4)
        health = self.mock(svc, "health")
        app.inspect_performance(args("diagnose"))
        probe.assert_not_called()
        health.assert_not_called()
        app.inspect_performance(args("diagnose", "--connectivity"))
        self.assertEqual(probe.call_count, 2)
        health.assert_called_once()
        self.assertNotIn(self.cred["token"], self.out.getvalue())

    def test_cannot_reuse_when_loaded_credentials_are_unavailable(self):
        self.set(svc, "UNITS", self.root)
        self.set(svc, "PROC", self.root / "proc")
        (self.root / svc.WEB).write_text(svc.service(svc.WEB), encoding="utf-8")
        info = f"MainPID=473\nActiveState=active\nFragmentPath={self.root / svc.WEB}\nNeedDaemonReload=no"
        with patch.object(subprocess, "check_output", return_value=info):
            self.assertFalse(svc.running_matches(svc.WEB, self.live, self.root))
        (self.live / "web.json").write_text("{}")
        with patch.object(subprocess, "check_output", side_effect=OSError):
            self.assertFalse(svc.running_matches(svc.WEB, self.live, self.root))

    def test_timer_and_socket_are_not_treated_as_persistent_download_process(self):
        units = svc.service_files()
        self.assertIn("Type=oneshot", units[svc.RENEW])
        self.assertIn("Restart=on-failure", units[svc.RENEW])
        self.assertIn("Persistent=true", units[svc.TIMER])
        self.assertIn(svc.DOWNLOAD_SOCKET, units[svc.WEB])


if __name__ == "__main__":
    unittest.main()
