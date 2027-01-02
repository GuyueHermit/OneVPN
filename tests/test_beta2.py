"""Naive defaults, stable upgrades, shared listeners and the single primary export."""
import contextlib
import copy
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
from urllib.parse import unquote

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import onevpn as app
import profiles as p
import services as svc
from test_onevpn import example_keys


class Naive(unittest.TestCase):
    def setUp(self):
        mocks = contextlib.ExitStack()
        self.addCleanup(mocks.close)
        self.log = mocks.enter_context(contextlib.redirect_stdout(io.StringIO()))
        self.busy = {}
        for key, result in (("proc_ports", self.busy), ("reserved_ports", {15000}),
                            ("ephemeral", range(15001, 15003)), ("port_order", range(15000, 15100)),
                            ("bindable", True), ("service_sockets", {"owner"})):
            mocks.enter_context(patch.object(svc, key, return_value=result))
        mocks.enter_context(patch.object(p, "keypair", side_effect=example_keys))
        mocks.enter_context(patch.object(sys.stdin, "isatty", return_value=False))
        self.temp = Path(mocks.enter_context(tempfile.TemporaryDirectory()))
        mocks.enter_context(patch.object(app, "LIVE", self.temp))

    def setup(self, *flags, old=None):
        args = app.parser().parse_args(["install", "--host", "onevpn.test", "--accept-tos", *flags])
        cfg = app.check_params(args, old)
        svc.preflight(cfg, old, app.fixed_ports(args))
        return cfg

    def identity(self, cfg, *names):
        cred = p.credentials(cfg["host"], None, nodes=p.protocols(cfg))
        cred["devices"] = {name: p.new_device(i) for i, name in enumerate(names, 3)}
        return p.credentials(cfg["host"], None, nodes=p.protocols(cfg), existing=cred)

    def test_interactive_fresh_install_and_upgrade(self):
        args = app.parser().parse_args(["install"])
        default = self.setup()
        self.assertEqual(p.protocols(default), ["reality", "anytls", "hy2", "xhttp", "naive"])
        self.assertEqual(default, self.setup("--mode", "recommended"))
        # Only the actual ACME install saves the optional email address.
        self.assertEqual(default, dict(self.setup("--plan"), email=""))
        self.assertEqual(app.mode_summary(p.protocols(default)), "推荐模式（5 个协议，6 个节点）")
        regular = self.setup("--no-naive")
        with patch.object(sys.stdin, "isatty", return_value=True), patch("builtins.input", return_value=""):
            for previous, expected in ((None, default), (default, default), (regular, regular)):
                self.assertEqual(app.select_nodes(args, previous), p.protocols(expected))
        with patch.object(sys.stdin, "isatty", return_value=True), patch("builtins.input", return_value="2"):
            self.assertEqual(app.select_nodes(args, regular), p.protocols(default))
        with patch.object(sys.stdin, "isatty", return_value=True), \
                patch("builtins.input", side_effect=["3", "13", "12,2,13"]):
            self.assertEqual(app.select_nodes(args, regular), ["ovpn", "reality", "naive"])
        self.assertIn("Mihomo 1.19.36+", self.log.getvalue())

    def test_full_lite_and_custom(self):
        full = self.setup("--mode", "full")
        self.assertEqual(full, self.setup("--only", "all"))
        self.assertCountEqual(p.protocols(full), p.PROTOCOLS)
        self.assertEqual(len(p.protocols(full)), 14)
        self.assertNotIn("naive_port", self.setup("--only", "all", "--no-naive"))
        self.assertEqual(p.protocols(self.setup("--mode", "lite")), list(p.LITE))
        self.assertEqual(p.protocols(self.setup("--mode", "lite", "--naive")), [*p.LITE, "naive"])
        self.assertEqual(p.protocols(self.setup("--only", "naive,hy2")), ["hy2", "naive"])
        for flags in [("--only", "naive"), ("--only", "hy2,naive,naive"),
                      ("--only", "reality,naive", "--no-naive"), ("--mode", "lite", "--port", "naive=10000"),
                      ("--no-naive", "--health-check", "naive"), ("--health-check", "naive,naive")]:
            with self.subTest(flags=flags), self.assertRaises(ValueError):
                self.setup(*flags)

    def test_upgrade_does_not_silently_opt_in(self):
        stable = self.setup("--no-naive", "--health-check", "off", "--ads", "off", "--hy2-client", "fixed",
                            "--probe", "cloudflare", "--allow-domain", "news.example.org")
        self.assertEqual(self.setup(old=stable), stable)
        self.assertEqual(self.setup(old=dict(stable, naive=True)), stable)
        self.assertEqual(self.setup(old=dict(stable, naive_port=17444)), stable)
        enabled = self.setup("--naive", old=stable)
        self.assertEqual(enabled, self.setup("--mode", "recommended", old=stable))
        # The original 12-protocol state and port table remain readable by v2.5.6.
        self.assertNotIn("naive", enabled["nodes"])
        self.assertNotIn("naive", enabled["ports"])
        self.assertNotIn("naive", enabled["port_history"])
        self.assertEqual(stable, self.setup("--no-naive", old=enabled))
        self.assertEqual(stable, self.setup("--no-naive", "--plan", old=enabled))
        self.assertEqual(enabled, self.setup(old=dict(enabled, web_h3=True)))
        self.assertEqual(enabled, self.setup(old=enabled))
        self.assertNotIn("naive", self.setup("--mode", "lite", old=enabled))

    def test_both_transports_free_or_owned(self):
        self.busy.update({("tcp", 15003): {"a"}, ("udp", 15004): {"b"}})
        cfg = self.setup("--only", "hy2,naive")
        port = cfg["naive_port"]
        self.assertEqual(port, 15006)
        self.assertFalse(set(p.bindings(cfg)) & self.busy.keys())
        self.assertEqual({k for k, v in p.bindings(cfg).items() if v == "naive"}, {("tcp", port), ("udp", port)})
        self.busy.update({(net, port): {"owner"} for net in ("tcp", "udp")})
        self.assertEqual(cfg, self.setup(old=cfg))
        self.assertEqual(cfg, self.setup("--port", f"naive={port}", old=cfg))
        self.busy["udp", port].add("foreign")
        self.assertNotEqual(port, self.setup(old=cfg)["naive_port"])
        with self.assertRaises(RuntimeError):
            self.setup("--port", f"naive={port}", old=cfg)
        with patch.object(svc, "port_order", return_value=[]), self.assertRaisesRegex(RuntimeError, "NaiveProxy"):
            self.setup(old=cfg)

    def test_hop_and_conflicts(self):
        for fixed in ("naive=0", "naive=65536", "naive=80", "naive=443", "naive=x", "naive=15000"):
            with self.subTest(fixed=fixed), self.assertRaises((ValueError, RuntimeError)):
                self.setup("--port", fixed)
        for key in ("hy2", "anytls", "web"):
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.setup("--port", "naive=18001", "--port", f"{key}=18001")
        with self.assertRaisesRegex(RuntimeError, "NaiveProxy"):
            self.setup("--port", "naive=21111", "--hy2-hop", "21110-21117")
        cfg = self.setup("--port", "naive=15010")
        lo, hi = svc.random_hop(cfg)
        self.assertNotIn(cfg["naive_port"], range(lo, hi + 1))
        self.assertFalse(set(cfg["ports"].values()).intersection(range(lo, hi + 1)))
        self.assertEqual(hi - lo, 7)
        auto = self.setup("--hy2-hop", "15003-15010")
        self.assertGreater(auto["naive_port"], 15010)
        with patch.object(svc, "bindable", side_effect=lambda net, port: (net, port) != ("udp", 22120)):
            with self.assertRaises(RuntimeError):
                self.setup("--port", "naive=22120")

    def test_main_includes_naive_without_a_parallel_generic_feed(self):
        for opts in ((), ("--health-check", "all", "--ads", "off", "--probe", "cloudflare"),
                     ("--health-check", "off", "--hy2-client", "fixed"),
                     ("--allow-domain", "example.org", "--egress", "ipv4")):
            with self.subTest(flags=opts):
                cfg = self.setup("--hy2-hop", "24100-24107", *opts)
                regular = self.setup("--no-naive", old=cfg)
                cred = self.identity(cfg, "phone")
                _, _, old = p.documents(regular, cred, "crt", "key")
                _, _, docs = p.documents(cfg, cred, "crt", "key")
                self.assertEqual(set(old), {"clash.yaml"})
                self.assertEqual(set(docs), set(old))
                main, before = yaml.safe_load(docs["clash.yaml"]), yaml.safe_load(old["clash.yaml"])
                self.assertEqual(main["proxies"][:-2], before["proxies"])
                self.assertEqual(len(main["proxies"]), 6)
                for prop in set(main) - {"proxies", "proxy-groups"}:
                    self.assertEqual(main[prop], before[prop])
                for group in main.get("proxy-groups", [])[1:]:
                    self.assertEqual(group["url"], p.check_url(cfg))
                    self.assertNotIn("DIRECT", group["proxies"])
                self.assertIn(cred["pw"]["naive"], docs["clash.yaml"])
                self.assertNotIn(cred["pw"]["naive"], old["clash.yaml"])

    def test_candidates_follow_each_export_and_policy(self):
        default = ["Naive HTTPS", "Naive QUIC", "VLESS REALITY Vision", "AnyTLS", "VLESS XHTTP", "Hysteria 2"]
        for policy, names in (("default", default), ("all", default), ("naive", ["Naive HTTPS", "Naive QUIC"]),
                              ("naive,reality", default[:3]), ("reality,hy2", [default[2], default[5]]), ("off", [])):
            with self.subTest(policy=policy):
                cfg = self.setup("--health-check", policy)
                files = p.render(cfg, self.identity(cfg), "crt", "key")
                groups = yaml.safe_load(files["clash.yaml"])["proxy-groups"]
                self.assertEqual(len(groups), 3 if names else 1)
                if names:
                    self.assertEqual(groups[1]["proxies"], names)
                    self.assertCountEqual(groups[2]["proxies"], names)
                self.assertNotIn("shadowrocket.yaml", files)
                self.assertIn("shadowrocket://config/add/", files["web.json"])
                self.assertNotIn("/shadowrocket.yaml", files["web.json"])

    def test_recommended_failover_and_previous_install(self):
        previous = self.setup("--only", "reality,hy2,trojan,anytls,tuic", "--hy2-client", "fixed")
        cfg = self.setup("--naive", old=previous)
        self.assertEqual(cfg["nodes"], previous["nodes"])
        self.assertEqual(cfg["hy2_client"], "fixed")
        docs = p.render(cfg, self.identity(cfg), "crt", "key")
        main = yaml.safe_load(docs["clash.yaml"])
        manual, stable, speed = main["proxy-groups"]
        names = ["Naive HTTPS", "Naive QUIC", "VLESS REALITY Vision", "AnyTLS", "Hysteria 2"]
        self.assertEqual(stable["proxies"], names)
        self.assertCountEqual(speed["proxies"], names)
        self.assertEqual((stable["interval"], speed["interval"]), (30, 60))
        self.assertEqual(manual["proxies"][0], stable["name"])
        for name in ("TUIC v5", "Trojan TLS"):
            self.assertIn(name, manual["proxies"])
        for group in (stable, speed):
            self.assertTrue(group["lazy"])
            self.assertEqual(group["expected-status"], 204)
            self.assertEqual((group["timeout"], group["max-failed-times"]), (4000, 2))
            self.assertNotIn("DIRECT", group["proxies"])
        app.show_checks(cfg)
        self.assertIn(" → ".join(names), self.log.getvalue())

    def test_trojan_remains_explicit_and_is_not_a_new_default(self):
        old = self.setup("--only", "reality,trojan,hy2,naive", "--egress", "ipv4", "--client-ipv6", "dual")
        self.assertEqual(self.setup(old=old), old)
        current = self.setup("--mode", "recommended", old=old)
        self.assertEqual(p.protocols(current), ["reality", "anytls", "hy2", "xhttp", "naive"])
        self.assertEqual((current["client_ipv6"], current["egress"]), ("dual", "ipv4"))
        self.assertEqual(old["naive_port"], current["naive_port"])
        for key in ("web", "reality", "hy2"):
            self.assertEqual(old["ports"][key], current["ports"][key])
        self.assertEqual(p.checked_nodes(["trojan", "anytls"]), ["anytls"])
        self.assertEqual(p.checked_nodes(["trojan", "anytls"], "trojan"), ["trojan"])
        self.assertIn("trojan", p.protocols(self.setup("--mode", "full")))
        self.assertEqual(p.protocols(self.setup("--mode", "lite")), ["reality", "hy2"])
        self.assertEqual(p.protocols(self.setup("--only", "trojan")), ["trojan"])

    def test_every_opted_in_transport_has_one_priority(self):
        keys = {*p.NODES, *p.NAIVE_NAMES}
        self.assertCountEqual(p.STABLE_ORDER, keys)
        self.assertEqual(p.stable_keys(reversed(p.STABLE_ORDER)), list(p.STABLE_ORDER))
        self.assertEqual(p.stable_keys(["naive"]), list(p.NAIVE_NAMES))
        self.assertEqual(p.stable_keys(["naive-quic"]), ["naive-quic"])
        self.assertEqual(p.stable_keys([]), [])
        self.assertEqual(p.stable_keys(["hy2", "trojan", "reality"]), ["reality", "trojan", "hy2"])
        self.assertEqual(p.stable_keys(["anytls", "hy2", "naive-quic", "reality"]),
                         ["naive-quic", "reality", "anytls", "hy2"])
        cfg = self.setup("--mode", "full", "--health-check", "all")
        groups = yaml.safe_load(p.render(cfg, self.identity(cfg), "crt", "key")["clash.yaml"])["proxy-groups"]
        self.assertEqual(len(groups[1]["proxies"]), 14)
        self.assertEqual(groups[1]["proxies"][:2], ["Naive HTTPS", "Naive QUIC"])
        self.assertCountEqual(groups[1]["proxies"], groups[2]["proxies"])

    def test_single_listener_two_clients_and_per_device_isolation(self):
        cfg = self.setup("--port", "naive=21700")
        cred = self.identity(cfg, "phone", "laptop")
        server, web, docs = p.documents(cfg, cred, "cert", "key")
        inbounds = [x for x in server["inbounds"] if x["type"] == "naive"]
        self.assertEqual(len(inbounds), 1)
        listener = inbounds[0]
        self.assertEqual(listener["listen_port"], 21700)
        self.assertNotIn("network", listener)
        self.assertEqual(listener["tls"], {"enabled": True, "certificate": ["cert"], "key": ["key"]})
        users = {u["username"]: u["password"] for u in listener["users"]}
        self.assertEqual(set(users), {"onevpn", "device-phone", "device-laptop"})
        self.assertEqual(len(set(users.values())), 3)
        config, proxies = p.server_and_clients(cfg, cred, "cert", "key")
        export = {token: extra for _, token, extra in p.device_profiles(cfg, cred, "cert", "key", config, proxies)}
        export[cred["token"]] = docs
        for label, item in [("onevpn", cred), *[("device-" + k, v) for k, v in cred["devices"].items()]]:
            self.assertEqual(item["pw"]["naive"], users[label])
            own = export[item["token"]]
            profile = yaml.safe_load(own["clash.yaml"])
            manual, stable, speed = profile["proxy-groups"]
            self.assertEqual(stable["proxies"][:2], ["Naive HTTPS", "Naive QUIC"])
            self.assertEqual(manual["proxies"][2:-1], [n["name"] for n in profile["proxies"]])
            self.assertEqual(speed["proxies"], [n["name"] for n in profile["proxies"]])
            pair = profile["proxies"][-2:]
            self.assertEqual([n["quic"] for n in pair], [False, True])
            self.assertEqual([n["protocol"] for n in pair], ["https", "quic"])
            for node in pair:
                self.assertEqual(node["type"], "naive")
                self.assertEqual((node["server"], node["port"]), ("onevpn.test", 21700))
                self.assertEqual((node["username"], node["password"]), (label, users[label]))
                self.assertTrue(node["udp"] and node["udp-over-tcp"])
                self.assertEqual(node["udp-over-tcp-version"], 2)
                self.assertFalse(node.get("skip-cert-verify"))
                self.assertNotIn("ca", node)
            for other, value in users.items():
                if other != label:
                    self.assertNotIn(value, "".join(own.values()))
        headers = web["apps"]["http"]["servers"]["subscription"]["routes"][0]
        for value in users.values():
            self.assertNotIn(value, json.dumps(headers))

    def test_rotation_replaces_only_naive_secrets(self):
        cfg = self.setup()
        cred = self.identity(cfg, "a", "b")
        old = copy.deepcopy(cred)
        p.forget_node(cred, "naive")
        for item in (cred, *cred["devices"].values()):
            self.assertNotIn("naive", item["pw"])
        p.credentials(cfg["host"], None, nodes=p.protocols(cfg), existing=cred)
        for a, b in zip([cred, *cred["devices"].values()], [old, *old["devices"].values()]):
            self.assertNotEqual(a["pw"].pop("naive"), b["pw"].pop("naive"))
        self.assertEqual(cred, old)

    def test_urls_and_browser_import(self):
        cfg = self.setup("--port", "web=7443")
        cred = self.identity(cfg, "phone")
        for identity in (cred, cred["devices"]["phone"]):
            token = identity["token"]
            base = p.subscription_base(cfg, token)
            page = p.import_route(cfg, token)["handle"][0]
            self.assertIn("1.19.36+", page["body"])
            self.assertIn("no-referrer", page["headers"]["Referrer-Policy"])
            self.assertNotIn("mihomo-naive.yaml", page["body"])
            for scheme in ("clash-verge", "flclash", "clashmeta", "karing", "clashmi"):
                self.assertIn(scheme + "://install-config?url=" + base + "clash.yaml", unquote(page["body"]))
            self.assertNotIn(identity["pw"]["naive"], page["body"])
            with contextlib.redirect_stdout(io.StringIO()) as out:
                if identity is cred:
                    app.urls(cfg, cred)
                else:
                    app.device(app.parser().parse_args(["device", "url", "phone"]), cfg, cred)
            lines = [line for line in out.getvalue().splitlines() if line.startswith("https://")]
            self.assertEqual(lines, [base + "clash.yaml"])
            self.assertIn("iPhone 和 iPad 推荐 Shadowrocket", out.getvalue())
            self.assertNotIn("苹果端推荐 Clash", out.getvalue())
        app.show_ports(cfg)
        self.assertIn("Naive HTTPS", self.log.getvalue())
        self.assertIn("Naive QUIC", self.log.getvalue())

    def test_credential_size_and_token_local_sections(self):
        cfg = self.setup()
        cred = self.identity(cfg, "a", "b", "c")
        pem = {"certificate": "certificate", "key": "key"}
        sizes, slots = p.estimate(cfg, cred, pem)
        files = p.render(cfg, cred, pem["certificate"], pem["key"])
        self.assertEqual(sizes, {k: len(files[k].encode()) for k in sizes})
        self.assertEqual(slots, 29)
        common = {}
        docs = {k: v for k, v in files.items() if k.endswith(".yaml")}
        self.assertEqual(set(docs), {"clash.yaml"})
        body = p.subscription_body(docs["clash.yaml"], common)
        self.assertNotIn(cred["pw"]["naive"], "".join(common))
        for value, key in common.items():
            body = body.replace("{http.vars." + key + "}", value)
        self.assertEqual(body, docs["clash.yaml"])
        with patch.object(p, "CREDENTIAL_LIMIT", sizes["web.json"]), self.assertRaisesRegex(ValueError, "web.json"):
            p.render(cfg, cred, pem["certificate"], pem["key"])

    def test_missing_or_stale_naive_nodes_fail_check(self):
        (self.temp / "clash.yaml").write_text("proxies: []")
        with self.assertRaisesRegex(RuntimeError, "NaiveProxy"):
            svc.health(self.setup(), "t", directory=self.temp, seconds=0)
        for name in ("mihomo-naive.yaml", "shadowrocket.conf", "shadowrocket.txt", "proxies.yaml"):
            file = self.temp / name
            file.write_bytes(b"\xff")
            with self.assertRaisesRegex(RuntimeError, "旧订阅"):
                svc.health(self.setup("--no-naive"), "t", directory=self.temp, seconds=0)
            file.unlink()


if __name__ == "__main__":
    unittest.main()
