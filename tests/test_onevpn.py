import base64
import copy
import contextlib
import hashlib
import io
import itertools
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch
from urllib.parse import parse_qs, unquote, urlsplit

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import build
import bbr
import certs
import onevpn
import profiles
import release
import services


def config(*opts):
    args = onevpn.parser().parse_args(["install", "--host", "VPN.Example.com.", "--email",
                                      "owner@example.com", "--accept-tos", *opts])
    return onevpn.check_params(args, None)


def example_keys(_, kind):
    return {"private": kind + "-private", "public": kind + "-public"}


class BbrTests(unittest.TestCase):
    def setUp(self):
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        for key in ("CURRENT", "AVAILABLE", "MODULE", "SYSCTL"):
            stack.enter_context(patch.object(bbr, key, root / key))
        bbr.CURRENT.write_text("cubic\n")
        bbr.AVAILABLE.write_text("reno cubic bbr\n")
        self.run = stack.enter_context(patch.object(subprocess, "run"))
        stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
        self.errors = stack.enter_context(contextlib.redirect_stderr(io.StringIO()))

    def test_enable_reinstall_uninstall(self):
        bbr.enable()
        bbr.enable()
        self.assertEqual(bbr.current(), "bbr")
        self.assertEqual(bbr.MODULE.read_bytes(), bbr.MODULE_TEXT.encode())
        self.assertEqual(bbr.SYSCTL.read_bytes(), bbr.SYSCTL_TEXT.encode())
        self.run.assert_not_called()
        bbr.uninstall()
        self.assert_untouched()

    def assert_untouched(self):
        self.assertEqual(bbr.current(), "cubic")
        self.assertFalse(bbr.SYSCTL.exists())
        self.assertFalse(bbr.MODULE.exists())

    def test_load_module_when_missing(self):
        bbr.AVAILABLE.write_text("reno cubic\n")
        self.run.side_effect = lambda *a, **kw: bbr.AVAILABLE.write_text("reno cubic bbr\n")
        bbr.enable()
        self.assertEqual(self.run.call_args.args[0], ["modprobe", "tcp_bbr"])
        self.assertEqual(bbr.current(), "bbr")

    def test_unsupported_is_nonfatal(self):
        bbr.AVAILABLE.write_text("reno cubic\n")
        for error in (None, FileNotFoundError(), subprocess.CalledProcessError(1, "modprobe"),
                      subprocess.TimeoutExpired("modprobe", 10)):
            self.run.side_effect = error
            bbr.enable()
            self.assert_untouched()
        self.assertIn("未能启用 BBR", self.errors.getvalue())

    def test_read_only_sysctl_rolls_back_files(self):
        with patch.object(bbr, "_set", side_effect=PermissionError()):
            bbr.enable()
        self.assert_untouched()

    def test_failed_write_verification_restores_cubic(self):
        real_set = bbr._set
        def verify(name):
            real_set(name)
            if name == "bbr":
                raise OSError("readback failed")
        with patch.object(bbr, "_set", side_effect=verify):
            bbr.enable()
        self.assert_untouched()

    def test_existing_algorithm_is_not_adopted(self):
        for name in ("bbr", "reno", "dctcp"):
            bbr.CURRENT.write_text(name)
            bbr.enable()
            bbr.uninstall()
            self.assertEqual(bbr.current(), name)
            self.assertFalse(bbr.SYSCTL.exists())
        self.run.assert_not_called()

    def test_preserve_foreign_and_edited_files(self):
        bbr.SYSCTL.write_text("custom")
        bbr.enable()
        bbr.uninstall()
        self.assertEqual(bbr.SYSCTL.read_text(), "custom")
        self.assertEqual(bbr.current(), "cubic")
        self.assertFalse(bbr.MODULE.exists())
        bbr.SYSCTL.unlink()
        bbr.enable()
        bbr.SYSCTL.write_text(bbr.SYSCTL_TEXT + "# manual edit")
        bbr.uninstall()
        self.assertTrue(bbr.SYSCTL.exists())
        self.assertEqual(bbr.current(), "bbr")

    def test_do_not_override_later_runtime_change(self):
        bbr.enable()
        bbr.CURRENT.write_text("reno")
        bbr.uninstall()
        self.assertEqual(bbr.current(), "reno")
        self.assertFalse(bbr.SYSCTL.exists())

    def test_failed_health_check_does_not_tune_host(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(onevpn, "DATA", Path(tmp)), \
             patch.object(onevpn, "LIVE", Path(tmp) / "current"), patch.object(onevpn, "deployment"), \
             patch.object(onevpn, "install_files"), patch.object(services, "ctl"), \
             patch.object(services, "active", return_value=True), \
             patch.object(services, "validate"), patch.object(services, "health", side_effect=RuntimeError("test")):
            with self.assertRaisesRegex(RuntimeError, "test"):
                onevpn.activate({}, {"token": "test"}, {}, install=True, enable_bbr=True)
        self.assert_untouched()

    def test_switch_only_after_successful_install(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(onevpn, "DATA", Path(tmp)), \
             patch.object(onevpn.exposure, "LIVE", Path(tmp) / "current"), \
             patch.object(onevpn, "LIVE", Path(tmp) / "current"), patch.object(onevpn, "deployment"), \
             patch.object(onevpn, "install_files"), patch.object(services, "ctl"), \
             patch.object(services, "active", return_value=True), \
             patch.object(services, "validate"), patch.object(services, "health") as check:
            check.side_effect = lambda *a, **kw: self.assert_untouched()
            for install, enabled in [(False, False), (True, False), (True, True)]:
                onevpn.activate({}, {"token": "test"}, {}, install=install, enable_bbr=enabled)
                self.assertEqual(bbr.current(), "bbr" if enabled else "cubic")
        self.assertEqual(check.call_count, 3)

    def test_missing_procfs_is_nonfatal(self):
        bbr.CURRENT.unlink()
        bbr.enable()
        self.run.assert_not_called()
        self.assertFalse(bbr.MODULE.exists())
        self.assertFalse(bbr.SYSCTL.exists())


class Tests(unittest.TestCase):
    def setUp(self):
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        stack.enter_context(patch.object(onevpn.kernel, "offer"))
        stack.enter_context(patch.object(onevpn, "staging", return_value=contextlib.nullcontext("candidate")))
        stack.enter_context(patch.object(onevpn, "LIVE", Path(stack.enter_context(tempfile.TemporaryDirectory()))))
        stack.enter_context(patch.object(onevpn.exposure, "LIVE", onevpn.LIVE))
        stack.enter_context(patch.object(onevpn, "DATA", onevpn.LIVE))
        stack.enter_context(patch.object(onevpn.portal, "ROOT", onevpn.LIVE / "assets"))
        stack.enter_context(patch.object(onevpn.deployment, "JOURNAL", onevpn.LIVE / "pending.json"))
        stack.enter_context(patch.object(onevpn.performance, "STATE", onevpn.LIVE / "udp.json"))
        stack.enter_context(patch.object(onevpn.performance, "CONF", onevpn.LIVE / "udp.conf"))
        stack.enter_context(patch.object(onevpn.kernel, "read_state", return_value={}))
        stack.enter_context(patch.object(bbr, "current", return_value="cubic"))
        self.cfg = config("--mode", "full", "--no-naive")
        vp = {k: k + "-test\n" for k in ("ca.crt", "client.crt", "client.key", "server.crt", "server.key", "wrap")}
        with patch.object(profiles, "keypair", example_keys), patch.object(profiles, "ovpn_identity", return_value=vp):
            self.cred = profiles.credentials(self.cfg["host"], "dummy")
        self.cred["wg_server"]["private"] = "wg-host-private"
        self.files = profiles.render(self.cfg, self.cred, "test-crt", "test-host-key")

    def test_egress_upgrade_and_menus(self):
        self.assertEqual(config()["egress"], "dual")
        args = onevpn.parser().parse_args(["install", "--accept-tos"])
        old = config("--egress", "ipv4")
        self.assertEqual(onevpn.check_params(args, old)["egress"], "ipv4")
        del old["egress"]
        self.assertEqual(onevpn.check_params(args, old)["egress"], "dual")
        for key, expected in (("", "dual"), ("1", "dual"), ("2", "ipv4"), ("3", "ipv6")):
            with patch("builtins.input", side_effect=["invalid", key]), contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(onevpn.choose_egress("dual", {"ipv4": True, "ipv6": True}), expected)

    def test_single_family_menu_only_offers_possible_stack(self):
        for usable, disabled in (("ipv4", "IPv6"), ("ipv6", "IPv4")):
            status = {key: key == usable for key in ("ipv4", "ipv6")}
            for old, answer, expected in (("dual", "y", usable), ("dual", "", "dual"),
                                          (usable, "", usable), (usable, "n", "dual")):
                with patch.object(onevpn, "network_status", return_value=status) as detect, \
                     patch("builtins.input", return_value=answer) as ask, contextlib.redirect_stdout(io.StringIO()):
                    self.assertEqual(onevpn.choose_egress(old), expected)
                    detect.assert_called_once_with()
                    self.assertIn("禁用 " + disabled, ask.call_args.args[0])

    def test_no_families_does_not_offer_a_broken_choice(self):
        with patch("builtins.input", side_effect=AssertionError), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(onevpn.choose_egress("dual", {"ipv4": False, "ipv6": False}), "dual")

    def test_interface_filter_accepts_nat_and_skips_unusable_addresses(self):
        def link(name, state, *entries):
            return dict(ifname=name, operstate=state, flags=["UP"],
                        addr_info=[dict(scope="global", **x) for x in entries])
        links = [link("eth0", "UP", dict(local="10.0.0.1"), dict(local="2001:db8::1"),
                      dict(local="fe80::1"), dict(local="2001:db8::2", tentative=True),
                      dict(local="2001:db8::3", dadfailed=True), dict(local="10.0.0.8", valid_life_time=0)),
                 link("lo", "UNKNOWN", dict(local="127.0.0.1"), dict(local="::1")),
                 link("eth1", "DOWN", dict(local="10.2.1.1"))]
        with patch.object(subprocess, "run", return_value=subprocess.CompletedProcess([], 0, json.dumps(links))):
            addresses = onevpn.interface_addresses()
            self.assertEqual({str(k): v for k, v in addresses.items()}, {"10.0.0.1": "eth0", "2001:db8::1": "eth0"})

    def test_disabled_ipv6_before_prompt(self):
        with patch.object(onevpn.kernel, "text", return_value="1"), patch("socket.socket") as sock:
            ok, reason = onevpn.family_probe("ipv6", {})
            self.assertFalse(ok)
            self.assertIn("系统已禁用", reason)
            sock.assert_not_called()

    def test_source_must_match_active_interface_and_route(self):
        addresses = {onevpn.ipaddress.ip_address("10.0.0.1"): "ens3"}
        with patch("socket.socket") as sock:
            udp = sock.return_value.__enter__.return_value
            udp.getsockname.return_value = ("10.0.0.9", 0)
            self.assertFalse(onevpn.family_probe("ipv4", addresses)[0])
            udp.getsockname.return_value = ("10.0.0.1", 0)
            ok, reason = onevpn.family_probe("ipv4", addresses)
            self.assertTrue(ok)
            self.assertIn("ens3", reason)
            udp.connect.side_effect = OSError()
            self.assertFalse(onevpn.family_probe("ipv4", addresses)[0])
            udp.send.assert_not_called()
            udp.sendto.assert_not_called()

    def test_missing_ip_tool_uses_socket_source(self):
        with patch.object(subprocess, "run", side_effect=FileNotFoundError), patch("socket.socket") as sock:
            self.assertIsNone(onevpn.interface_addresses())
            sock.return_value.__enter__.return_value.getsockname.return_value = ("2001:db8::5", 0)
            ok, reason = onevpn.family_probe("ipv6", None)
            self.assertTrue(ok)
            self.assertIn("无法核对网卡", reason)

    def test_single_stack_resolvers_and_literal_addresses(self):
        for family in ("dual", "ipv4", "ipv6"):
            cfg = dict(self.cfg, egress=family)
            cfg.pop("client_ipv6", None)  # Legacy installations follow the VPS.
            files = profiles.render(cfg, self.cred, "crt", "key")
            server = json.loads(files["server.json"])
            rules = server["route"]["rules"]
            strategy = "prefer_ipv4" if family == "dual" else family + "_only"
            self.assertEqual(rules[0]["strategy"], strategy)
            if family != "dual":
                self.assertEqual(server["dns"]["strategy"], strategy)
                self.assertEqual(rules[-1]["action"], "reject")
                self.assertIn("::/0" if family == "ipv4" else "0.0.0.0/0", rules[-1]["ip_cidr"])
            upstream = {"ipv4": profiles.PROXY_DNS, "ipv6": profiles.PROXY_DNS6,
                        "dual": profiles.PROXY_DNS + profiles.PROXY_DNS6}[family]
            self.assertEqual([x["server"] for x in server["dns"]["servers"]], upstream)
            for name in ("clash.yaml", "shadowrocket.yaml", "compat.yaml"):
                data = yaml.safe_load(files[name])
                self.assertEqual(data["dns"]["ipv6"], family != "ipv4")
                self.assertEqual([profiles.doh(x) + "#OneVPN" for x in upstream], data["dns"]["nameserver"])
            self.assertEqual("block-ipv6" in files["client.ovpn"], family == "ipv4")
            self.assertIn(upstream[0], files["wg.conf"])
            self.assertIn(profiles.doh(upstream[0]), files["shadowrocket.conf"])
            self.assertEqual(len(server["inbounds"] + server["endpoints"]), len(profiles.NODES))

    def test_egress_change_preserves_identity(self):
        with patch.object(onevpn, "read_state", return_value=(self.cfg, self.cred)), \
             patch.object(onevpn, "live_pem", return_value={"certificate": "crt", "key": "key"}), \
             patch.object(onevpn, "activate") as activate, patch.object(onevpn, "check_egress") as check, \
             contextlib.redirect_stdout(io.StringIO()):
            onevpn.execute(onevpn.parser().parse_args(["egress", "ipv4"]))
            check.assert_called_once_with("ipv4")
            settings, cred, files = activate.call_args.args
            self.assertEqual(settings["egress"], "ipv4")
            self.assertIs(cred, self.cred)
            self.assertEqual(files["proxies.yaml"].count("server:"), self.files["proxies.yaml"].count("server:"))
            self.assertNotIn("install", activate.call_args.kwargs)

    def test_unavailable_family_refused_before_change(self):
        with patch.object(onevpn, "read_state", return_value=(self.cfg, self.cred)), \
             patch.object(onevpn, "interface_addresses", return_value={}), \
             patch.object(onevpn, "activate") as activate, patch("socket.socket", side_effect=OSError):
            with self.assertRaisesRegex(ValueError, "出口路由"):
                onevpn.execute(onevpn.parser().parse_args(["egress", "ipv6"]))
            self.assertEqual(self.cfg["egress"], "dual")
            activate.assert_not_called()

    def test_invalid_host(self):
        for bad in ["https://x.org", "x:999", "x.org/foo", "x.org\nwww.org", "-x.org",
                    "10.0.0.1", "169.254.169.254", "999.0.0.1", "::1", "x$(id).org"]:
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                profiles.clean_host(bad)
        self.assertEqual("vpn.example.com", self.cfg["host"])

    def test_duplicate_or_bad_node(self):
        for nodes in ("ss,ss", "hy2,nope", "web", "a", ""):
            with self.assertRaises(ValueError):
                config("--only", nodes)

    def test_lite_filters_every_output(self):
        cfg = config("--mode", "lite")
        self.assertEqual(cfg, config("--only", "reality,hy2"))
        self.assertEqual(services.port_summary(cfg), "TCP 80,443,8443  UDP 443")
        with patch.object(profiles, "keypair", side_effect=example_keys):
            cred = profiles.credentials(cfg["host"], "dummy", nodes=cfg["nodes"])
        self.assertEqual(set(cred), {"token", "pw", "uuid", "reality", "short_id"})
        self.assertEqual(set(cred["pw"]), {"hy2"})
        files = profiles.render(cfg, cred, "crt", "key")
        self.assertEqual([n["tag"] for n in json.loads(files["server.json"])["inbounds"]], cfg["nodes"])
        for name in ("clash.yaml", "compat.yaml", "shadowrocket.yaml", "proxies.yaml", "mihomo-bdp.yaml"):
            doc = yaml.safe_load(files[name])
            self.assertEqual([n["type"] for n in doc["proxies"]], ["vless", "hysteria2"])
        links = base64.b64decode(files["shadowrocket.txt"]).decode().splitlines()
        self.assertEqual([urlsplit(link).scheme for link in links], ["vless", "hysteria2"])

    def test_previous_lite_as_explicit_selection(self):
        cfg = config("--only", "hy2,reality,snell,ss", "--health-check", "all")
        self.assertEqual(cfg["nodes"], ["hy2", "reality", "snell", "ss"])
        self.assertEqual(services.port_summary(cfg), "TCP 80,443,8388,8443,13443  UDP 443,8388")
        with patch.object(profiles, "keypair", side_effect=example_keys) as generate, \
             patch.object(profiles, "ovpn_identity") as ovpn:
            cred = profiles.credentials(cfg["host"], "dummy", nodes=cfg["nodes"])
        generate.assert_called_once_with("dummy", "reality")
        ovpn.assert_not_called()
        self.assertEqual(set(cred), {"token", "pw", "uuid", "reality", "short_id", "ss"})
        self.assertEqual(set(cred["pw"]), {"hy2", "snell"})
        self.assertEqual(set(cred["uuid"]), {"reality"})
        files = profiles.render(cfg, cred, "crt", "key")
        server = json.loads(files["server.json"])
        self.assertEqual([n["tag"] for n in server["inbounds"]], cfg["nodes"])
        self.assertFalse(server["endpoints"])
        self.assertFalse({"wg.conf", "client.ovpn"} & files.keys())
        for key in ("clash.yaml", "compat.yaml", "shadowrocket.yaml", "proxies.yaml"):
            doc = yaml.safe_load(files[key])
            expected = ["hy2", "reality", "ss"] if key == "compat.yaml" else cfg["nodes"]
            names = [profiles.NODES[k][2] for k in expected]
            self.assertEqual(len(doc["proxies"]), len(names))
            self.assertTrue(all(n["name"].endswith(name) for n, name in zip(doc["proxies"], names)))
            if "snell" in expected:
                snell = next(n for n in doc["proxies"] if n["type"] == "snell")
                self.assertEqual((snell["version"], snell["port"], snell["psk"]), (6, 13443, cred["pw"]["snell"]))
            if key != "proxies.yaml":
                auto = doc["proxy-groups"][-1]
                self.assertEqual(auto["type"], "url-test")
                self.assertEqual(auto["proxies"], [n["name"] for n in doc["proxies"]])
                self.assertIn("MATCH,OneVPN", doc["rules"])
        links = base64.b64decode(files["shadowrocket.txt"]).decode().splitlines()
        self.assertEqual([urlsplit(link).scheme for link in links], ["hysteria2", "vless", "ss"])

    def test_mode_cli_and_no_interaction(self):
        with patch.object(sys.stdin, "isatty", return_value=False), \
             patch("builtins.input", side_effect=AssertionError("unexpected prompt")):
            self.assertEqual(config("--mode", "full"), config("--only", "all"))
            self.assertEqual(config("--mode", "custom", "--only", "hy2,ss")["nodes"], ["hy2", "ss"])
            self.assertEqual(config("--only", "wg")["nodes"], ["wg"])
            for opts in (("--mode", "full", "--only", "ss"), ("--mode", "lite", "--only", "all"),
                         ("--mode", "custom"), ("--mode", "custom", "--only", "all"),
                         ("--mode", "lite", "--port", "ovpn=1194")):
                with self.assertRaises(ValueError):
                    config(*opts)
        with patch.object(sys.stdin, "isatty", return_value=True), \
             patch("builtins.input", side_effect=AssertionError("unexpected prompt")):
            self.assertEqual(config()["nodes"], list(profiles.RECOMMENDED))
            args = onevpn.parser().parse_args(["install", "--plan", "--mode", "full"])
            self.assertEqual(onevpn.check_params(args, None)["nodes"], list(profiles.NODES))

    def test_all_custom_subsets(self):
        with patch.object(profiles, "keypair", new=example_keys), \
             patch.object(profiles, "ovpn_identity", new=lambda *_: self.cred["ovpn"]):
            for size in range(1, len(profiles.NODES) + 1):
                for subset in itertools.combinations(profiles.NODES, size):
                    cfg = {**self.cfg, "nodes": list(subset)}
                    cred = profiles.credentials(cfg["host"], "dummy", nodes=subset)
                    server, proxies = profiles.server_and_clients(cfg, cred, "crt", "key")
                    tags = {n["tag"] for n in server["inbounds"] + server["endpoints"]}
                    self.assertEqual(tags, set(subset))
                    self.assertEqual(set(profiles.bindings(cfg).values()), {"acme", "web", *subset})
                    self.assertEqual(list(proxies), cfg["nodes"])
                    clash = profiles.profile(list(proxies.values()))
                    self.assertEqual(len(clash["proxies"]), size)
                    sr = profiles.shadowrocket_profile(proxies, "Test")
                    self.assertEqual(len(sr["proxies"]) if sr else 0, size - int("ovpn" in subset))
                    for doc, prefix in ((clash, ""), (sr, "Test ")):
                        if doc is None:
                            continue
                        expected = {prefix + profiles.NODES[k][2] for k in profiles.RECOMMENDED if k in subset}
                        manual, *checks = doc["proxy-groups"]
                        self.assertEqual(len(checks), 2 if expected else 0)
                        self.assertTrue({node["name"] for node in doc["proxies"]} <= set(manual["proxies"]))
                        for group in checks:
                            self.assertEqual(set(group["proxies"]), expected)
                    native = {f for k, f in [("wg", "wg.conf"), ("ovpn", "client.ovpn")] if k in subset}
                    self.assertEqual(set(profiles.native_files(cfg, cred)), native)

                    # Adding Naive must be purely additive for every valid
                    # selection of regular protocols, including OpenVPN only.
                    beta = dict(cfg, naive=True, naive_port=21234)
                    profiles.credentials(cfg["host"], "dummy", nodes=profiles.protocols(beta), existing=cred)
                    extended, extra = profiles.server_and_clients(beta, cred, "crt", "key")
                    self.assertEqual(extended["inbounds"].pop()["tag"], "naive")
                    self.assertEqual(extended, server)
                    self.assertEqual(set(profiles.bindings(beta)) - set(profiles.bindings(cfg)),
                                     {("tcp", 21234), ("udp", 21234)})
                    group = profiles.profile(list(extra.values()))["proxy-groups"][1]
                    allowed = {profiles.NODES[k][2] for k in profiles.RECOMMENDED if k in subset}
                    self.assertEqual(set(group["proxies"]), allowed | {"Naive HTTPS", "Naive QUIC"})
                    for key in profiles.NAIVE_NAMES:
                        self.assertEqual(extra.pop(key)["type"], "naive")
                    self.assertEqual(proxies, extra)
                    self.assertEqual(profiles.native_files(cfg, cred), profiles.native_files(beta, cred))

    def test_mode_menu_and_invalid_choices(self):
        args = onevpn.parser().parse_args(["install"])
        for replies, expected in [(["1"], list(profiles.LITE)), (["invalid", "2"], list(profiles.RECOMMENDED)),
                                  (["3", "", "0 99", "1,1", "1，2 4"], ["hy2", "reality", "ss"]),
                                  (["3", "3,9"], ["trojan", "snell"]),
                                  (["3", "12"], ["ovpn"])]:
            with patch.object(sys.stdin, "isatty", return_value=True), \
                 patch("builtins.input", side_effect=replies), contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(onevpn.check_params(args, self.cfg)["nodes"], expected)
        for cfg in (self.cfg, config("--no-naive"), config("--only", "wg,ss"), config("--only", "hy2,reality,trojan,ss")):
            with patch.object(sys.stdin, "isatty", return_value=True), \
                 patch("builtins.input", return_value="4"), contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(onevpn.check_params(args, cfg), cfg)

    def test_menu_defaults_to_preserving_installed_nodes(self):
        args = onevpn.parser().parse_args(["install"])
        for old in (config("--no-naive"), self.cfg, config("--only", "hy2,reality,trojan,ss"), config("--only", "wg")):
            with patch.object(sys.stdin, "isatty", return_value=True), \
                 patch("builtins.input", return_value="") as ask, contextlib.redirect_stdout(io.StringIO()) as out:
                cfg = onevpn.check_params(args, old)
            self.assertEqual(cfg, old)
            self.assertIn("回车保留当前协议", ask.call_args.args[0])
            self.assertNotIn("Snell v6", out.getvalue().split("3  自定义")[0])
            self.assertIn("Trojan TLS", out.getvalue().split("2  推荐")[1])
            self.assertNotIn("Trojan TLS", out.getvalue().split("2  推荐")[0])
            self.assertIn("保留当前协议", out.getvalue())

    def test_legacy_custom_upgrade_replaces_only_trojan(self):
        old = config("--only", "hy2,reality,trojan,ss")
        with patch.object(profiles, "keypair", new=example_keys):
            cred = profiles.credentials(old["host"], "dummy", nodes=old["nodes"])
        saved = copy.deepcopy(cred)
        with patch.object(sys.stdin, "isatty", return_value=True), patch("builtins.input", return_value=""), \
             contextlib.redirect_stdout(io.StringIO()):
            args = onevpn.parser().parse_args(["install", "--only", "hy2,reality,snell,ss"])
            cfg = onevpn.check_params(args, old)
        before, after = services.ports_for(old).keys(), services.ports_for(cfg).keys()
        self.assertEqual(before - after, {("tcp", 9443)})
        self.assertEqual(after - before, {("tcp", 13443)})
        updated = profiles.credentials(cfg["host"], "dummy", nodes=cfg["nodes"], existing=cred)
        snell = updated["pw"]["snell"]
        self.assertEqual(updated, {**saved, "pw": {**saved["pw"], "snell": snell}})
        files = profiles.render(cfg, updated, "crt", "key")
        self.assertIn(snell, files["server.json"])
        self.assertNotIn(saved["pw"]["trojan"], "".join(files.values()))

    @patch.object(onevpn.exposure, "plan", lambda *a, **kw: {})
    @patch.object(onevpn, "network_status", lambda: {"ipv4": True, "ipv6": True})
    def test_switching_modes_keeps_identity_and_reports_retired_ports(self):
        old = copy.deepcopy(self.cred)
        args = onevpn.parser().parse_args(["install", "--mode", "lite"])
        with patch.object(onevpn, "read_state", return_value=(self.cfg, self.cred)), \
             patch("socket.getaddrinfo"), patch.object(services, "preflight"), \
             patch.object(release, "install_bins"), patch.object(certs, "obtain", return_value=("crt", "key")), \
             patch.object(onevpn, "activate") as activate, patch.object(onevpn, "firewall") as firewall, \
             contextlib.redirect_stdout(io.StringIO()) as out:
            onevpn.execute(args)
        cfg, cred, files = activate.call_args.args
        self.assertEqual(cred, old)
        self.assertEqual(cfg["ports"], self.cfg["ports"])
        removed = services.ports_for(self.cfg).keys() - services.ports_for(cfg).keys()
        self.assertEqual(activate.call_args.kwargs["retired"], removed)
        self.assertTrue(activate.call_args.kwargs["enable_bbr"])
        self.assertIn(("udp", 8443), removed)
        self.assertNotIn(("tcp", 8443), removed)
        self.assertIn(("tcp", 9443), removed)
        self.assertIn(("tcp", 13443), removed)
        self.assertIn(("tcp", 8388), removed)
        self.assertIn(("udp", 8388), removed)
        self.assertIn(services.format_ports(removed), out.getvalue())
        firewall.assert_not_called()
        self.assertFalse({"wg.conf", "client.ovpn"} & files.keys())
        self.assertNotIn(self.cred["wg_client"]["private"], files["web.json"])
        self.assertNotIn(self.cred["pw"]["anytls"], files["server.json"])
        self.assertNotIn(self.cred["pw"]["trojan"], files["server.json"])
        self.assertNotIn(self.cred["pw"]["snell"], files["server.json"])
        self.assertNotIn(self.cred["ss"], files["server.json"])
        self.assertIn(self.cred["pw"]["hy2"], files["server.json"])

    def test_enabling_protocols_creates_only_missing_credentials(self):
        with patch.object(profiles, "keypair", side_effect=example_keys), \
             patch.object(profiles, "ovpn_identity", return_value=self.cred["ovpn"]) as ovpn:
            ss = profiles.credentials(self.cfg["host"], "dummy", nodes=["ss"])
            self.assertEqual(set(ss), {"token", "pw", "uuid", "ss"})
            initial = copy.deepcopy(ss)
            lite = profiles.credentials(self.cfg["host"], "dummy", nodes=profiles.LITE, existing=ss)
            ovpn.assert_not_called()
            snapshot = copy.deepcopy(lite)
            full = profiles.credentials(self.cfg["host"], "dummy", nodes=profiles.NODES, existing=lite)
            ovpn.assert_called_once()
        self.assertEqual(full["token"], initial["token"])
        self.assertEqual(full["ss"], initial["ss"])
        self.assertEqual(full["uuid"]["reality"], snapshot["uuid"]["reality"])
        self.assertEqual(full["pw"]["hy2"], snapshot["pw"]["hy2"])
        self.assertIn("client.ovpn", profiles.render(self.cfg, full, "crt", "key"))

    def test_newly_enabled_listener_yields_to_existing_protocol(self):
        old = config("--only", "ss", "--port", "ss=13443")
        args = onevpn.parser().parse_args(["install", "--only", "hy2,reality,snell,ss"])
        cfg = onevpn.check_params(args, old)
        with patch.object(services, "proc_ports", return_value={("tcp", 13443): {"mine"}}), \
             patch.object(services, "service_sockets", return_value={"mine"}), \
             patch.object(services, "reserved_ports", return_value=set()), \
             patch.object(services, "bindable", return_value=True), contextlib.redirect_stdout(io.StringIO()):
            services.preflight(cfg, old)
        self.assertEqual(cfg["ports"]["ss"], 13443)
        self.assertIn(cfg["ports"]["snell"], range(10000, 30000))
        self.assertNotIn(cfg["ports"]["snell"], (13443, cfg["ports"]["reality"]))
        self.assertEqual(profiles.bindings(cfg)["tcp", 13443], "ss")
        self.assertEqual(old["nodes"], ["ss"])

    def test_health_checks_retired_ports_by_owner(self):
        cfg = config("--mode", "lite")
        table = {k: {v} for k, v in profiles.bindings(cfg).items()}
        table["udp", 8443] = {"other"}
        with tempfile.TemporaryDirectory() as temp, patch.object(services, "verify_web"), \
             patch.object(services, "proc_ports", return_value=table), \
             patch.object(services, "service_sockets", return_value={"web", *cfg["nodes"]}):
            (Path(temp) / "clash.yaml").write_text("test")
            services.health(cfg, "test", Path(temp), -1, {("udp", 8443)})
            table["udp", 8443].add("hy2")
            with self.assertRaisesRegex(RuntimeError, "UDP 8443"):
                services.health(cfg, "test", Path(temp), -1, {("udp", 8443)})

    def test_ufw_only_receives_active_ports(self):
        cfg = config("--mode", "lite")
        args = onevpn.parser().parse_args(["install", "--mode", "lite", "--ufw"])
        with patch.object(onevpn, "read_state", return_value=(self.cfg, self.cred)), \
             patch("socket.getaddrinfo"), patch.object(services, "preflight"), \
             patch.object(release, "install_bins"), patch.object(certs, "obtain", return_value=("crt", "key")), \
             patch.object(onevpn, "activate") as activated, \
             patch.object(onevpn.exposure, "ufw_state", return_value=[]), \
             patch.object(onevpn.deployment, "challenge", return_value=contextlib.nullcontext()) as early, \
             patch.object(onevpn, "network_status", return_value={"ipv4": True, "ipv6": True}), \
             patch.object(onevpn.exposure, "run") as run, contextlib.redirect_stdout(io.StringIO()):
            onevpn.execute(args)
            run.assert_not_called()
        rules = json.loads(activated.call_args.args[2]["ufw.json"])
        early.assert_called_once_with({"80/tcp": rules["80/tcp"]})
        self.assertEqual(set(rules), {f"{port}/{net}" for net, port in profiles.bindings(cfg)})
        lines, calls = [], []
        def execute(*args):
            calls.append(args)
            lines.append(" ".join(args))
        with patch.object(onevpn.exposure, "ufw_state", return_value=lines), \
             patch.object(onevpn.exposure, "run", side_effect=execute):
            onevpn.exposure.allow_diff({}, rules)
        self.assertEqual(calls, [("ufw", "allow", key, "comment", rules[key]) for key in sorted(rules)])

    def test_rotate_all_drops_dormant_identities(self):
        cfg = config("--only", "ss")
        with patch.object(onevpn, "read_state", return_value=(cfg, self.cred)), \
             patch.object(onevpn, "live_pem", return_value={"certificate": "crt", "key": "key"}), \
             patch.object(onevpn, "activate") as activate, contextlib.redirect_stdout(io.StringIO()):
            onevpn.execute(onevpn.parser().parse_args(["rotate-all"]))
        _, cred, files = activate.call_args.args
        self.assertEqual(set(cred), {"token", "pw", "uuid", "ss"})
        self.assertNotEqual(cred["token"], self.cred["token"])
        self.assertNotEqual(cred["ss"], self.cred["ss"])
        self.assertEqual(len(yaml.safe_load(files["clash.yaml"])["proxies"]), 1)

    def test_unique_ports_per_transport(self):
        self.assertEqual(len(services.ports_for(self.cfg)), 15)
        for item in ("web=80", "wg=0", "ss=65536", "bogus=101"):
            with self.assertRaises(ValueError):
                config("--mode", "full", "--port", item)
        for a, b in (("web=8388", "ss=8388"), ("hy2=8443", "tuic=8443")):
            with self.assertRaises(ValueError):
                config("--mode", "full", "--port", a, "--port", b)
        self.assertEqual(443, config("--port", "hy2=443")["ports"]["hy2"])

    def allocate(self, busy, cfg=None, own=(), fixed=(), blocked=()):
        cfg = cfg or self.cfg
        with patch.object(services, "proc_ports", return_value=busy), \
             patch.object(services, "service_sockets", return_value=set(own)), \
             patch.object(services, "reserved_ports", return_value={20000}), \
             patch.object(services, "port_order", return_value=range(20000, 30000)), \
             patch.object(services, "bindable", side_effect=lambda net, port: (net, port) not in blocked), \
             contextlib.redirect_stdout(io.StringIO()):
            services.preflight(cfg, cfg, fixed)
        return cfg

    def test_free_ports_and_subscription(self):
        busy = {("tcp", 443): {"a"}, ("udp", 8388): {"b"}, ("udp", 20002): {"c"}}
        cfg = self.allocate(busy, blocked={("tcp", 20001), ("udp", 20004)})
        self.assertEqual(cfg["ports"]["web"], 20003)
        self.assertEqual(cfg["ports"]["ss"], 20005)
        self.assertEqual(cfg["ports"]["hy2"], 443)
        self.assertFalse(set(busy).intersection(services.ports_for(cfg)))
        files = profiles.render(cfg, self.cred, "crt", "key")
        ss = next(n for n in yaml.safe_load(files["clash.yaml"])["proxies"] if n["type"] == "ss")
        self.assertEqual(ss["port"], 20005)
        self.assertEqual(json.loads(files["server.json"])["inbounds"][0]["tls"]["reality"]["handshake"]
                         ["server_port"], 20003)
        with contextlib.redirect_stdout(io.StringIO()) as log:
            onevpn.urls(cfg, self.cred)
        self.assertIn(":20003/s/", log.getvalue())
        self.assertEqual(log.getvalue().count("https://"), 1)
        self.assertIn("/clash.yaml", log.getvalue())

    def test_validation_port_fallback_and_preexisting_website(self):
        busy = {("tcp", 80): {"foreign"}}
        cfg = self.allocate(busy)
        self.assertEqual(services.ports_for(cfg)["tcp", 443], "acme")
        self.assertNotEqual(cfg["ports"]["web"], 443)
        self.assertEqual(cfg["ports"]["hy2"], 443)
        args = certs.acme_args(cfg, "lego", "tmp")
        self.assertIn("--tls", args)
        self.assertNotIn("--http", args)
        self.assertIn("443", certs.acme_error("invalid authorization: tls-alpn-01", 443))
        busy["tcp", 443] = {"website"}
        with self.assertRaisesRegex(RuntimeError, "TCP 80.*TCP 443"):
            self.allocate(busy, config())
        custom = config("--cert", str(Path("cert").absolute()), "--key", str(Path("key").absolute()))
        self.allocate(busy, custom)
        self.assertNotIn("acme", profiles.bindings(custom).values())
        self.assertNotEqual(custom["ports"]["web"], 443)

    def test_keep_own_ports_and_honor_explicit_choice(self):
        busy = {("tcp", 443): {"our-web"}, ("udp", 443): {"our-core"}}
        cfg = self.allocate(busy, own=("our-web", "our-core"))
        self.assertEqual(cfg["ports"], profiles.PORTS)
        busy["tcp", 443].add("other")
        with self.assertRaisesRegex(RuntimeError, "--port"):
            self.allocate(busy, cfg, own=("our-web", "our-core"), fixed={"web"})
        self.allocate(busy, cfg, own=("our-web", "our-core"))
        self.assertNotEqual(cfg["ports"]["web"], 443)

    @patch.object(onevpn.exposure, "plan", lambda *a, **kw: {})
    def test_plan_never_installs(self):
        args = onevpn.parser().parse_args(["install", "--plan"])
        with patch.object(onevpn, "read_state", return_value=(None, None)), \
             patch.object(services, "preflight"), patch.object(release, "install_bins") as install, \
             patch.object(onevpn, "network_status", return_value={"ipv4": True, "ipv6": True}), \
             patch.object(bbr, "enable") as enable, patch.object(certs, "obtain") as obtain, \
             contextlib.redirect_stdout(io.StringIO()) as log:
            onevpn.execute(args)
        enable.assert_not_called()
        self.assertIn("BBR", log.getvalue())
        if "权限受限" in log.getvalue():
            self.assertIn("随机端口", log.getvalue())
            self.assertNotIn("Snell v6", log.getvalue())
            self.assertIn("Trojan TLS", log.getvalue())
        else:
            self.assertIn("HTTP-01", log.getvalue())
            self.assertNotIn("13443/tcp", log.getvalue())
            self.assertIn("9443/tcp", log.getvalue())
        self.assertIn("推荐模式（4 个协议，5 个节点）", log.getvalue())
        self.assertIn("NaiveProxy", log.getvalue())
        self.assertNotIn("1194/udp", log.getvalue())
        install.assert_not_called()
        obtain.assert_not_called()

    @patch.object(onevpn.exposure, "plan", lambda *a, **kw: {})
    @patch.object(onevpn, "network_status", lambda: {"ipv4": True, "ipv6": True})
    def test_bbr_default_and_opt_out(self):
        for opts, enabled in (([], True), (["--no-bbr"], False)):
            args = onevpn.parser().parse_args(["install", "--host", "vpn.example.org", "--accept-tos", *opts])
            with patch.object(onevpn, "read_state", return_value=(None, None)), \
                 patch("socket.getaddrinfo"), patch.object(services, "preflight"), \
                 patch.object(services, "random_hop", side_effect=RuntimeError("no nft")), \
                 patch.object(onevpn.exposure, "plan", return_value={}), \
                 patch.object(release, "install_bins"), patch.object(certs, "obtain", return_value=("crt","key")), \
                 patch.object(onevpn, "activate") as activate, patch.object(profiles, "keypair", example_keys), \
                 contextlib.redirect_stdout(io.StringIO()):
                onevpn.execute(args)
            self.assertEqual(activate.call_args.kwargs["enable_bbr"], enabled)

    def test_shadowrocket_subscription(self):
        nodes = base64.b64decode(self.files["shadowrocket.txt"], validate=True).decode().splitlines()
        self.assertEqual(len(nodes), 8)
        uris = [urlsplit(u) for u in nodes]
        reality = parse_qs(uris[0].query)
        self.assertEqual(reality["pbk"], [self.cred["reality"]["public"]])
        self.assertEqual(reality["sid"], [self.cred["short_id"]])
        self.assertEqual(unquote(uris[4].password), self.cred["ss"])
        vmess = json.loads(base64.b64decode(nodes[6].split("//")[1]))
        self.assertEqual(vmess["id"], self.cred["uuid"]["vmess"])
        self.assertEqual(parse_qs(uris[7].query)["path"], ["/ws/vless"])
        prefix = unquote(uris[0].fragment).split()[0]
        self.assertIn("policy-regex-filter=^" + prefix, self.files["shadowrocket.conf"])
        self.assertIn("GEOIP,CN,DIRECT", self.files["shadowrocket.conf"])
        self.assertNotIn(self.cred["token"], "\n".join(nodes))
        self.assertNotIn("insecure=1", "\n".join(nodes))
        single = profiles.render(config("--only", "hy2", "--port", "hy2=43567"), self.cred, "crt", "key")
        url = base64.b64decode(single["shadowrocket.txt"]).decode()
        self.assertEqual(urlsplit(url).port, 43567)
        self.assertNotIn("shadowrocket.txt", profiles.render(config("--only", "wg"), self.cred, "crt", "key"))

    def test_shadowrocket_complete_profile(self):
        data = yaml.safe_load(self.files["shadowrocket.yaml"])
        nodes = data["proxies"]
        self.assertEqual(len(nodes), 11)
        self.assertEqual(data["mode"], "rule")
        self.assertNotIn("openvpn", {item["type"] for item in nodes})
        self.assertNotIn(self.cred["ovpn"]["client.key"], self.files["shadowrocket.yaml"])
        self.assertNotIn(".mrs", self.files["shadowrocket.yaml"])
        by_type = {item["type"]: item for item in nodes}
        self.assertEqual(by_type["snell"]["version"], 6)
        self.assertEqual(by_type["tuic"]["version"], 5)
        self.assertTrue(by_type["http"]["tls"])
        wg = by_type["wireguard"]
        self.assertEqual(wg["preshared-key"], self.cred["wg_psk"])
        self.assertEqual(wg["ip"], profiles.WG_V4 + "/32")
        self.assertEqual(wg["ipv6"], profiles.WG_V6 + "/128")
        manual, stable, auto = data["proxy-groups"]
        self.assertEqual((manual["name"], manual["type"]), ("OneVPN", "select"))
        self.assertEqual(manual["proxies"][:2], [stable["name"], auto["name"]])
        self.assertEqual((stable["type"], auto["type"], auto["interval"]), ("fallback", "url-test", 60))
        expected = {node["name"] for node in nodes if any(
            node["name"].endswith(profiles.NODES[k][2]) for k in profiles.RECOMMENDED)}
        self.assertEqual(set(auto["proxies"]), expected)
        self.assertEqual(set(stable["proxies"]), expected)
        self.assertTrue(stable["lazy"] and auto["lazy"])
        self.assertEqual(data["rules"][-3:], ["RULE-SET,onevpn-geosite-cn,DIRECT", "GEOIP,CN,DIRECT",
                                             "MATCH,OneVPN"])
        ruleset = data["rule-providers"]["onevpn-geosite-cn"]
        self.assertEqual((ruleset["format"], ruleset["interval"]), ("yaml", 86400))
        self.assertEqual(data["dns"]["nameserver-policy"]["rule-set:onevpn-geosite-cn"], profiles.CN_DOH)
        self.assertEqual(len(yaml.safe_load(self.files["clash.yaml"])["proxies"]), 12)

    def test_shadowrocket_subset_and_custom_ports(self):
        for name in ("https", "wg", "snell", "hy2", "reality"):
            with self.subTest(name=name):
                cfg = config("--only", name, "--port", name + "=28888")
                docs = profiles.render(cfg, self.cred, "crt", "key")
                profile = yaml.safe_load(docs["shadowrocket.yaml"])
                node, = profile["proxies"]
                self.assertEqual(node["port"], 28888)
                self.assertEqual(len(profile["proxy-groups"]), 3 if name in profiles.RECOMMENDED else 1)
                self.assertIn(node["name"], profile["proxy-groups"][0]["proxies"])
                for group in profile["proxy-groups"][1:]:
                    self.assertEqual(group["proxies"], [node["name"]])
        only = profiles.render(config("--only", "ovpn"), self.cred, "crt", "key")
        self.assertNotIn("shadowrocket.yaml", only)
        self.assertNotIn("shadowrocket://", only["web.json"])

    def test_shadowrocket_import_private_url(self):
        settings = config("--mode", "full", "--port", "web=7443")
        page = profiles.import_route(settings, self.cred["token"])["handle"][0]
        url = f"https://vpn.example.com:7443/s/{self.cred['token']}/shadowrocket.yaml"
        self.assertIn('href="shadowrocket://config/add/' + url + '"', page["body"])
        self.assertNotIn('href="' + url + '"', page["body"])
        digest = "sha256-" + base64.b64encode(hashlib.sha256(profiles.COPY_JS.encode()).digest()).decode()
        self.assertEqual(page["body"].count("<script"), 1)
        self.assertIn(f'<script src="{profiles.portal.SCRIPT}" integrity="{digest}" defer></script>', page["body"])
        self.assertIn(f"script-src '{digest}';", page["headers"]["Content-Security-Policy"][0])
        self.assertNotIn(self.cred["wg_client"]["private"], page["body"])
        self.assertEqual(page["headers"]["Referrer-Policy"], ["no-referrer"])
        self.assertIn("no-store", page["headers"]["Cache-Control"][0])
        rotated = profiles.render(settings, {**self.cred, "token": "replaced-token"}, "crt", "key")
        self.assertNotIn(self.cred["token"], rotated["web.json"])
        self.assertIn("/s/replaced-token/shadowrocket.yaml", rotated["web.json"])
        self.assertEqual(rotated["shadowrocket.yaml"], self.files["shadowrocket.yaml"])

    def test_tls_modes(self):
        cfg = config("--cert", str(Path("cert").absolute()), "--key", str(Path("key").absolute()))
        self.assertNotIn(("tcp", 80), services.ports_for(cfg))
        self.assertNotIn("--profile", certs.acme_args(self.cfg, "lego", "tmp"))
        self.cfg["host"] = "1.1.1.1"
        self.assertIn("shortlived", certs.acme_args(self.cfg, "lego", "tmp"))

    def test_credentials(self):
        self.assertEqual(len(base64.b64decode(self.cred["ss"])), 32)
        self.assertEqual(len(set(self.cred["uuid"].values())), 4)
        self.assertGreaterEqual(len(self.cred["token"]), 42)
        self.assertEqual(len(bytes.fromhex(self.cred["short_id"])), 8)

    def test_artifacts(self):
        cfg = yaml.safe_load(self.files["clash.yaml"])
        self.assertEqual(len(cfg["proxies"]), 12)
        self.assertEqual(yaml.safe_load(self.files["proxies.yaml"]), {"proxies": cfg["proxies"]})
        self.assertEqual(len(yaml.safe_load(self.files["compat.yaml"])["proxies"]), 8)
        self.assertFalse(cfg["allow-lan"])
        names = {node["name"] for node in cfg["proxies"]}
        self.assertTrue(names <= set(cfg["proxy-groups"][0]["proxies"]))
        self.assertEqual(cfg["rules"][-1], "MATCH,OneVPN")
        self.assertFalse(any(n.get("skip-cert-verify") for n in cfg["proxies"]))
        self.assertEqual(sum(n["udp"] for n in cfg["proxies"]), 11)
        self.assertEqual(self.files, profiles.render(self.cfg, self.cred, "test-crt", "test-host-key"))

    def test_default_auto_selection_and_tcp_only(self):
        for name in ("clash.yaml", "compat.yaml"):
            cfg = yaml.safe_load(self.files[name])
            manual, stable, auto = cfg["proxy-groups"]
            self.assertEqual([stable["name"], auto["name"]], manual["proxies"][:2])
            self.assertEqual(stable["type"], "fallback")
            self.assertEqual(set(stable["proxies"]), set(auto["proxies"]))
            self.assertEqual(auto["type"], "url-test")
            recommended = {profiles.NODES[k][2] for k in profiles.RECOMMENDED}
            self.assertEqual(set(auto["proxies"]), recommended & {n["name"] for n in cfg["proxies"]})
            self.assertNotIn("DIRECT", auto["proxies"])
            self.assertTrue(auto["lazy"] and stable["lazy"])
            self.assertEqual(auto["interval"], 60)
            self.assertEqual(auto["max-failed-times"], 2)
        only = profiles.render(config("--only", "https"), self.cred, "crt", "key")
        manual, = yaml.safe_load(only["clash.yaml"])["proxy-groups"]
        self.assertEqual(manual["proxies"], ["HTTPS CONNECT", "DIRECT"])
        all_checks = config("--only", "https", "--health-check", "all")
        only = profiles.render(all_checks, self.cred, "crt", "key")
        self.assertEqual(yaml.safe_load(only["clash.yaml"])["proxy-groups"][1]["proxies"], ["HTTPS CONNECT"])

    def test_daily_geo_rules_in_both_subscriptions(self):
        for name in ("clash.yaml", "compat.yaml"):
            cfg = yaml.safe_load(self.files[name])
            self.assertEqual(cfg["mode"], "rule")
            web = cfg["rule-providers"][profiles.WEB]
            self.assertEqual(web, {
                "type": "http", "format": "mrs", "behavior": "domain", "interval": 86400,
                "url": "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/gfw.mrs",
                "path": "./ruleset/onevpn-proxy-web.mrs", "proxy": "OneVPN",
            })
            tail = ["DOMAIN-SUFFIX,cn,DIRECT", "RULE-SET,onevpn-geosite-cn,DIRECT",
                    "RULE-SET,onevpn-proxy-web,OneVPN",
                    *(f"DOMAIN-SUFFIX,{host},OneVPN" for host in profiles.WEB_FALLBACK),
                    "RULE-SET,onevpn-geoip-cn,DIRECT", "MATCH,OneVPN"]
            self.assertEqual(cfg["rules"][-len(tail):], tail)
            self.assertIn("DOMAIN-SUFFIX,fast.com,OneVPN", tail)
            self.assertIn("DOMAIN-SUFFIX,youtube.com,OneVPN", tail)
            self.assertIn("DOMAIN-SUFFIX,pinimg.com,OneVPN", tail)
            self.assertEqual(len(set(profiles.WEB_FALLBACK)), len(profiles.WEB_FALLBACK))
            self.assertNotIn("DOMAIN-SUFFIX,akamaized.net,OneVPN", tail)
            for kind, behavior in (("geosite", "domain"), ("geoip", "ipcidr")):
                key = "onevpn-" + kind + "-cn"
                rule = cfg["rule-providers"][key]
                self.assertEqual(rule["url"], "https://raw.githubusercontent.com/MetaCubeX/"
                                 f"meta-rules-dat/meta/geo/{kind}/cn.mrs")
                self.assertEqual(rule["path"], f"./ruleset/{key}.mrs")
                self.assertEqual((rule["type"], rule["format"], rule["behavior"]), ("http", "mrs", behavior))
                self.assertEqual((rule["proxy"], rule["interval"]), ("OneVPN", 86400))

    def test_steam_split_precedes_process_and_geo(self):
        for name in ("clash.yaml", "compat.yaml"):
            with self.subTest(name=name):
                cfg = yaml.safe_load(self.files[name])
                rules = cfg["rules"]
                dl, sites = "onevpn-steam-download", "onevpn-steam"
                order = ["IP-CIDR,192.168.0.0/16,DIRECT,no-resolve",
                         f"RULE-SET,{dl},DIRECT", f"RULE-SET,{sites},OneVPN",
                         "PROCESS-NAME,steam.exe,OneVPN", "PROCESS-NAME,steamwebhelper.exe,OneVPN",
                         "DOMAIN-SUFFIX,cn,DIRECT", "RULE-SET,onevpn-geosite-cn,DIRECT",
                         "RULE-SET,onevpn-geoip-cn,DIRECT"]
                self.assertEqual([r for r in rules if r in order], order)
                providers = cfg["rule-providers"]
                policy = cfg["dns"]["nameserver-policy"]
                for key, resolvers in [(dl, profiles.CN_DOH), (sites, cfg["dns"]["nameserver"])]:
                    self.assertEqual(providers[key]["type"], "inline")
                    self.assertEqual(providers[key]["behavior"], "domain")
                    self.assertEqual(policy["rule-set:" + key], resolvers)
                downloads = set(providers[dl]["payload"])
                services = set(providers[sites]["payload"])
                self.assertTrue({"+.steamcontent.com", "dl.steam.clngaa.com", "steampipe.akamaized.net",
                                 "client-update.fastly.steamstatic.com"} <= downloads)
                self.assertTrue({"+.steampowered.com", "+.steamcommunity.com", "+.steamserver.net",
                                 "+.steamstatic.com", "+.steamusercontent.com", "+.steamchina.com"} <= services)
                self.assertFalse(downloads & services)
                self.assertFalse({"+.akamaihd.net", "+.akamaized.net", "+.windows.net"} & (downloads | services))

    def test_steam_shadowrocket_matches_clash_without_process_rules(self):
        desktop = yaml.safe_load(self.files["clash.yaml"])
        mobile = yaml.safe_load(self.files["shadowrocket.yaml"])
        legacy = self.files["shadowrocket.conf"].splitlines()
        policy = mobile["dns"]["nameserver-policy"]
        expected = []
        for key, target in [("onevpn-steam-download", "DIRECT"), ("onevpn-steam", "OneVPN")]:
            for pattern in desktop["rule-providers"][key]["payload"]:
                kind = "DOMAIN-SUFFIX" if pattern.startswith("+.") else "DOMAIN"
                expected.append(f"{kind},{pattern.removeprefix('+.')},{target}")
                resolvers = profiles.CN_DOH if target == "DIRECT" else mobile["dns"]["nameserver"]
                self.assertEqual(policy[pattern], resolvers)
        for rules, ad in ((mobile["rules"], "RULE-SET,onevpn-ads,REJECT"),
                          (legacy, f"DOMAIN-SET,{profiles.LEGACY_ADS},REJECT")):
            self.assertFalse(any(r.startswith("PROCESS-") for r in rules))
            end = rules.index("DOMAIN-SUFFIX,cn,DIRECT")
            self.assertEqual(rules[end - len(expected) - 1:end], expected + [ad])
            self.assertLess(end, rules.index("GEOIP,CN,DIRECT"))

    def test_dns_policy_and_bootstrap(self):
        for name in ("clash.yaml", "compat.yaml"):
            cfg = yaml.safe_load(self.files[name])
            dns = cfg["dns"]
            self.assertTrue(dns["enable"])
            self.assertNotIn("listen", dns)
            self.assertNotIn("fallback", dns)
            self.assertEqual(dns["nameserver"], ["https://1.1.1.1/dns-query#OneVPN",
                                                  "https://8.8.8.8/dns-query#OneVPN",
                                                  "https://[2606:4700:4700::1111]/dns-query#OneVPN",
                                                  "https://[2001:4860:4860::8888]/dns-query#OneVPN"])
            cn = ["https://223.5.5.5/dns-query#DIRECT", "https://doh.pub/dns-query#DIRECT"]
            self.assertEqual(dns["proxy-server-nameserver"], cn)
            policy = dns["nameserver-policy"]
            for match in ("+.cn", "rule-set:onevpn-geosite-cn"):
                self.assertEqual(policy[match], cn)
            for suffix in ("localhost", "lan", "local", "home.arpa"):
                self.assertEqual(policy["+." + suffix], ["system"])
                self.assertIn("+." + suffix, dns["fake-ip-filter"])
                self.assertIn("DOMAIN-SUFFIX," + suffix + ",DIRECT", cfg["rules"])

    def test_optional_receive_windows_are_mihomo_only(self):
        normal = yaml.safe_load(self.files["clash.yaml"])
        optional = yaml.safe_load(self.files["mihomo-bdp.yaml"])
        hy2 = next(x for x in optional["proxies"] if x["type"] == "hysteria2")
        self.assertEqual(hy2.pop("max-stream-receive-window"), 32 << 20)
        self.assertEqual(hy2.pop("max-connection-receive-window"), 80 << 20)
        self.assertEqual(normal, optional)
        for name, text in self.files.items():
            if name not in ("web.json", "mihomo-bdp.yaml"):
                self.assertNotIn("receive-window", text)
        self.assertNotIn("mihomo-bdp.yaml", profiles.render(config("--only", "ss"), self.cred, "crt", "key"))

    def test_proxy_resolvers_and_server_address_filter(self):
        config = json.loads(self.files["server.json"])
        servers = config["dns"]["servers"]
        self.assertEqual([(s["type"], s["server"]) for s in servers],
                         [("https", "1.1.1.1"), ("https", "8.8.8.8"),
                          ("https", "2606:4700:4700::1111"), ("https", "2001:4860:4860::8888")])
        self.assertEqual(config["route"]["rules"][0]["action"], "resolve")
        self.assertEqual(config["route"]["rules"][1], {"ip_is_private": True, "action": "reject"})
        for node in yaml.safe_load(self.files["clash.yaml"])["proxies"]:
            if node["type"] in ("openvpn", "wireguard"):
                self.assertEqual(node["dns"], profiles.PROXY_DNS + profiles.PROXY_DNS6)
                self.assertTrue(node["remote-dns-resolve"])

    @patch.object(onevpn.exposure, "plan", lambda *a, **kw: {})
    @patch.object(onevpn, "network_status", lambda: {"ipv4": True, "ipv6": True})
    def test_upgrade_keeps_link_and_credentials(self):
        cfg = config("--port", "web=7443", "--only", "ss,reality,hy2")
        original = json.dumps(self.cred, sort_keys=True)
        url = f"https://{cfg['host']}:7443/s/{self.cred['token']}/clash.yaml"
        with contextlib.ExitStack() as stack:
            log = stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
            stack.enter_context(patch.object(onevpn, "read_state", return_value=(cfg, self.cred)))
            stack.enter_context(patch("socket.getaddrinfo"))
            stack.enter_context(patch.object(services, "preflight"))
            stack.enter_context(patch.object(release, "install_bins"))
            stack.enter_context(patch.object(certs, "obtain", return_value=("crt", "key")))
            activate = stack.enter_context(patch.object(onevpn, "activate"))
            stack.enter_context(patch.object(sys.stdin, "isatty", return_value=False))
            onevpn.execute(onevpn.parser().parse_args(["install"]))
        current, cred, files = activate.call_args.args
        self.assertEqual(current, cfg)
        self.assertEqual(json.dumps(cred, sort_keys=True), original)
        self.assertIn(url, log.getvalue())
        providers = yaml.safe_load(files["clash.yaml"])["rule-providers"]
        self.assertEqual(set(providers), {"onevpn-geosite-cn", "onevpn-geoip-cn", "onevpn-proxy-web",
                                          "onevpn-steam-download", "onevpn-steam", "onevpn-domestic", "onevpn-ads"})

    def test_first_install_public_ip_and_no_email(self):
        args = onevpn.parser().parse_args(["install"])
        with patch.object(onevpn, "default_address", return_value="1.1.1.1"), \
             patch.object(sys.stdin, "isatty", return_value=True), \
             patch("builtins.input", side_effect=["", "", "y"]) as ask, contextlib.redirect_stdout(io.StringIO()) as out:
            settings = onevpn.check_params(args, None)
        self.assertEqual(ask.call_count, 3)
        self.assertEqual(settings["host"], "1.1.1.1")
        self.assertEqual(settings["nodes"], ["reality", "trojan", "hy2"])
        self.assertNotIn("保留当前协议", out.getvalue())
        self.assertNotIn("--email", certs.acme_args(settings, "lego", "tmp"))
        self.assertIn("--account-id", certs.acme_args(settings, "lego", "tmp"))
        with patch.object(sys.stdin, "isatty", return_value=False):
            self.assertTrue(settings["naive"])
            # The installed state also has the port allocated by preflight.
            self.assertEqual(settings, onevpn.check_params(args, dict(settings, naive_port=25555)))

    def test_no_ip_detection_can_use_domain(self):
        args = onevpn.parser().parse_args(["install"])
        with patch.object(onevpn, "default_address", return_value=""), \
             patch.object(sys.stdin, "isatty", return_value=True), \
             patch("builtins.input", side_effect=["", "vpn.example.org", "y"]), contextlib.redirect_stdout(io.StringIO()):
            settings = onevpn.check_params(args, None)
        self.assertEqual(settings["host"], "vpn.example.org")
        self.assertNotIn("--profile", certs.acme_args(settings, "lego", "tmp"))

    def test_download_checksum(self):
        code = build.bundle().encode()
        launcher = (onevpn.SOURCE / "install.sh").read_text(encoding="utf-8")
        self.assertIn(hashlib.sha256(code).hexdigest(), launcher)
        self.assertEqual(code, (onevpn.SOURCE / "OneVPN.sh").read_bytes())
        self.assertIn("/download/" + onevpn.VERSION + "/OneVPN.sh", launcher)
        readme = (onevpn.SOURCE / "README.md").read_text(encoding="utf-8")
        guide = (onevpn.SOURCE / "docs" / "advanced.md").read_text(encoding="utf-8")
        self.assertIn("(docs/advanced.md)", readme)
        self.assertIn(hashlib.sha256(code).hexdigest() + "  OneVPN.sh", guide)
        self.assertIn("/download/" + onevpn.VERSION + "/OneVPN.sh", guide)
        self.assertIn("/tag/" + onevpn.VERSION, readme)
        self.assertIn(onevpn.VERSION, readme)

    def test_secrets_separation(self):
        for name, body in self.files.items():
            if name.endswith((".json",)):
                continue
            for private in ("test-host-key", "wg-host-private", "reality-private", "server.key-test", self.cred["token"]):
                self.assertNotIn(private, body)
        self.assertNotIn(self.cred["token"], self.files["server.json"])
        self.assertNotIn("wg-host-private", self.files["web.json"])
        web = json.loads(self.files["web.json"])
        self.assertTrue(web["admin"]["disabled"])
        routes = web["apps"]["http"]["servers"]["subscription"]["routes"]
        public = {"/assets/" + name for name in profiles.portal.ASSETS}
        for route in routes[:-1]:
            paths = route["match"][0]["path"]
            if route["handle"][-1]["handler"] == "file_server":
                self.assertEqual(len(paths), 1)
                public.remove(paths[0])
                self.assertNotIn(self.cred["token"], repr(route))
            else:
                self.assertTrue(all(self.cred["token"] in path for path in paths))
        self.assertFalse(public)
        self.assertEqual(404, routes[-1]["handle"][0]["status_code"])

    def test_reality_only_and_custom_ports(self):
        cfg = config("--only", "reality", "--port", "reality=4567", "--port", "web=4568")
        files = profiles.render(cfg, self.cred, "crt", "key")
        rule = json.loads(files["server.json"])["inbounds"][0]
        self.assertEqual(4568, rule["tls"]["reality"]["handshake"]["server_port"])
        self.assertEqual("127.0.0.1", rule["tls"]["reality"]["handshake"]["server"])
        self.assertEqual(4567, yaml.safe_load(files["clash.yaml"])["proxies"][0]["port"])
        self.assertNotIn("wg.conf", files)
        self.assertNotIn("client.ovpn", files)

    def test_wg_only(self):
        cfg = config("--only", "wg")
        files = profiles.render(cfg, self.cred, "crt", "key")
        self.assertNotIn("compat.yaml", files)
        self.assertIn(self.cred["wg_client"]["private"], files["wg.conf"])
        self.assertEqual(json.loads(files["server.json"])["inbounds"], [])

    def test_bad_archive(self):
        with tempfile.TemporaryDirectory() as path:
            archive = Path(path) / "broken"
            archive.write_bytes(b"broken archive")
            with self.assertRaisesRegex(RuntimeError, "SHA-256"):
                release.extract(archive, "0" * 64, "fake", Path(path) / "out")

    def test_preserved_settings(self):
        cfg = config("--only", "ss,hy2", "--port", "ss=42100")
        args = onevpn.parser().parse_args(["install"])
        with patch.object(sys.stdin, "isatty", return_value=False):
            self.assertEqual(cfg, onevpn.check_params(args, cfg))

    def test_timer_and_limited_retries(self):
        units = services.service_files()
        self.assertIn("OnCalendar=*-*-* 00,06,12,18:00:00", units[services.TIMER])
        self.assertIn("Persistent=true", units[services.TIMER])
        for value in ("Restart=on-failure", "RestartSec=30min", "StartLimitIntervalSec=3h",
                      "StartLimitBurst=3", "onevpn renew"):
            self.assertIn(value, units[services.RENEW])

    def test_acme_retry_and_error_messages(self):
        with patch.dict(os.environ, {"LEGO_DEPLOY_HOOK": "ignored",
                                     "LEGO_EXPERIMENTAL_NOT_FOUND_RETRY": "false"}):
            env = certs.acme_env()
        self.assertNotIn("LEGO_DEPLOY_HOOK", env)
        self.assertEqual(env["LEGO_EXPERIMENTAL_NOT_FOUND_RETRY"], "true")
        msg = certs.acme_error("404 :: POST :: /acme/cert/1234/1 :: Certificate not found")
        self.assertIn("证书下载", msg)
        self.assertNotIn("80", msg)
        self.assertIn("限流", certs.acme_error("error: 429 :: rateLimited"))
        self.assertIn("TCP 80", certs.acme_error("invalid authorization: http-01"))

    def test_failed_certificate_download_does_not_reorder(self):
        with patch.object(certs, "run_lego", return_value=(1, "404 :: Certificate not found")) as run, \
             contextlib.redirect_stdout(io.StringIO()):
            with self.assertRaisesRegex(RuntimeError, "证书下载"):
                certs.obtain(self.cfg, "lego", Path("unused"))
        self.assertEqual(run.call_count, 1)

    def test_only_retry_directory_discovery(self):
        transient = (1, "get directory at server: dial tcp: timeout")
        with patch.object(certs, "run_lego", side_effect=[transient, (0, "")]) as run, \
             patch.object(certs.time, "sleep"), contextlib.redirect_stdout(io.StringIO()):
            certs.acquire(self.cfg, "lego", Path("unused"))
        self.assertEqual(run.call_count, 2)
        self.assertEqual(run.call_args_list[0], run.call_args_list[1])
        with patch.object(certs, "run_lego", return_value=(1, "error: 429 rateLimited")) as run, \
             contextlib.redirect_stdout(io.StringIO()), self.assertRaisesRegex(RuntimeError, "限流"):
            certs.acquire(self.cfg, "lego", Path("unused"))
        self.assertEqual(run.call_count, 1)

    def test_progress_and_timeout_with_silent_child(self):
        cmd = [sys.executable, "-u", "-c",
               "import time; print('Validations succeeded; requesting certificates.'); time.sleep(10)"]
        start = time.monotonic()
        with patch.object(certs, "PROGRESS_INTERVAL", .08), contextlib.redirect_stdout(io.StringIO()) as log:
            with self.assertRaisesRegex(RuntimeError, "超时.*TCP 443"):
                certs.run_lego(cmd, start + .8, 443)
        self.assertIn("已用时", log.getvalue())
        self.assertIn("地址验证通过", log.getvalue())
        self.assertLess(time.monotonic() - start, 5)

    def test_tls_renew_keeps_all_client_credentials(self):
        args = onevpn.parser().parse_args(["renew"])
        with contextlib.redirect_stdout(io.StringIO()) as log, \
             patch.object(onevpn, "read_state", return_value=(self.cfg, self.cred)), \
             patch.object(certs, "obtain", return_value=("renewed", "renewed-key")), \
             patch.object(certs, "ovpn_due", return_value=False), \
             patch.object(onevpn, "activate") as activate:
            onevpn.execute(args)
        files = activate.call_args.args[2]
        self.assertIn("renewed", files["web.json"])
        self.assertIn("renewed", files["server.json"])
        for name in ("clash.yaml", "proxies.yaml", "compat.yaml", "shadowrocket.yaml", "shadowrocket.txt", "shadowrocket.conf",
                     "wg.conf", "client.ovpn"):
            self.assertEqual(files[name], self.files[name])
        self.assertNotIn(self.cred["token"], log.getvalue())

    def test_openvpn_renew_only_changes_one_identity(self):
        args = onevpn.parser().parse_args(["renew"])
        renewed = {**self.cred["ovpn"], "client.crt": "reissued\n"}
        old_token = self.cred["token"]
        with contextlib.redirect_stdout(io.StringIO()), \
             patch.object(onevpn, "read_state", return_value=(self.cfg, self.cred)), \
             patch.object(certs, "obtain", return_value=("test-crt", "test-host-key")), \
             patch.object(certs, "ovpn_due", return_value=True), \
             patch.object(profiles, "ovpn_identity", return_value=renewed), \
             patch.object(onevpn, "activate") as activate:
            onevpn.execute(args)
        _, updated, files = activate.call_args.args
        self.assertEqual(old_token, updated["token"])
        self.assertNotEqual(self.files["client.ovpn"], files["client.ovpn"])
        self.assertEqual(self.files["wg.conf"], files["wg.conf"])
        self.assertEqual(self.files["compat.yaml"], files["compat.yaml"])
        self.assertIn("reissued", files["clash.yaml"])

    def test_x509_expiry_with_real_certificates(self):
        openssl = os.getenv("OPENSSL") or shutil.which("openssl")
        if not openssl:
            self.skipTest("OpenSSL unavailable")
        with tempfile.TemporaryDirectory() as tmp:
            identity = profiles.ovpn_identity("vpn.example.com", openssl)
            self.assertFalse(certs.ovpn_due(identity, openssl))
            subprocess.run([openssl, "req", "-new", "-x509", "-newkey", "ec", "-pkeyopt",
                            "ec_paramgen_curve:prime256v1", "-nodes", "-days", "1", "-subj",
                            "/CN=near-expiry", "-keyout", "key.pem", "-out", "cert.pem"],
                           check=True, capture_output=True, cwd=tmp)
            identity["client.crt"] = (Path(tmp) / "cert.pem").read_text(encoding="ascii")
            # Avoid the exact 86400-second boundary. OpenSSL 4 treats equality
            # as still valid, while older versions can report due immediately.
            time.sleep(1.1)
            self.assertTrue(certs.ovpn_due(identity, openssl))
            identity["client.crt"] = "invalid"
            with self.assertRaises(subprocess.CalledProcessError):
                certs.ovpn_due(identity, openssl)

    def test_bundle(self):
        text = build.bundle()
        self.assertNotIn("# BUNDLE_MODULES", text)
        self.assertNotIn("\r", text)
        for name in onevpn.MODULES:
            self.assertIn((onevpn.SOURCE / name).read_text(encoding="utf-8").strip(), text)


if __name__ == "__main__":
    unittest.main()
