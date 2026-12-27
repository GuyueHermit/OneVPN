"""Regression tests for the v2.2.0 install and network policies."""
import contextlib
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import exposure
import onevpn
import profiles as p
import services as svc
from test_onevpn import config, example_keys


class Defaults(unittest.TestCase):
    def test_recommended_and_manual(self):
        cfg = config()
        self.assertEqual(cfg, config("--mode", "recommended"))
        self.assertEqual(cfg["nodes"], ["reality", "hy2", "trojan", "anytls", "tuic"])
        self.assertNotIn("hy2_hop", cfg)
        with patch.object(sys.stdin, "isatty", return_value=True), patch("builtins.input", return_value=""), \
                contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(onevpn.select_nodes(onevpn.parser().parse_args(["install"]), None), p.protocols(cfg))
        self.assertEqual(len(config("--mode", "full")["nodes"]), 12)
        self.assertEqual(config("--mode", "lite")["nodes"], ["reality", "hy2"])
        with self.assertRaises(ValueError):
            config("--mode", "recommended", "--only", "hy2")

    def test_policy_order_and_hopping(self):
        cfg = config("--hy2-hop", "24500-24504")
        cfg["nodes"].reverse()
        with patch.object(p, "keypair", side_effect=example_keys):
            cred = p.credentials(cfg["host"], "sb", nodes=cfg["nodes"])
        files = p.render(cfg, cred, "cert", "key")
        for path in ("clash.yaml", "mihomo-bdp.yaml", "compat.yaml", "shadowrocket.yaml"):
            doc = yaml.safe_load(files[path])
            mode, stable, speed = doc["proxy-groups"]
            self.assertEqual(mode["proxies"][:2], [stable["name"], speed["name"]])
            self.assertEqual([stable["type"], speed["type"]], ["fallback", "url-test"])
            self.assertEqual(stable["proxies"], sorted(stable["proxies"], key=lambda n:
                             next(i for i, k in enumerate(p.RECOMMENDED) if n.endswith(p.NODES[k][2]))))
            self.assertNotIn("DIRECT", stable["proxies"] + speed["proxies"])
            self.assertIn("DIRECT", mode["proxies"])
            hy = next(n for n in doc["proxies"] if n["type"] == "hysteria2")
            self.assertEqual(hy["port"], 443)
            if path in ("clash.yaml", "mihomo-bdp.yaml"):
                self.assertEqual((hy["ports"], hy["hop-interval"]), ("443,24500-24504", 30))
            else:
                self.assertNotIn("ports", hy)
        self.assertNotIn("24500", files["server.json"])

    def test_range_validation(self):
        for bad in ("0-10", "2048", "-1-4", "1-65536", "2010-2009", "2000-2000", "1234-1298",
                    "2340-2341;other", "2340-2341\n"):
            with self.assertRaises(ValueError):
                config("--hy2-hop=" + bad)
        with self.assertRaises(ValueError):
            config("--only", "ss", "--hy2-hop", "2000-2010")
        old = config("--hy2-hop", "23000-23063")
        args = onevpn.parser().parse_args
        self.assertEqual(onevpn.check_params(args(["install", "--plan"]), old)["hy2_hop"], [23000, 23063])
        for opt in (["--no-hy2-hop"], ["--only", "ss"]):
            self.assertNotIn("hy2_hop", onevpn.check_params(args(["install", "--plan", *opt]), old))

    def test_random_port_filters_and_stability(self):
        cfg = config("--only", "reality,hy2,trojan,anytls,tuic,snell,ss",
                     "--port", "snell=17001", "--hy2-hop", "23000-23003")
        with patch.object(svc, "proc_ports", return_value={("udp", 17002): {"foreign"}}), \
                patch.object(svc, "port_order", return_value=[17001, 17002, 23000, 17003, 17004, *range(18100, 18112)]), \
                patch.object(svc, "ephemeral", return_value=range(17003, 17004)), \
                patch.object(svc, "reserved_ports", return_value={17004}), \
                patch.object(svc, "service_sockets", return_value=set()), \
                patch.object(svc, "bindable", return_value=True), contextlib.redirect_stdout(io.StringIO()):
            svc.preflight(cfg, None, {"snell"})
            self.assertEqual([cfg["ports"][k] for k in ("web","hy2","snell")], [443,18101,17001])
            active = {cfg["ports"][k] for k in cfg["nodes"] if k != "snell"}
            self.assertEqual(active, set(range(18100, 18106)))
            saved = dict(cfg["ports"])
            svc.preflight(cfg, cfg)
            self.assertEqual(saved, cfg["ports"])
            with patch.object(svc, "reserved_ports", return_value={23001}), self.assertRaises(RuntimeError):
                svc.preflight(cfg, cfg)

    def test_device_peers_and_secrets(self):
        cfg = config("--only", "reality,hy2,wg,ss,snell,tuic,https")
        with patch.object(p, "keypair", side_effect=example_keys):
            cred = p.credentials(cfg["host"], "sb", nodes=cfg["nodes"])
            cred["devices"] = {"phone": p.new_device(3), "pc": p.new_device(4)}
            p.credentials(cfg["host"], "sb", nodes=cfg["nodes"], existing=cred)
        files = p.render(cfg, cred, "cert", "key")
        server = json.loads(files["server.json"])
        self.assertEqual(len(server["inbounds"]), 6)
        peers = server["endpoints"][0]["peers"]
        self.assertEqual([v["allowed_ips"][0] for v in peers], ["10.72.0.2/32","10.72.0.3/32","10.72.0.4/32"])
        for item in cred["devices"].values():
            self.assertNotIn(item["pw"]["hy2"], files["clash.yaml"])
            self.assertNotIn("wg_server", item)
            self.assertNotIn("reality", item)
            self.assertIn(item["token"], files["web.json"])
            self.assertNotIn("snell", item["pw"])
        unique = {item["token"] for item in cred["devices"].values()} | {cred["token"]}
        self.assertEqual(len(unique), 3)

    def test_explicit_override_can_reuse_a_template_port(self):
        cfg = config("--mode", "full", "--port", "web=8388", "--port", "hy2=8443")
        with patch.object(svc, "proc_ports", return_value={}), patch.object(svc, "bindable", return_value=True), \
                contextlib.redirect_stdout(io.StringIO()):
            svc.preflight(cfg, None, {"web", "hy2"})
        ports = cfg["ports"]
        self.assertEqual((ports["web"], ports["hy2"]), (8388, 8443))
        self.assertNotEqual(ports["ss"], 8388)
        self.assertNotEqual(ports["tuic"], 8443)

    def test_saved_port_never_silently_moved_for_hopping(self):
        cfg = config("--only", "hy2,reality,snell,ss", "--hy2-hop", "13440-13445")
        with patch.object(svc, "proc_ports", return_value={}), patch.object(svc, "bindable", return_value=True), \
                patch.object(svc, "service_sockets", return_value=set()), self.assertRaises(RuntimeError):
            svc.preflight(cfg, cfg)

    def test_boot_seed_repeats_in_same_boot(self):
        with patch.object(Path, "read_text", return_value="boot-1"):
            a = svc.port_order()
            self.assertEqual(a, svc.port_order())
        with patch.object(Path, "read_text", return_value="boot-2"):
            self.assertNotEqual(a, svc.port_order())
        self.assertEqual(sorted(a), list(range(10000, 30000)))


class Rules(unittest.TestCase):
    tag = "OneVPN-1234567890abcdef"
    hop = dict(tag=tag, port=443, range=[21300, 21306])

    def test_no_opt_in_no_privilege_needed(self):
        with tempfile.TemporaryDirectory() as root, patch.object(exposure, "LIVE", Path(root)), \
                patch.object(exposure, "run") as cmd:
            self.assertFalse(exposure.plan(config(), [], False))
            exposure.transition({}, {})
            exposure.verify()
            cmd.assert_not_called()

    def test_changed_table_protected(self):
        with patch.object(exposure, "nft_present", return_value=True), \
                patch.object(exposure, "run", return_value="other") as cmd, self.assertRaises(RuntimeError):
            exposure.redirect(self.hop, None)
        self.assertEqual(cmd.call_count, 1)
        self.assertIn("list", cmd.call_args.args)

    def test_modified_ufw_retained(self):
        before = {"10434/udp": self.tag}
        for line in ("ufw allow 10434/udp", "ufw allow 10434/udp comment 'custom'", "ufw deny 10434/udp"):
            with patch.object(exposure, "ufw_state", return_value=[line]), patch.object(exposure, "run") as cmd:
                exposure.allow_diff(before, {})
                cmd.assert_not_called()

    def test_existing_external_allow_is_not_adopted(self):
        with tempfile.TemporaryDirectory() as root, patch.object(exposure,"LIVE",Path(root)), \
                patch.object(exposure, "ufw_state", return_value=["ufw allow 443/tcp comment 'OneVPN'"]):
            ports = [("tcp",443),("udp",443)]
            docs = exposure.plan(config(), ports, True)
            self.assertEqual(list(json.loads(docs["ufw.json"])), ["443/udp"])
            self.assertEqual(exposure.plan(config(), ports, True, preview=True), {})
            self.assertFalse(list(Path(root).iterdir()))
