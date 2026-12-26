"""Regression coverage for IP identities, upgrades and background checks."""
import base64
import copy
import json
from pathlib import Path
import re
import sys
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs, unquote, urlsplit

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import onevpn
import profiles as p
from test_onevpn import config, example_keys


class SaferDefaults(unittest.TestCase):
    old_nodes = ("reality", "hy2", "trojan", "anytls", "tuic", "snell", "ss")

    def credentials(self, cfg):
        with patch.object(p, "keypair", side_effect=example_keys):
            cred = p.credentials(cfg["host"], None, nodes=cfg["nodes"])
            cred["devices"] = {"phone": p.new_device(3)}
            return p.credentials(cfg["host"], None, nodes=cfg["nodes"], existing=cred)

    def upgrade(self, old, *opts):
        args = onevpn.parser().parse_args(["install", "--plan", *opts])
        return onevpn.check_params(args, old)

    def check_groups(self, docs, keys):
        for file in ("clash.yaml", "mihomo-bdp.yaml", "compat.yaml", "shadowrocket.yaml"):
            if file not in docs:
                continue
            doc = yaml.safe_load(docs[file])
            manual, *automatic = doc["proxy-groups"]
            names = [n["name"] for n in doc["proxies"]]
            self.assertEqual(manual["type"], "select")
            self.assertEqual(manual["proxies"], [g["name"] for g in automatic] + names + ["DIRECT"])
            expected = {name for name in names if any(name.endswith(p.NODES[k][2]) for k in keys)}
            self.assertEqual([g["type"] for g in automatic], ["fallback", "url-test"] if expected else [])
            for group in automatic:
                self.assertTrue(group["lazy"])
                self.assertEqual(set(group["proxies"]), expected)
                self.assertEqual(len(expected), len(group["proxies"]))
            self.assertIn("RULE-SET,onevpn-ads,REJECT", doc["rules"])
        legacy = docs["shadowrocket.conf"]
        pattern = re.search(r"policy-regex-filter=([^,\n]+)", legacy)[1]
        # The legacy share format supports fewer protocols than the YAML export.
        links = base64.b64decode(docs.get("shadowrocket.txt", "")).decode().splitlines()
        names = [unquote(urlsplit(link).fragment) for link in links]
        matched = {name for name in names if re.match(pattern, name)}
        expected = {name for name in names if any(name.endswith(p.NODES[k][2]) for k in keys)}
        self.assertEqual(matched, expected or set(names))
        self.assertEqual("OneVPN = url-test," in legacy, bool(expected))

    def test_ip_and_domain_handshake_consistent_across_exports(self):
        for host in ("8.8.8.8", "vpn.example.org"):
            cfg = config("--host", host)
            cred = self.credentials(cfg)
            docs = p.render(cfg, cred, "cert", "key")
            server = json.loads(docs["server.json"])
            inbound = next(n for n in server["inbounds"] if n["tag"] == "reality")
            self.assertEqual(inbound["tls"].get("server_name", ""), "" if p.is_ip(host) else host)
            self.assertEqual(inbound["tls"]["reality"]["handshake"]["server"], "127.0.0.1")
            self.assertNotIn("onevpn.invalid", str(docs))
            for file in ("proxies.yaml", "clash.yaml", "compat.yaml", "shadowrocket.yaml", "mihomo-bdp.yaml"):
                proxies = yaml.safe_load(docs[file])["proxies"]
                node = next(n for n in proxies if n["type"] == "vless")
                self.assertEqual(node["servername"], host)
                self.assertFalse(any(n.get("skip-cert-verify") for n in proxies))
            uri = base64.b64decode(docs["shadowrocket.txt"]).decode().splitlines()[0]
            self.assertEqual(parse_qs(urlsplit(uri).query)["sni"], [host])

    def test_old_seven_survive_upgrade_without_checking_optional_nodes(self):
        old = config("--only", ",".join(self.old_nodes))
        cred = self.credentials(old)
        before = copy.deepcopy(cred)
        new = self.upgrade(old)
        self.assertEqual(new, old)
        self.assertEqual(p.credentials(new["host"], None, nodes=new["nodes"], existing=cred), before)
        docs = p.render(new, cred, "cert", "key")
        self.check_groups(docs, p.RECOMMENDED)
        self.assertEqual(len(yaml.safe_load(docs["clash.yaml"])["proxies"]), 7)
        self.assertEqual(self.upgrade(old, "--mode", "recommended")["nodes"], list(p.RECOMMENDED))
        self.assertEqual(cred, before)

    def test_no_hidden_fallback_and_no_automatic_groups_when_disabled(self):
        for cfg in (config("--health-check", "off"), config("--only", "snell,ss")):
            cred = self.credentials(cfg)
            docs = p.render(cfg, cred, "cert", "key")
            self.check_groups(docs, ())
            self.assertIn("手动选择", p.import_route(cfg, cred["token"])["handle"][0]["body"])
            self.assertNotIn("generate_204", docs["shadowrocket.conf"])

    def test_explicit_checks_are_scoped_to_each_subscription(self):
        cfg = config("--only", ",".join(self.old_nodes), "--health-check", "ss, anytls")
        cred = self.credentials(cfg)
        server, clients = p.server_and_clients(cfg, cred, "cert", "key")
        self.check_groups(p.render(cfg, cred, "cert", "key"), ("ss", "anytls"))
        _, _, phone = next(p.device_profiles(cfg, cred, "cert", "key", server, clients))
        self.check_groups(phone, ("anytls",))
        self.assertEqual(self.upgrade(cfg)["health_check"], "ss,anytls")
        self.assertNotIn("health_check", self.upgrade(cfg, "--health-check", "default"))
        only = self.upgrade(cfg, "--mode", "lite")
        self.check_groups(p.render(only, cred, "cert", "key"), ())

    def test_explicit_opt_in_and_invalid_scopes(self):
        cfg = config("--only", ",".join(self.old_nodes), "--health-check", "all")
        self.check_groups(p.render(cfg, self.credentials(cfg), "cert", "key"), self.old_nodes)
        for bad in ("", " , ", "all,hy2", "snell", "ss", "hy2,", "tuic,tuic", "unknown"):
            with self.subTest(bad=bad), self.assertRaisesRegex(ValueError, "health-check"):
                config("--health-check", bad)
        with self.assertRaisesRegex(ValueError, "HTTPS CONNECT"):
            config("--only", "hy2,https", "--health-check", "https")
        self.assertEqual(p.checked_nodes(["https", "hy2"], "all"), ["hy2"])
        self.assertEqual(p.checked_nodes(["https"], "all"), ["https"])
