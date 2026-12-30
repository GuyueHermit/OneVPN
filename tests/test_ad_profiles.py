"""Offline checks for the default filtered subscriptions and per-device isolation."""
import copy
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import profiles as p
from test_onevpn import config, example_keys


REJECT = "RULE-SET,onevpn-ads,REJECT"


class AdProfiles(unittest.TestCase):
    def setUp(self):
        # Keep two shared-secret protocols in the parent to exercise device filtering.
        self.cfg = config("--only", "reality,hy2,trojan,anytls,tuic,snell,ss", "--hy2-hop", "24500-24507")
        with patch.object(p, "keypair", side_effect=example_keys):
            self.cred = p.credentials(self.cfg["host"], None, nodes=self.cfg["nodes"])
        self.server, self.proxies = p.server_and_clients(self.cfg, self.cred, "crt", "key")

    def test_one_filtered_policy_for_all_full_profiles(self):
        before = copy.deepcopy(self.proxies)
        for family in ("dual", "ipv4", "ipv6"):
            docs = p.subscriptions(self.proxies, family, self.cfg["hy2_hop"])
            self.assertEqual(set(docs), {"clash.yaml"})
            with self.subTest(family=family):
                cfg = yaml.safe_load(docs["clash.yaml"])
                self.assertEqual(cfg["rules"].count(REJECT), 1)
                ad = cfg["rule-providers"]["onevpn-ads"]
                fmt = "mrs"
                self.assertEqual(ad["format"], fmt)
                self.assertEqual(ad["url"], f"{p.GEO_BASE}/geosite/category-ads.{fmt}")
                self.assertEqual(ad["path"], f"./ruleset/onevpn-ads.{fmt}")
                self.assertEqual((ad["type"], ad["behavior"], ad["proxy"], ad["interval"]),
                                 ("http", "domain", "OneVPN", 86400))
                self.assertEqual(cfg["dns"], p.split_dns(family=family))
                hy = next(n for n in cfg["proxies"] if n["type"] == "hysteria2")
                self.assertEqual(hy["ports"], f"{hy['port']},24500-24507")
        self.assertEqual(before, self.proxies)

    def test_ad_rule_follows_exceptions_and_precedes_general_direct_rules(self):
        docs = p.subscriptions(self.proxies)
        rules = yaml.safe_load(docs["clash.yaml"])["rules"]
        i = rules.index(REJECT)
        exceptions = rules[:i]
        self.assertIn("IP-CIDR,192.168.0.0/16,DIRECT,no-resolve", exceptions)
        self.assertIn("RULE-SET,onevpn-domestic,DIRECT", exceptions)
        self.assertIn("RULE-SET,onevpn-steam-download,DIRECT", exceptions)
        self.assertIn("RULE-SET,onevpn-steam,OneVPN", exceptions)
        self.assertIn("DOMAIN-SUFFIX,cn,DIRECT", rules[i+1:])
        self.assertIn("RULE-SET,onevpn-geosite-cn,DIRECT", rules[i+1:])
        self.assertEqual(rules[-1], "MATCH,OneVPN")

    def test_device_variants_use_only_that_devices_credentials(self):
        devices = self.cred["devices"] = {"phone": p.new_device(3), "tablet": p.new_device(4)}
        p.credentials(self.cfg["host"], None, nodes=self.cfg["nodes"], existing=self.cred)
        by_token = {token: docs for _, token, docs in
                    p.device_profiles(self.cfg, self.cred, "crt", "key", self.server, self.proxies)}
        self.assertEqual(set(by_token), {item["token"] for item in devices.values()})
        for name, item in devices.items():
            docs = by_token[item["token"]]
            self.assertEqual(set(docs), {"clash.yaml"})
            with self.subTest(device=name):
                filtered = yaml.safe_load(docs["clash.yaml"])
                nodes = filtered["proxies"]
                self.assertIn(REJECT, filtered["rules"])
                self.assertFalse(any(n.endswith("-ads.yaml") for n in docs))
                names = set(self.cfg["nodes"]) & p.DEVICE_NODES
                self.assertEqual({n["name"] for n in nodes}, {p.NODES[k][2] for k in names})
                self.assertFalse({"ss", "snell"} & {n["type"] for n in nodes})
                hy = next(n for n in nodes if n["type"] == "hysteria2")
                self.assertEqual(hy["password"], item["pw"]["hy2"])
                self.assertNotEqual(hy["password"], self.cred["pw"]["hy2"])

    def test_openvpn_only_does_not_duplicate_the_general_profile(self):
        docs = p.subscriptions({"ovpn": {"server": "vpn.example.com", "type": "openvpn",
                                          "name": "OpenVPN", "port": 1194, "udp": True}})
        self.assertIn(REJECT, yaml.safe_load(docs["clash.yaml"])["rules"])
        self.assertFalse(any(name.startswith("shadowrocket") for name in docs))

    def test_shared_web_sections_restore_every_original_document(self):
        docs = p.subscriptions(self.proxies, hop=self.cfg["hy2_hop"])
        common = {}
        yaml_text = docs["clash.yaml"]
        self.assertEqual(p.subscription_body(yaml_text), yaml_text)
        body = p.subscription_body(yaml_text, common)
        self.assertTrue(common)
        for value, name in common.items():
            self.assertNotIn("password:", value)
            body = body.replace("{http.vars." + name + "}", value)
        self.assertEqual(body, yaml_text)
        with self.assertRaises(ValueError):
            p.subscription_body("{http.request.uri}")
