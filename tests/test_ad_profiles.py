"""Offline checks for the optional filtered subscriptions and per-device isolation."""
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
CLIENTS = ("clash", "shadowrocket")


class AdProfiles(unittest.TestCase):
    def setUp(self):
        self.cfg = config("--hy2-hop", "24500-24507")
        with patch.object(p, "keypair", side_effect=example_keys):
            self.cred = p.credentials(self.cfg["host"], None, nodes=self.cfg["nodes"])
        self.server, self.proxies = p.server_and_clients(self.cfg, self.cred, "crt", "key")

    def test_only_filtered_variants_add_a_rule_and_a_provider(self):
        before = copy.deepcopy(self.proxies)
        for family in ("dual", "ipv4", "ipv6"):
            docs = p.subscriptions(self.proxies, family, self.cfg["hy2_hop"])
            for name, text in docs.items():
                if not name.endswith("-ads.yaml"):
                    self.assertNotIn("onevpn-ads", text, name)
            for client in CLIENTS:
                with self.subTest(client=client, family=family):
                    plain = yaml.safe_load(docs[client + ".yaml"])
                    filtered = yaml.safe_load(docs[client + "-ads.yaml"])
                    self.assertEqual(filtered["rules"].count(REJECT), 1)
                    filtered["rules"].remove(REJECT)
                    ad = filtered["rule-providers"].pop("onevpn-ads")
                    self.assertEqual(filtered, plain)
                    self.assertEqual(ad["type"], "http")
                    self.assertEqual(ad["behavior"], "domain")
                    self.assertTrue(ad["url"].startswith("https://"))
                    self.assertEqual(ad["interval"], 86400)
                    self.assertEqual(ad["proxy"], "OneVPN")
                    self.assertNotIn(ad["path"], [r.get("path") for r in plain["rule-providers"].values()])
                    self.assertEqual(ad["format"], "yaml" if client == "shadowrocket" else "mrs")
                    hy = next(n for n in filtered["proxies"] if n["type"] == "hysteria2")
                    if client == "clash":
                        self.assertEqual(hy["ports"], f"{hy['port']},24500-24507")
                    else:
                        self.assertNotIn("ports", hy)
        self.assertEqual(before, self.proxies)

    def test_ad_rule_follows_exceptions_and_precedes_general_direct_rules(self):
        docs = p.subscriptions(self.proxies)
        for client in CLIENTS:
            with self.subTest(client=client):
                rules = yaml.safe_load(docs[client + "-ads.yaml"])["rules"]
                i = rules.index(REJECT)
                exceptions = rules[:i]
                self.assertIn("IP-CIDR,192.168.0.0/16,DIRECT,no-resolve", exceptions)
                if client == "clash":
                    self.assertIn("RULE-SET,onevpn-domestic,DIRECT", exceptions)
                    self.assertIn("RULE-SET,onevpn-steam-download,DIRECT", exceptions)
                    self.assertIn("RULE-SET,onevpn-steam,OneVPN", exceptions)
                else:
                    for domain in ("weixin.com", "tenpay.com", "alipay.com", "steamcontent.com"):
                        self.assertIn(f"DOMAIN-SUFFIX,{domain},DIRECT", exceptions)
                    self.assertIn("DOMAIN-SUFFIX,steampowered.com,OneVPN", exceptions)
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
            for client in CLIENTS:
                with self.subTest(device=name, client=client):
                    filtered = yaml.safe_load(docs[client + "-ads.yaml"])
                    nodes = filtered["proxies"]
                    self.assertIn(REJECT, filtered["rules"])
                    self.assertEqual(nodes, yaml.safe_load(docs[client + ".yaml"])["proxies"])
                    self.assertEqual(len(nodes), 5)
                    hy = next(n for n in nodes if n["type"] == "hysteria2")
                    self.assertEqual(hy["password"], item["pw"]["hy2"])
                    self.assertNotEqual(hy["password"], self.cred["pw"]["hy2"])

    def test_openvpn_only_does_not_offer_shadowrocket(self):
        docs = p.subscriptions({"ovpn": {"server": "vpn.example.com", "type": "openvpn",
                                          "name": "OpenVPN", "port": 1194, "udp": True}})
        self.assertIn(REJECT, yaml.safe_load(docs["clash-ads.yaml"])["rules"])
        self.assertFalse(any(name.startswith("shadowrocket") for name in docs))

    def test_shared_web_sections_restore_every_original_document(self):
        docs = p.subscriptions(self.proxies, hop=self.cfg["hy2_hop"])
        variables, bodies = p.subscription_bodies(docs)
        self.assertTrue(variables)
        self.assertEqual(set(bodies), set(docs))
        for filename, body in bodies.items():
            for name, value in variables.items():
                body = body.replace("{http.vars." + name + "}", value)
            self.assertEqual(body, docs[filename], filename)
        with self.assertRaises(ValueError):
            p.subscription_bodies({"clash-ads.yaml": "{http.request.uri}"})
