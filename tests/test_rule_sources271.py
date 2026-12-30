"""Only OneVPN serves the client's rule downloads. Offline fixtures only."""
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import sys
import unittest
from unittest.mock import patch
import urllib.parse

import yaml
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import downloads as d
import portal
import profiles as p
from test_v255 import Local

MRS = b"\x28\xb5\x2f\xfd" + b"M" * 1200
LINES = b"+.test.example\nexact.example\n" * 60
AS_TEXT = b"DOMAIN-SUFFIX,test.example\nDOMAIN,exact.example\n" * 60


class RuleProfiles(Local):
    def test_rule_urls_are_same_origin_but_not_subscription_credentials(self):
        self.cfg["ports"]["web"] = 11551
        master, phone = self.both()
        user = self.cred["token"]
        mobile = self.cred["devices"]["phone"]["token"]
        routes = json.loads(master["web.json"])["apps"]["http"]["servers"]["subscription"]["routes"]
        self.assertNotEqual(portal.rules_path(user), portal.rules_path(mobile))
        self.assertEqual(len(d.RULES), 4)
        for token, other, item in ((user, mobile, master), (mobile, user, phone)):
            raw = item["clash.yaml"]
            self.assertNotIn(user, raw)
            self.assertNotIn(mobile, raw)
            self.assertNotIn(portal.rules_path(other), raw)
            self.assertNotIn("githubusercontent.com/", raw)
            providers = yaml.safe_load(raw)["rule-providers"]
            for name in d.RULES:
                row = providers[name]
                self.assertEqual(row["url"], "https://vpn.example.com:11551" + portal.rules_path(token) + name)
                self.assertEqual((row["format"], row["proxy"], row["interval"]), ("mrs", "DIRECT", 86400))
                self.assertEqual(row["path"], "./ruleset/" + name + ".mrs")
                path = urllib.parse.urlsplit(row["url"]).path
                matches = [r for r in routes if path in r.get("match", [{}])[0].get("path", [])]
                self.assertEqual(len(matches), 1)
                route, = matches
                self.assertEqual(route["match"][0]["method"], ["GET", "HEAD"])
                encoding, rewrite, relay = route["handle"]
                self.assertIn("gzip", encoding["encodings"])
                self.assertEqual(rewrite["uri"], "/{http.request.uri.path.file}?")
                self.assertEqual(relay["upstreams"], [{"dial": "unix//run/onevpn-download.sock"}])
                self.assertTrue({"Authorization", "Referer", "Cookie"}.issubset(relay["headers"]["request"]["delete"]))
        self.cfg["ads"] = False
        for docs in self.both():
            self.assertNotIn(p.AD_RULESET, docs["clash.yaml"])
            for t in (user, mobile):
                self.assertNotIn(portal.rules_path(t) + p.AD_RULESET, docs.get("web.json", ""))

    def test_rule_access_follows_device_revocation_and_rotation(self):
        master, phone = self.both()
        old = portal.rules_path(self.cred["devices"]["phone"]["token"])
        self.assertIn(old, phone["clash.yaml"])
        self.cred["devices"].clear()
        current = self.files()
        self.assertNotIn(old, current["web.json"])
        self.assertEqual(current["clash.yaml"], master["clash.yaml"])
        previous = portal.rules_path(self.cred["token"])
        self.cred["token"] = "rotated_" + os.urandom(16).hex()
        self.assertNotIn(previous, self.files()["web.json"])
        self.assertNotEqual(self.files()["clash.yaml"], current["clash.yaml"])


class RuleSources(unittest.TestCase):
    def setUp(self):
        for name in ("RULE_CACHE", "RULE_RETRY"):
            ref = patch.object(d, name, {})
            ref.start()
            self.addCleanup(ref.stop)

    def test_text_is_only_cidr_or_domain_data(self):
        self.assertEqual(d.encode_rules("geosite/cn", LINES, True), AS_TEXT)
        nets = b"192.0.2.0/24\r\n2001:db8::/32\n" * 50
        text = b"IP-CIDR,192.0.2.0/24\nIP-CIDR,2001:db8::/32\n" * 50
        self.assertEqual(d.encode_rules("geoip/cn", nets, True), text)
        for bad in (b"DOMAIN,x", b"#!/bin/bash", b"evil,REJECT", b"#", b".example", b"<html>",
                    b"+.+.test", b"a..b", b"a"*64, b"unknown\rRULE-SET", b"bad\x00name", b"{vars.x}"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                d.encode_rules("geosite/gfw", LINES + bad, True)
        for bad in (b"10.0.0.1", b"10.0.0.1/8", b"0::0/129", b"fe80::%x/64", b"1.1.1.1/32,REJECT"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                d.encode_rules("geoip/cn", nets + bad, True)
        for bad in (b"", b"\x28\xb5\x2f\xfd", b"<html>"*300):
            with self.assertRaises(ValueError):
                d.encode_rules("geosite/cn", bad, False)

    def test_same_flight_separate_representations(self):
        with patch.object(d, "fetch_rules", side_effect=lambda source, plain: LINES if plain else MRS) as fetch:
            def get(plain):
                content, etag = d.rule_response(p.CN_SITE, plain)
                self.assertEqual(content, AS_TEXT if plain else MRS)
                self.assertEqual(etag, '"' + hashlib.sha256(content).hexdigest() + '"')
            with ThreadPoolExecutor(6) as pool:
                list(pool.map(get, [True, False] * 12))
            self.assertEqual(fetch.call_count, 2)

    def test_error_retry_and_warm_fallback(self):
        with patch.object(d.time, "monotonic", return_value=10000) as now, patch.object(
                d, "fetch_rules", side_effect=[OSError(), MRS, b"<html>", OSError()]) as fetch:
            for _ in range(3):
                with self.assertRaises(OSError):
                    d.rule_response(p.WEB, False)
            self.assertEqual(fetch.call_count, 1)
            now.return_value += d.NEGATIVE
            first = d.rule_response(p.WEB, False)
            now.return_value += 3601
            self.assertEqual(first, d.rule_response(p.WEB, False))
            self.assertEqual(first, d.rule_response(p.WEB, False))
            self.assertEqual(fetch.call_count, 3)
            now.return_value += 86400
            with self.assertRaises(OSError):
                d.rule_response(p.WEB, False)
            with self.assertRaises(KeyError):
                d.rule_response("https://127.0.0.1/private", False)
            self.assertEqual(fetch.call_count, 4)

    def test_origin_urls_and_bounds(self):
        import io

        class Source(io.BytesIO):
            status = 200
            length = None

            def getheader(self, name, default):
                assert name == "Content-Encoding"
                return default

        def supplied(body, length=None, status=200):
            response = Source(body)
            response.status = status
            response.length = length
            return response

        with patch.object(d.http.client, "HTTPSConnection") as tls:
            conn = tls.return_value
            conn.getresponse.side_effect = [
                supplied(b"", status=302), supplied(b"", status=429), supplied(b"M", 2),
                supplied(b"", 3 << 20), supplied(b"M" * (2 << 20) + b"M"), supplied(MRS, len(MRS)),
                supplied(LINES)]
            with self.assertRaises(ValueError):
                d.fetch_rules("../geosite/cn?arbitrary=true", False)
            tls.assert_not_called()
            for _ in range(5):
                with self.assertRaises(ValueError):
                    d.fetch_rules("geosite/cn", False)
            self.assertEqual(d.fetch_rules("geosite/cn", False), MRS)
            tls.assert_called_with("raw.githubusercontent.com", timeout=8)
            conn.request.assert_called_with("GET", "/MetaCubeX/meta-rules-dat/meta/geo/geosite/cn.mrs",
                                            headers={"User-Agent": "OneVPN-rules"})
            self.assertEqual(d.fetch_rules("geosite/cn", True), LINES)
            conn.request.assert_called_with("GET", "/MetaCubeX/meta-rules-dat/meta/geo/geosite/cn.list",
                                            headers={"User-Agent": "OneVPN-rules"})
            self.assertEqual(conn.close.call_count, 7)

    def test_total_read_time_is_bounded(self):
        with patch.object(d.http.client, "HTTPSConnection") as tls, patch.object(
                d.time, "monotonic", side_effect=[100, 113, 116]):
            conn = tls.return_value
            reply = conn.getresponse.return_value.__enter__.return_value
            reply.status, reply.length = 200, None
            reply.getheader.return_value = "identity"
            reply.read1.return_value = b"a"
            with self.assertRaises(TimeoutError):
                d.fetch_rules("geosite/gfw", False)
            conn.sock.settimeout.assert_called_with(2)
            reply.read1.assert_called_once()
