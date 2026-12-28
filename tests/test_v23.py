"""Offline verification of mobile imports, routing and opt-in probes."""
from urllib.parse import unquote
import contextlib
import io
from pathlib import Path
import re
import subprocess
import sys
import unittest
from unittest.mock import patch
import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import onevpn
import performance as perf
import profiles as p
from test_onevpn import config, example_keys


class Mobile(unittest.TestCase):
    def test_import(self):
        for opts in (("--mode", "recommended"), ("--only", "snell")):
            cfg = config(*opts)
            with patch.object(p, "keypair", side_effect=example_keys):
                cred = p.credentials(cfg["host"], None, nodes=cfg["nodes"])
                docs = p.render(cfg, cred, "crt", "key")
            page = p.import_route(cfg, cred["token"])["handle"][0]["body"]
            base = p.subscription_base(cfg, cred["token"])
            sub = re.search(r'clash-verge://install-config\?url=([^"]+)', page)[1]
            self.assertEqual(unquote(sub), base + "clash.yaml")
            for scheme in ("flclash", "clashmeta", "clashmi", "karing"):
                self.assertIn(scheme + "://install-config?url=" + sub + '"', page)
            self.assertIn("shadowrocket://config/add/" + base + "shadowrocket.yaml", page)
            self.assertNotIn("compatibility-mode", docs["shadowrocket.conf"])
            self.assertNotIn("shadowrocket://add/sub", page)
            mobile = yaml.safe_load(docs["shadowrocket.yaml"])
            self.assertEqual(len(mobile["proxies"]), len(cfg["nodes"]))
            pattern = re.search(r"policy-regex-filter=([^,\r\n]+)", docs["shadowrocket.conf"])[1]
            self.assertTrue(all(re.match(pattern, node["name"]) for node in mobile["proxies"]))
            for suffix in p.DOMESTIC_DOMAINS:
                rule = "DOMAIN-SUFFIX," + suffix + ",DIRECT"
                self.assertIn(rule, docs["shadowrocket.conf"].splitlines())
                self.assertIn(rule, mobile["rules"])
                self.assertEqual(mobile["dns"]["nameserver-policy"]["+." + suffix], p.CN_DOH)
            for name in ("clash.yaml", "compat.yaml", "mihomo-bdp.yaml"):
                if name not in docs:
                    continue
                doc = yaml.safe_load(docs[name])
                self.assertNotIn("compatibility-mode", doc)
                self.assertIn("RULE-SET," + p.DOMESTIC + ",DIRECT", doc["rules"])
                self.assertEqual(doc["rule-providers"][p.DOMESTIC]["payload"],
                                 ["+." + s for s in p.DOMESTIC_DOMAINS])
                self.assertEqual(doc["dns"]["nameserver-policy"]["rule-set:" + p.DOMESTIC], p.CN_DOH)


class Speed(unittest.TestCase):
    def setUp(self):
        ctx = contextlib.redirect_stdout(io.StringIO())
        self.out = ctx.__enter__()
        self.addCleanup(ctx.__exit__, None, None, None)

    def test_opt_in(self):
        for flags in ([], ["--speed"]):
            args = onevpn.parser().parse_args(["diagnose", *flags])
            with patch.object(onevpn, "read_state", return_value=({"egress": "ipv6"}, {})), \
                 patch.object(onevpn.kernel, "read_state", return_value={}), patch.object(perf, "notice"), \
                 patch.object(perf, "diagnose"), patch.object(perf, "speed") as speed:
                onevpn.inspect_performance(args)
                self.assertEqual(speed.call_count, len(flags))
                if flags:
                    speed.assert_called_once_with("ipv6")

    @patch.object(perf.subprocess, "run")
    def test_measure(self, run):
        run.side_effect = [subprocess.CompletedProcess([], 0, data) for data in
                           (b"204 0 .1 .1", b"302 0 .1 .1", b"200 68 .3 .4", b"200 1048576 .2 1")]
        perf.speed("ipv4")
        for call in run.call_args_list:
            args = call.args[0]
            self.assertIn("-4", args)
            self.assertIn("*", args)
            self.assertIn("--max-filesize", args)
            self.assertNotIn("-L", args)
        for msg in ("2/3", "200 ms", "8.39 Mbps"):
            self.assertIn(msg, self.out.getvalue())

    @patch.object(perf.subprocess, "run")
    def test_local_and_failures(self, run):
        run.side_effect = [subprocess.TimeoutExpired("curl", 15), OSError(),
                           subprocess.CompletedProcess([], 28), subprocess.CompletedProcess([], 0, b"200 20 .1 1")]
        with self.assertRaises(RuntimeError):
            perf.speed(port=7897)
        self.assertIn("http://127.0.0.1:7897", run.call_args.args[0])
        self.assertNotIn("Mbps", self.out.getvalue())
        with self.assertRaises(ValueError):
            perf.speed(None)
        self.assertEqual(run.call_count, 4)
