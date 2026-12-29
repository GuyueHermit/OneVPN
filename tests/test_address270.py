"""O01. Both account levels and every complete YAML subscription."""
import copy
import json
import yaml
from test_v255 import Local, args
import onevpn as app
import profiles as p


class AddressPolicy(Local):
    def test_nine_combinations(self):
        saved = copy.deepcopy(self.cred)
        for family in p.EGRESS:
            self.cfg["egress"] = family
            before = self.files()
            for client in ("auto", "ipv4", "dual"):
                with self.subTest(egress=family, client=client):
                    self.policy("--client-ipv6", client)
                    main, device = self.both()
                    self.assertEqual(main["server.json"], before["server.json"])
                    self.assertEqual(main["proxies.yaml"], before["proxies.yaml"])
                    self.assertEqual(main["shadowrocket.txt"], before["shadowrocket.txt"])
                    self.assertEqual(json.loads(main["server.json"])["dns"], p.server_dns(family))
                    for docs in (main, device):
                        for name in ("clash.yaml", "mihomo-bdp.yaml", "compat.yaml", "shadowrocket.yaml"):
                            cfg = yaml.safe_load(docs[name])
                            self.assertEqual(cfg["ipv6"], client != "ipv4")
                            dns = cfg["dns"]
                            self.assertEqual(dns["ipv6"], cfg["ipv6"])
                            self.assertEqual(dns["default-nameserver"], ["system"])
                            self.assertEqual(dns["proxy-server-nameserver"], p.CN_DOH)
                            self.assertEqual(dns["nameserver"], [p.doh(ip)+"#OneVPN" for ip in p.resolvers(family)])
                            self.assertEqual(dns["nameserver-policy"]["+.lan"], ["system"])
                            self.assertEqual(dns.get("fake-ip-range6"), p.FAKE6 if client == "dual" else None)
                            self.assertEqual(cfg["rules"][-1], "MATCH,OneVPN")
                            for group in cfg["proxy-groups"][1:]:
                                self.assertNotIn("DIRECT", group["proxies"])
        self.assertEqual(self.cred, saved)

    def test_upgrade_preserves_prior_behavior_until_explicit_migration(self):
        self.assertEqual(self.cfg["client_ipv6"], "auto")
        for family in p.EGRESS:
            self.cfg["egress"] = family
            self.cfg.pop("client_ipv6", None)
            saved = self.files()
            old = app.check_params(args("install", "--plan"), self.cfg)
            self.assertEqual(old, self.cfg)
            cfg = yaml.safe_load(saved["clash.yaml"])
            self.assertEqual(cfg["dns"], p.split_dns(family=family))
            self.assertEqual(cfg["ipv6"], family != "ipv4")
            self.policy("--client-ipv6", "dual")
            self.assertTrue(yaml.safe_load(self.files()["clash.yaml"])["ipv6"])
            self.policy("--client-ipv6", "legacy")
            self.assertEqual(self.files(), saved)

    def test_preview_query_and_apply_are_subscription_only(self):
        self.cfg["egress"] = "ipv4"
        for name, value in self.files().items():
            (self.live / name).write_bytes(value.encode())
        before = copy.deepcopy((self.cfg, self.cred))
        self.mock(app.svc, "active", return_value=True)
        self.mock(app.svc, "running_matches", return_value=True)
        self.mock(app, "show_capacity")
        activate = self.mock(app, "activate")
        app.subscription(args("subscription"), self.cfg, self.cred)
        app.subscription(args("subscription", "--plan", "--client-ipv6", "dual"), self.cfg, self.cred)
        self.assertEqual((self.cfg, self.cred), before)
        activate.assert_not_called()
        app.subscription(args("subscription", "--client-ipv6", "dual"), self.cfg, self.cred)
        config, account, files = activate.call_args.args
        self.assertEqual(config["egress"], "ipv4")
        self.assertEqual(config["client_ipv6"], "dual")
        self.assertTrue(activate.call_args.kwargs["web_only"])
        self.assertEqual(files["server.json"], self.files()["server.json"])
        self.assertEqual(account, self.cred)
        self.assertNotIn(self.cred["token"], self.out.getvalue())
