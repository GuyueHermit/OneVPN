"""Offline checks for the single-link page and no-script imports."""
from html.parser import HTMLParser
from pathlib import Path
import sys
import unittest
from urllib.parse import unquote

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import profiles


class ImportPage(HTMLParser):
    def __init__(self, page):
        super().__init__()
        self.switches = []
        self.links = []
        self.feed(page)
        self.close()

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "input" and (attrs.get("role") == "switch" or attrs.get("type") == "checkbox"):
            self.switches.append(attrs)
        elif tag == "a":
            self.links.append(unquote(attrs["href"]))


class SingleSubscription(unittest.TestCase):
    def test_only_one_subscription_and_no_filter_switch(self):
        for nodes in (profiles.RECOMMENDED, ("ovpn",)):
            with self.subTest(nodes=nodes):
                cfg = {"nodes": nodes, "host": "onevpn.test", "ports": {"web": 7443}}
                page = profiles.import_route(cfg, "device-token")["handle"][0]["body"]
                dom = ImportPage(page)
                self.assertFalse(dom.switches)
                self.assertIn("广告过滤", page)
                self.assertNotIn("小火箭配置地址", page)
                self.assertNotIn("-ads.yaml", page + profiles.COPY_JS)
                self.assertIn("new URL('clash.yaml', location.href)", profiles.COPY_JS)
                base = "https://onevpn.test:7443/s/device-token/"
                expected = [scheme + "://install-config?url=" + base + "clash.yaml"
                            for scheme in ("clash", "clash-verge", "flclash", "clashmeta", "clashmi", "karing")]
                expected.append("oneclash://install-config?name=OneVPN&url=" + base + "clash.yaml")
                expected.append("hako://install-config?rules=original&url=" + base + "clash.yaml")
                if nodes != ("ovpn",):
                    # The app button handles the iOS format without exposing a second manual link.
                    expected.append("shadowrocket://config/add/" + base + "shadowrocket.yaml")
                self.assertEqual({href for href in dom.links if href.endswith(".yaml")}, set(expected))


if __name__ == "__main__":
    unittest.main()
