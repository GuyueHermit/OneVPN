"""Offline checks for the import page's ad filter switch and no-script links."""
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
        if tag == "input" and attrs.get("role") == "switch":
            self.switches.append(attrs)
        elif tag == "a":
            self.links.append((unquote(attrs["href"]), "data-sub" in attrs))


class ImportSwitch(unittest.TestCase):
    def test_switch_targets_only_subscription_links(self):
        for nodes in (profiles.RECOMMENDED, ("ovpn",)):
            with self.subTest(nodes=nodes):
                cfg = {"nodes": nodes, "host": "onevpn.test", "ports": {"web": 7443}}
                page = profiles.import_route(cfg, "device-token")["handle"][0]["body"]
                dom = ImportPage(page)
                self.assertEqual(len(dom.switches), 1)
                self.assertIn("checked", dom.switches[0])
                self.assertIn("标准订阅", page)
                base = "https://onevpn.test:7443/s/device-token/"
                expected = [scheme + "://install-config?url=" + base + "clash.yaml"
                            for scheme in ("clash", "flclash", "clashmeta")]
                if nodes != ("ovpn",):
                    expected.extend([base + "shadowrocket.yaml", "shadowrocket://config/add/" + base + "shadowrocket.yaml"])
                self.assertCountEqual([href for href, selected in dom.links if selected], expected)
                for href, selected in dom.links:
                    self.assertEqual(selected, href.endswith(".yaml"), href)


if __name__ == "__main__":
    unittest.main()
