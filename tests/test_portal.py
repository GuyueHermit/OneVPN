"""Offline checks for the browser route, subscriber isolation and release assets."""
import base64
import hashlib
from html.parser import HTMLParser
import io
import json
from pathlib import Path
import re
import sys
import tempfile
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import downloads as cache
import portal
import profiles
import services


class Page(HTMLParser):
    def __init__(self, text):
        super().__init__()
        self.platform = None
        self.client = None
        self.records = []
        self.feed(text)
        self.close()

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "section":
            self.platform = attrs["id"]
        if tag == "article":
            self.client = attrs["data-app"]
        self.records.append((self.platform, self.client, tag, attrs))

    def handle_endtag(self, tag):
        if tag == "article":
            self.client = None
        if tag == "section":
            self.platform = None


class Browser(unittest.TestCase):
    settings = dict(host="vpn.example.org", nodes=profiles.RECOMMENDED, ports={"web": 7443},
                    naive=True, naive_port=22123)
    token = "private_token-123"

    def route(self, token=None, common=None, **settings):
        return profiles.import_route({**self.settings, **settings}, token or self.token, common)

    def records(self):
        return Page(self.route()["handle"][0]["body"]).records

    def test_b12_basic_platform_headings(self):
        for key, title in (("win", "Windows"), ("android", "安卓"), ("ios", "iPhone 与 iPad"),
                           ("mac", "macOS"), ("linux", "Linux")):
            panel = portal.panel(key, True)
            self.assertIn(f'<h2 class="basic">{title} 客户端</h2>', panel)
            self.assertNotIn("<noscript", panel)
            self.assertIn('class="get"', panel)
            self.assertIn('class="open"', panel)

    def test_site_and_launcher_share_current_artwork(self):
        html = self.route()["handle"][0]["body"]
        self.assertIn(f'<link rel="icon" type="image/png" sizes="64x64" href="{portal.FAVICON}">', html)
        self.assertIn(".brand span,.mark.oc{background:var(--oneclash)", portal.IMPORT_CSS)
        self.assertEqual(portal.IMPORT_CSS.count(portal.MARK), 1)
        self.assertNotIn("data:image", portal.IMPORT_CSS)
        self.assertNotIn(portal.ONECLASH_PNG, html)
        self.assertTrue(portal.FAVICON.startswith("/assets/"))
        for icon, expected in (
            (portal.MARK, "1e9b673c8406963797dcfda55c2d44fd774375fefacd1f06d166eed060ff39bb"),
            (portal.COVER, "f269d6b159831eff913530617ec76cd0be010fcae75815b1c3419f950afd86c8"),
            (portal.FAVICON, "3581e4943ef6be7d494ffbc70de057dad9c8c2b2c9772cdbae3f97897124702e"),
        ):
            data = portal.ASSETS[icon.split("/")[-1]]
            self.assertEqual(hashlib.sha256(data).hexdigest(), expected)

    def test_page_uses_one_shared_local_maiyuan_subset(self):
        html = self.route()["handle"][0]["body"]
        css = portal.ASSETS[portal.STYLE.split("/")[-1]].decode("utf-8")
        self.assertEqual(css.count("data:font/woff2;base64,"), 1)
        self.assertLess(len(css.encode("utf-8")), 110 * 1024)
        self.assertIn('"OneVPN Maiyuan",var(--plain)', css)
        self.assertEqual(css.count("font-family:var(--plain)"), 1)
        self.assertIn("#manual{font-family:var(--plain)", css)
        binary = base64.b64decode(portal.MAIYUAN_WOFF2, validate=True)
        self.assertEqual(binary[:4], b"wOF2")
        self.assertEqual(hashlib.sha256(binary).hexdigest(),
                         "93098f1a690b87fe9c91f25d55e2f6962a94215cad2129524a95712114407051")
        self.assertEqual(css.count(portal.MAIYUAN_WOFF2), 1)
        self.assertNotIn(portal.MAIYUAN_WOFF2, html)
        self.assertNotRegex(css, r"(?i)@import|https?://")

    def test_oneclash_installer_and_launcher(self):
        text = self.route()["handle"][0]["body"]
        self.assertIn("离线安装包已含运行库", text)
        self.assertNotIn('class="target"', text)
        self.assertNotIn('class="tip"', text)
        self.assertIn('其他下载方式', text)
        self.assertIn("安装并打开 OneClash", text)
        self.assertNotIn("Windows 独立版", text)
        self.assertIn('--oneclash:url("' + portal.MARK, portal.IMPORT_CSS)
        self.assertIn(".mark.oc{background:var(--oneclash)", portal.IMPORT_CSS)
        for cpu, arch in (("amd64", "x64"), ("arm64", "arm64")):
            key = "windows-oneclash-" + cpu
            self.assertEqual(cache.CLIENTS[key][1].format("1.2.5"), f"OneClash-1.2.5-win-{arch}-setup.exe")
            self.assertEqual(cache.validate(("1.2.5", "0" * 64, 100), key), (1, 2, 5))
            with self.assertRaisesRegex(ValueError, "obsolete"):
                cache.validate(("1.2.4", "0" * 64, 100), key)
        self.assertEqual(cache.validate(("1.2.4", "0" * 64, 100), "android-oneclash-universal"), (1, 2, 4))

    def test_download_and_import_choices(self):
        desktop = {"fl", "verge", "party", "mi", "karing"}
        expected = dict(win=desktop | {"oc"}, android={"oc", "fl", "meta", "mi", "karing"},
                        mac=desktop | {"clash"}, ios={"sr", "mi", "karing"}, linux=desktop)
        actions, installers = {}, {}
        for platform, app, tag, a in self.records():
            if tag == "a" and app and a.get("class") in ("open", "get"):
                target = actions if a["class"] == "open" else installers
                self.assertNotIn((platform, app), target)
                target[platform, app] = a
        self.assertEqual(set(actions), {(k, app) for k in expected for app in expected[k]})
        self.assertEqual(set(actions), set(installers))
        base = "https://vpn.example.org:7443/s/" + self.token + "/"
        for (platform, app), a in actions.items():
            url = urlsplit(a["href"])
            self.assertEqual(url.scheme, {"oc": "oneclash", "fl": "flclash", "meta": "clashmeta", "verge": "clash" if platform == "linux" else "clash-verge", "party": "clash",
                                          "karing": "karing", "mi": "clashmi", "sr": "shadowrocket",
                                          "clash": "hako"}[app])
            if app == "sr":
                self.assertEqual(a["href"], "shadowrocket://config/add/" + base + "clash.yaml")
            else:
                self.assertEqual(url.netloc, "install-config")
                params = {"url": [base + "clash.yaml"]}
                if app == "oc":
                    params["name"] = ["OneVPN"]
                if app == "clash":
                    self.assertTrue(url.query.startswith("rules=original&url="))
                    params["rules"] = ["original"]
                self.assertEqual(parse_qs(url.query), params)
            get = installers[platform, app]
            if platform == "ios" or app == "clash":
                self.assertEqual(get["href"], "https://apps.apple.com/app/id" +
                                 {"sr": "932747118", "mi": "6744321968", "karing": "6472431552",
                                  "clash": "6794257189"}[app])
                self.assertNotIn("download", get)
            else:
                self.assertEqual(get["href"], get["data-packages"].split(",")[0])
                self.assertIn("download", get)

    def test_shadowrocket_first_on_ios_and_native_clash_only_on_mac(self):
        page = self.route()["handle"][0]["body"]
        for platform, app in (("ios", "sr"), ("mac", "fl"), ("android", "oc"), ("win", "oc"), ("linux", "fl")):
            panel = page.split(f'<section id="{platform}"', 1)[1].split("</section>", 1)[0]
            self.assertEqual(panel.count("<em>推荐</em>"), 1)
            first = panel.split("</article>", 1)[0]
            self.assertIn(f'data-app="{app}"', first)
            self.assertIn("<em>推荐</em>", first)
        self.assertEqual(page.count("hako://install-config?rules=original&amp;url="), 1)
        self.assertNotIn("苹果端", page)
        self.assertIn("1.0.22+", portal.panel("mac", True))
        for naive in (False, True):
            panel = portal.panel("ios", naive)
            for item in ('data-app="clash"', 'value="clash"', 'id6794257189', 'hako://', '1.0.22+', "专用配置"):
                self.assertNotIn(item, panel)
            self.assertEqual(panel.count("<em>推荐</em>"), 1)
            self.assertIn("shadowrocket://config/add/", panel)
            self.assertIn("id932747118", panel)
            self.assertIn("通用订阅", panel)
            self.assertIn("全局路由", panel)

    def test_segmented_downloads_only_for_known_oneclash_assets(self):
        html = self.route()["handle"][0]["body"]
        self.assertEqual(html.count('class="method" hidden'), 2)
        self.assertEqual(html.count('id="transfer" hidden'), 1)
        self.assertIn('<button id="save-file" type="button" hidden>', html)
        expected = {key: spec[1] for key, spec in cache.CLIENTS.items()
                    if spec[0] == "GuyueHermit/OneClash"}
        self.assertEqual(set(expected), set(cache.OFFICIAL.values()))
        mapping = portal.COPY_JS.split("new Map(Object.entries(", 1)[1].split("));", 1)[0]
        self.assertEqual(json.loads(mapping), expected)
        digest = hashlib.sha256(portal.COPY_JS.encode()).digest()
        self.assertIn("sha256-" + base64.b64encode(digest).decode(), html)
        self.assertNotIn(self.token, portal.COPY_JS)
        self.assertNotIn("localStorage", portal.COPY_JS)

    def test_package_mapping_no_orphans(self):
        links = set()
        for platform, app, tag, a in self.records():
            if tag == "a" and "download" in a:
                links.add(a["href"])
        self.assertEqual(links, set(cache.CLIENTS))
        for platform, (_, archs, apps) in portal.SYSTEMS.items():
            for app, packages in apps.items():
                if not packages:
                    self.assertTrue(portal.APPS[app][2])
                    continue
                self.assertEqual(len(packages), len(archs))
                for i, key in enumerate(packages):
                    if not key:
                        continue
                    repo, template, _ = cache.CLIENTS[key]
                    self.assertEqual(repo, portal.SOURCES[app])
                    self.assertTrue(template.endswith(dict(win=".exe", android=".apk", mac=".pkg" if app == "party" else ".dmg",
                                                           linux=".deb")[platform]))
                    arch = archs[i][0]
                    if key.endswith("-arm"):
                        self.assertEqual(arch, "universal")
                        self.assertEqual(portal.architecture_label(key, "通用 APK"), "ARM 通用")
                        self.assertTrue(template.endswith("_android_arm.apk"))
                    elif "universal" not in template:
                        self.assertRegex(template, dict(amd64="amd64|x64|x86_64", arm64="arm64|aarch64",
                                                        armv7="armv7|armeabi-v7a")[arch])

    def test_linux_choices_are_published_for_the_selected_desktop(self):
        for app, packages in portal.SYSTEMS["linux"][2].items():
            for base in filter(None, packages):
                formats = portal.linux_formats(base)
                self.assertEqual([f[0] for f in formats],
                                 ["deb", "rpm"] if app in ("verge", "party") else ["deb", "rpm", "appimage"])
                for _, _, name in formats:
                    self.assertEqual(cache.CLIENTS[name][0], portal.SOURCES[app])
        self.assertEqual(cache.CLIENTS["linux-verge-arm64-rpm"][1], "Clash.Verge-{}-1.aarch64.rpm")
        self.assertEqual(cache.CLIENTS["linux-amd64-deb"][0], cache.FL)
        self.assertEqual(cache.CLIENTS["android"][0], cache.FL)

    def test_private_alternate_links(self):
        links = [(platform, app, a) for platform, app, tag, a in self.records()
                 if tag == "a" and a.get("class") == "official"]
        self.assertEqual({(p, a) for p, a, _ in links}, {("win", "oc"), ("android", "oc")})
        self.assertEqual(len(links), 2)
        for _, _, entry in links:
            self.assertIn(entry["href"], cache.OFFICIAL)
            self.assertEqual(entry["referrerpolicy"], "no-referrer")
            self.assertIn("noreferrer", entry["rel"].split())
            self.assertNotIn(self.token, entry["href"])

    def test_no_external_subresources_or_shared_token(self):
        response = self.route()["handle"][0]
        self.assertIn("no-referrer", response["headers"]["Referrer-Policy"])
        csp, = response["headers"]["Content-Security-Policy"]
        for directive in ("default-src 'none'", "frame-ancestors 'none'", "base-uri 'none'",
                          "font-src data:", "connect-src 'self'", portal.COPY_HASH):
            self.assertIn(directive, csp)
        self.assertNotIn("unsafe-inline", csp)
        for _, _, tag, a in self.records():
            self.assertFalse(any(name.startswith("on") for name in a))
            target = a.get("src", a.get("href", ""))
            if tag != "a":
                self.assertFalse(target.startswith(("http:", "https:", "//")))
            elif target.startswith("https:"):
                self.assertNotIn(self.token, target)
                self.assertIn("noreferrer", a["rel"].split())
                self.assertIn(urlsplit(target).hostname, ("apps.apple.com", "github.com"))
        common = {}
        for t in (self.token, "phone_002", "laptop-3"):
            actual = self.route(t, common)["handle"][0]["body"]
            self.assertIn(t, actual)
            self.assertNotIn(t, repr(common) + portal.COPY_JS + portal.IMPORT_CSS)
            for part, key in common.items():
                actual = actual.replace("{http.vars." + key + "}", part)
            self.assertEqual(actual, self.route(t)["handle"][0]["body"])

    def test_browser_and_native_clients(self):
        route = self.route()["match"][0]
        pattern = route["header_regexp"]["User-Agent"]["pattern"]
        classes = [(s["match"][0].get("header_regexp", {}).get("User-Agent", {}).get("pattern", ""),
                    s["handle"][0]["body"]) for s in portal.import_styles([self.token])
                   if s["match"][0]["path"][0].endswith("import.css")]
        for name, ua in (("win", "Windows NT 10.0; Win64; x64"), ("mac", "Macintosh; Intel Mac OS X"),
                         ("android", "Linux; Android 17"), ("ios", "iPhone; CPU iPhone OS like Mac OS X"),
                         ("ios", "Macintosh; Intel Mac OS X) Version/26 Mobile/15E148 Safari"),
                         ("linux", "X11; Linux x86_64")):
            ua = "Mozilla/5.0 (" + ua + ")"
            self.assertRegex(ua, pattern)
            self.assertIn("." + name + "{", next(b for rx, b in classes if re.search(rx, ua)))
        for client in ("clash.meta/v1.19.36 OneClash/1.2.0", "clash.meta/v1.19.36", "FlClash/0.9.7", "ClashMetaForAndroid", "Karing/Android", "ClashMi/1.0.35",
                       "Shadowrocket/2.2 iPhone", "clash-verge/v2.6.0", "Mihomo"):
            self.assertNotRegex(client, pattern)
        self.assertNotRegex("*/*", route["header_regexp"]["Accept"]["pattern"])
        self.assertEqual(set(route["method"]), {"GET", "HEAD"})

    def test_naive_transport_and_stale_config(self):
        cfg = self.settings
        nodes = [dict(type="naive", protocol=method, quic=method == "quic", server=cfg["host"],
                      port=cfg["naive_port"], username="test", password="redacted") for method in ("https", "quic")]
        main = {"clash.yaml": yaml.safe_dump({"proxies": nodes})}
        services.verify_naive(cfg, main)
        for change in ({"quic": False}, {"port": 11000}, {"skip-cert-verify": True},
                       {"protocol": "https"}, {"server": "wrong.example.org"}, {"password": ""}):
            bad = dict(nodes[1], **change)
            with self.assertRaisesRegex(RuntimeError, "NaiveProxy"):
                services.verify_naive(cfg, {"clash.yaml": yaml.safe_dump({"proxies": [nodes[0], bad]})})
        with self.assertRaisesRegex(RuntimeError, "NaiveProxy"):
            services.verify_naive({}, main)

    def test_cache_routes_match_exact_tokens_only(self):
        route = list(portal.import_styles(["main", "phone"]))[-1]
        paths = route["match"][0]["path"]
        self.assertEqual(set(paths), {f"/s/{user}/{asset}" for user in ("main", "phone")
                                      for asset in (*cache.CLIENTS, *cache.OFFICIAL, "speed")})
        self.assertNotIn("*", "".join(paths))
        rewrite, proxy = route["handle"]
        self.assertEqual(rewrite["uri"], "/{http.request.uri.path.file}?")
        self.assertEqual(proxy["upstreams"], [{"dial": "unix//run/onevpn-download.sock"}])
        self.assertCountEqual(proxy["headers"]["request"]["delete"], ["Authorization", "Cookie", "Referer"])


class Packages(unittest.TestCase):
    def test_all_platform_assets(self):
        for key, (repo, template, magic) in cache.CLIENTS.items():
            version = "1.2.3.456" if repo in (cache.KARING, cache.MI) else "1.2.5"
            with self.subTest(key=key):
                payload = (b"data" + b"koly" + bytes(508) if magic == cache.DMG else magic + bytes(1032))
                digest = hashlib.sha256(payload).hexdigest()
                meta = {"tag_name": "v" + version, "draft": False, "prerelease": False,
                        "assets": [dict(state="uploaded", name=template.format(version),
                                        digest="sha256:" + digest, size=len(payload))]}
                with patch.object(cache, "fetch", return_value=io.BytesIO(json.dumps(meta).encode())) as call:
                    info = cache.latest(key)
                    call.assert_called_once_with("https://api.github.com/repos/" + repo + "/releases/latest")
                self.assertEqual(info, (version, digest, len(payload)))
                with tempfile.TemporaryDirectory() as tmp, patch.object(cache, "ROOT", Path(tmp)), \
                        patch.object(cache, "QUOTA", Path(tmp) / "quota"), \
                        patch.object(cache, "fetch", return_value=io.BytesIO(payload)) as call:
                    path = Path(tmp) / (key + ".pkg")
                    cache.replace(path, key, info)
                    call.assert_called_once_with(f"https://github.com/{repo}/releases/download/v{version}/"
                                                 + template.format(version))
                    self.assertEqual(cache.cached(path, key), info)
                    self.assertEqual(cache.RESERVED, 0)

    def test_large_mac_package_limit_only_for_clash_party(self):
        large = ("2.0.6", "a" * 64, 240 << 20)
        self.assertEqual(cache.validate(large, "macos-party-arm64"), (2, 0, 6))
        with self.assertRaises(ValueError):
            cache.validate(large, "macos-fl-arm64")
        with self.assertRaises(ValueError):
            cache.validate((*large[:2], (256 << 20) + 1), "macos-party-amd64")

    def test_udif_trailer_and_short_reads(self):
        class Slow(io.BytesIO):
            def read(self, count=-1):
                return super().read(min(count, 3))
        def check(data):
            info = ("0.9.7", hashlib.sha256(data).hexdigest(), len(data))
            cache.check_stream(Slow(data), "macos-fl-arm64", info)
        check(b"header" + b"koly" + bytes(508))
        for bad in (b"koly", b"koly" + bytes(507), b"koly" + bytes(509), b"MZ" + bytes(512)):
            with self.assertRaisesRegex(ValueError, "format"):
                check(bad)

    def test_four_part_versions_are_numeric_and_scoped(self):
        v = lambda version: cache.validate((version, "a" * 64, 100))
        self.assertGreater(v("1.2.3.10"), v("1.2.3.9"))
        for bad in ("1.2.3.4.5", "1.2.3-rc", "1.2", "1.2.3/4", "１.２.３"):
            with self.assertRaises(ValueError):
                v(bad)
        for key, version in (("windows", "1.2.3.4"), ("windows-karing", "1.2.3")):
            meta = dict(tag_name="v" + version, draft=False, prerelease=False, assets=[])
            with patch.object(cache, "fetch", return_value=io.BytesIO(json.dumps(meta).encode())), \
                    self.assertRaisesRegex(ValueError, "version"):
                cache.latest(key)

    def test_disk_reservations_cover_concurrent_packages(self):
        info = ("1.2.3", "0" * 64, 16384)
        with tempfile.TemporaryDirectory() as folder, patch.object(cache, "RESERVED", 17000), \
                patch.object(cache, "QUOTA", Path(folder) / "quota"), \
                patch.object(cache.shutil, "disk_usage") as usage, patch.object(cache, "fetch") as fetch:
            usage.return_value.free = cache.RESERVE + 24000
            with self.assertRaisesRegex(OSError, "disk"):
                cache.replace(Path(folder) / "windows.pkg", "windows", info)
            self.assertEqual(cache.RESERVED, 17000)
            fetch.assert_not_called()


if __name__ == "__main__":
    unittest.main()
