"""O02. Ownership and retention checks with no live systemd, files or ports."""
import hashlib
import json
from pathlib import Path
from unittest.mock import patch
from test_v255 import Local
import portal
import profiles as p


class Assets(Local):
    def setUp(self):
        super().setUp()
        self.rootdir = self.root / "assets"
        self.rootdir.mkdir(mode=0o755)
        self.manifest = self.root / "managed.json"
        self.web = self.live / "web.json"
        self.set(portal, "ROOT", self.rootdir)
        self.set(portal, "ASSETS", dict(portal.ASSETS))

    def test_static_is_content_addressed_and_token_free(self):
        body = self.files()["web.json"]
        for payload in (portal.ONECLASH_PNG, portal.COVER_WEBP, portal.COPY_JS):
            self.assertNotIn(payload, body)
        self.assertNotIn("data:image/", body)
        names = {"/assets/" + k for k in portal.ASSETS}
        self.assertEqual(len(names), 5)
        rules = json.loads(body)["apps"]["http"]["servers"]["subscription"]["routes"]
        tokens = [self.cred["token"], self.cred["devices"]["phone"]["token"]]
        for route in rules[:-1]:
            paths = route["match"][0]["path"]
            if paths[0].startswith("/rules/"):
                self.assertEqual(set(paths), {portal.rules_path(t) + k for t in tokens for k in portal.downloads.RULES})
                self.assertTrue(all(t not in repr(route) for t in tokens))
                continue
            if route["handle"][-1]["handler"] != "file_server":
                for path in paths:
                    self.assertTrue(any(path.startswith("/s/" + t + "/") for t in tokens))
                continue
            name = paths[0].split("/")[-1]
            names.remove(paths[0])
            headers, rewrite, file_server = route["handle"]
            self.assertEqual(rewrite["uri"], "/" + name + "?")
            self.assertEqual(file_server["root"], str(self.rootdir))
            self.assertIn("immutable", headers["response"]["set"]["Cache-Control"][0])
            data = portal.ASSETS[name]
            self.assertEqual(hashlib.sha256(data).hexdigest(), name.split(".")[0])
            if name.endswith((".css", ".js")):
                for secret in (*tokens, self.cfg["host"], "PRIVATE KEY"):
                    self.assertNotIn(secret.encode(), data)
                # Base64 can contain a literal /s/. Only omit the exact WOFF2
                # pinned by test_portal from this path-prefix check.
                if name.endswith(".css"):
                    font = b"data:font/woff2;base64," + portal.MAIYUAN_WOFF2.encode("ascii")
                    self.assertEqual(data.count(font), 1)
                    data = data.replace(font, b"")
                self.assertNotIn(b"/s/", data)
        self.assertFalse(names)

    def apply(self):
        history, changes = portal.plan(self.manifest, self.web, self.manifest.exists())
        managed = {}
        for path, data, _ in changes:
            if data is None:
                path.unlink()
            else:
                managed[str(path)] = [hashlib.sha256(data).hexdigest(), 0o644]
                path.write_bytes(data)
        self.manifest.write_text(json.dumps(dict(_assets=list(portal.ASSETS), _programs=managed)))
        return history

    def test_only_retire_grandparent_and_preserve_unknown_file(self):
        external = self.rootdir / ("0" * 64 + ".js")
        external.write_bytes(b"external")
        self.assertEqual(self.apply(), [])
        f1 = portal.SCRIPT.rsplit("/", 1)[1]
        del portal.ASSETS[f1]
        f2 = portal.register(b"v2", "js").rsplit("/", 1)[1]
        self.assertEqual(self.apply(), [f1])
        self.assertEqual(self.apply(), [f1])
        self.assertTrue((self.rootdir / f1).exists())
        del portal.ASSETS[f2]
        portal.register(b"v3", "js")
        self.assertEqual(self.apply(), [f2])
        self.assertFalse((self.rootdir / f1).exists())
        self.assertTrue((self.rootdir / f2).exists())
        self.assertEqual(external.read_bytes(), b"external")

    def test_reject_unsafe_publication(self):
        self.apply()
        file = self.rootdir / next(iter(portal.ASSETS))
        file.write_bytes(b"administrator edits")
        with self.assertRaises(RuntimeError):
            self.apply()
        self.assertEqual(file.read_bytes(), b"administrator edits")
        for previous in (["../key.pem"], ["server.json"], ["a.js"], ["a" * 64 + ".py"]):
            with self.assertRaises(ValueError):
                list(portal.file_routes(["private"], previous))

    def test_never_extract_private_bodies_from_legacy_configuration(self):
        self.web.write_bytes(self.files()["web.json"].encode())
        self.assertEqual(portal.legacy_files(self.web), {})
        alias = "a" * 64 + ".js"
        with patch.object(portal, "LEGACY", {"copy.js": alias}):
            route, = (r for r in portal.file_routes(["alpha", "beta"], [alias])
                      if r["handle"][1]["uri"] == "/" + alias + "?")
            self.assertEqual(route["match"][0]["path"], ["/s/alpha/copy.js", "/s/beta/copy.js"])
            self.assertEqual(route["handle"][0]["response"]["set"]["Cache-Control"], ["private, no-store"])

    def test_budget_keeps_reserve_and_rejects_a_single_byte_over(self):
        self.assertEqual(p.CREDENTIAL_RESERVE, 8192)
        sizes, count = p.estimate(self.cfg, self.cred, self.pem)
        self.assertGreater(count, 0)
        for name, size in sizes.items():
            self.assertEqual(size, len(self.files()[name].encode()))
            with patch.object(p, "CREDENTIAL_LIMIT", size + 8192 + len(name) - 1), self.assertRaises(ValueError):
                self.files()
