"""Offline regression tests for the on-demand client cache."""
import concurrent.futures
import hashlib
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import downloads as d
import services


class Cache(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        root = patch.object(d, "ROOT", self.root)
        root.start()
        self.addCleanup(root.stop)
        self.data = b"MZtest"
        self.version = "1.2.3"
        self.mode = ""
        self.calls = []
        fetch = patch.object(d, "fetch", self.fetch)
        fetch.start()
        self.addCleanup(fetch.stop)
        d.CHECKS.clear()
        self.addCleanup(d.CHECKS.clear)

    def fetch(self, url):
        self.calls.append(url)
        if self.mode == "offline":
            raise OSError
        if url.startswith("https://api.github.com/"):
            asset = dict(name=d.CLIENTS["windows"][1].format(self.version),
                         digest="sha256:" + hashlib.sha256(self.data).hexdigest(),
                         state="uploaded", size=len(self.data))
            if self.mode == "missing":
                asset["digest"] = None
            if self.mode == "large":
                asset["size"] = d.MAX_SIZE + 1
            if self.mode == "other":
                asset["name"] = "other.exe"
            meta = dict(tag_name="v" + self.version, draft=False, prerelease=self.mode == "pre",
                        assets=[asset], browser_download_url="https://example.invalid/")
            return io.BytesIO(json.dumps(meta).encode())
        if self.mode == "cut":
            return io.BytesIO(self.data[:-1])
        if self.mode == "corrupt":
            return io.BytesIO(self.data[:-1] + b"!")
        return io.BytesIO(self.data)

    def get(self):
        f, info, status = d.acquire("windows")
        with f:
            f.seek(d.HEADER)
            return info[0], status, f.read()

    def test_legacy_windows_cache_is_not_presented_as_setup(self):
        for key in ("windows-oneclash-amd64", "windows-oneclash-arm64"):
            path = self.root / (key + ".pkg")
            info = ("1.2.4", hashlib.sha256(self.data).hexdigest(), len(self.data))
            path.write_bytes(json.dumps(info).encode().ljust(d.HEADER) + self.data)
            self.assertIsNone(d.cached(path, key))
            self.mode = "offline"
            with self.assertRaises(OSError):
                d.acquire(key)
            self.assertTrue(path.exists())

    def test_range_reuses_only_unchanged_cache(self):
        self.get()
        with patch.object(d, "check_stream", wraps=d.check_stream) as check:
            self.assertEqual(self.get()[2], self.data)
            check.assert_not_called()
            with (self.root / "windows.pkg").open("ab") as f:
                f.write(b"x")
            with self.assertRaises(OSError):
                d.acquire("windows", False)
            check.assert_called_once()

    def test_linux_assets(self):
        for arch in ("amd64", "arm64"):
            for ext in ("deb", "rpm", "AppImage"):
                repo, template, magic = d.CLIENTS[f"linux-{arch}-{ext.lower()}"]
                self.assertEqual(repo, "concord-net/FlClash")
                self.assertEqual(template.format("1.2.3"), f"FlClash-1.2.3-linux-{arch}.{ext}")
                self.assertTrue(magic)

    def test_lazy_and_concurrent(self):
        with self.assertRaises(OSError):
            d.acquire("windows", False)
        self.assertFalse(self.calls)
        with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
            results = list(pool.map(lambda _: self.get(), range(12)))
        self.assertEqual(results, [("1.2.3", "verified", self.data)] * 12)
        self.assertEqual(len(self.calls), 2)
        self.assertEqual(self.calls[1], "https://github.com/clash-verge-rev/clash-verge-rev/releases/"
                         "download/v1.2.3/Clash.Verge_1.2.3_x64-setup.exe")
        d.CHECKS.clear()
        self.get()
        self.assertEqual(len(self.calls), 3)

    def test_retains_old_on_failure(self):
        old = self.get()[2]
        self.version, self.data = "1.3.0", b"MZnew"
        for self.mode in ("offline", "cut", "corrupt", "missing", "large", "other", "pre"):
            d.CHECKS.clear()
            self.assertEqual(self.get(), ("1.2.3", "fallback", old))
            self.assertEqual(list(self.root.iterdir()), [self.root / "windows.pkg"])
        self.mode = ""
        for failure in (patch.object(d.os, "replace", side_effect=OSError),
                        patch.object(d.shutil, "disk_usage", side_effect=OSError)):
            d.CHECKS.clear()
            with failure:
                self.assertEqual(self.get(), ("1.2.3", "fallback", old))
        d.CHECKS.clear()
        self.version = "1.2.2"
        self.assertEqual(self.get(), ("1.2.3", "fallback", old))

    def test_single_version_and_stale_partial(self):
        self.get()
        (self.root / "windows.part").write_bytes(b"interrupted")
        self.data, self.version = b"MZlatest", "1.10.0"
        d.CHECKS.clear()
        self.assertEqual(self.get(), ("1.10.0", "verified", self.data))
        self.assertEqual(list(self.root.iterdir()), [self.root / "windows.pkg"])

    @unittest.skipUnless(os.name == "posix", "POSIX open file semantics")
    def test_open_reader_survives_replace(self):
        f, _, _ = d.acquire("windows")
        with f:
            d.CHECKS.clear()
            self.data, self.version = b"MZnext", "1.2.4"
            self.assertEqual(self.get()[2], self.data)
            f.seek(d.HEADER)
            self.assertEqual(f.read(), b"MZtest")

    def test_no_unverified_fallback(self):
        self.get()
        path = self.root / "windows.pkg"
        path.write_bytes(path.read_bytes()[:-1] + b"!")
        self.mode = "offline"
        with self.assertRaises(OSError):
            self.get()
        count = len(self.calls)
        with self.assertRaises(OSError):
            self.get()
        self.assertEqual(count, len(self.calls))

    def test_refuse_untrusted_sources(self):
        for url in ("http://github.com/file", "https://attacker.invalid/",
                    "https://github.com@localhost/", "https://github.com.example/"):
            with self.assertRaises(ValueError):
                d.Redirects().redirect_request(None, None, 302, "", {}, url)
        with self.assertRaises(KeyError):
            d.acquire("../../windows")
        self.assertFalse(self.calls)

    def test_range(self):
        for value, result in [("0-0", (0, 0)), ("8-", (8, 9)), ("-3", (7, 9)), ("3-33", (3, 9))]:
            self.assertEqual(d.byte_range("bytes=" + value, 10), result)
        for value in ("10-", "3-2", "0-1,5-6", "-", "-0"):
            with self.assertRaises(ValueError):
                d.byte_range("bytes=" + value, 10)

    def test_socket_only(self):
        units = services.service_files()
        self.assertIn("ListenStream=/run/onevpn-download.sock", units[services.DOWNLOAD_SOCKET])
        self.assertIn("DynamicUser=yes", units[services.DOWNLOAD_SERVICE])
        self.assertIn(services.DOWNLOAD_SOCKET, units[services.WEB])
        self.assertNotIn("LoadCredential=", units[services.DOWNLOAD_SERVICE])
