"""Offline regression tests for the on-demand client cache."""
import concurrent.futures
import hashlib
import http.client
from http.server import HTTPServer
import threading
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
        for name, path in (("ROOT", self.root), ("QUOTA", self.root / "quota")):
            override = patch.object(d, name, path)
            override.start()
            self.addCleanup(override.stop)
        self.data = b"MZtest"
        self.version = "1.2.3"
        self.mode = ""
        self.calls = []
        fetch = patch.object(d, "fetch", self.fetch)
        fetch.start()
        self.addCleanup(fetch.stop)
        verified = patch.object(d, "VERIFIED", {})
        verified.start()
        self.addCleanup(verified.stop)
        d.CHECKS.clear()
        d.RELEASE_INFO.clear()
        self.addCleanup(d.RELEASE_INFO.clear)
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

    def request(self, path, headers=None, method="GET"):
        with HTTPServer(("127.0.0.1", 0), d.Handler) as server:
            server.timeout = 3
            worker = threading.Thread(target=server.handle_request)
            worker.start()
            client = http.client.HTTPConnection(*server.server_address, timeout=5)
            try:
                client.request(method, "/" + path, headers=headers or {})
                response = client.getresponse()
                return response.status, response.headers, response.read()
            finally:
                client.close()
                worker.join()

    def test_verified_resume_does_not_fetch_or_mix_new_version(self):
        version, _, data = self.get()
        digest = '"' + hashlib.sha256(data).hexdigest() + '"'
        self.version, self.data = "1.2.4", b"MZupdated"
        d.CHECKS.clear()
        self.calls.clear()
        status, headers, body = self.request("windows", {"Range": "bytes=2-", "If-Range": digest})
        self.assertEqual((status, body, headers["ETag"]), (206, data[2:], digest))
        self.assertIn(version, headers["Content-Disposition"])
        self.assertEqual(headers["Content-Range"], "bytes 2-5/6")
        self.assertFalse(self.calls)
        status, headers, body = self.request("windows", {"Range": "bytes=2-", "If-Range": '"other"'})
        self.assertEqual((status, body), (200, self.data))
        self.assertNotEqual(headers["ETag"], digest)
        self.assertEqual(len(self.calls), 2)

    def test_b03_retry_after_counts_down_without_refetching(self):
        self.mode = "offline"
        with patch.object(d.time, "monotonic", return_value=1000) as clock:
            for offset, seconds in ((0, "30"), (4.2, "26"), (29.999, "1")):
                clock.return_value = 1000 + offset
                code, headers, body = self.request("windows", {"Range": "bytes=0-1023"})
                self.assertEqual((code, headers["Retry-After"]), (503, seconds))
                self.assertIsNone(headers["ETag"])
                self.assertEqual(len(body), int(headers["Content-Length"]))
                self.assertEqual(len(self.calls), 1)
            clock.return_value = 1030
            self.mode = ""
            code, headers, body = self.request("windows", {"Range": "bytes=0-1023"})
            self.assertEqual((code, body), (206, self.data))
            self.assertEqual(len(self.calls), 3)

    def test_official_routes_are_fixed_private_and_share_metadata(self):
        self.assertEqual(len(d.OFFICIAL), 6)
        build = "1.2.7"
        payload = b"MZpayload"
        package = "windows-oneclash-amd64"
        metadata = dict(tag_name="v" + build, draft=False, prerelease=False, assets=[
            dict(name=d.CLIENTS[k][1].format(build), state="uploaded",
                 digest="sha256:" + hashlib.sha256(payload).hexdigest(), size=len(payload),
                 browser_download_url="https://attacker.invalid/") for k in d.OFFICIAL.values()])
        calls = []

        def fetch(url):
            calls.append(url)
            if url.startswith("https://api.github.com/"):
                return io.BytesIO(json.dumps(metadata).encode())
            return io.BytesIO(payload)

        with patch.object(d, "fetch", fetch):
            with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
                links = list(pool.map(d.official_url, d.OFFICIAL))
            for route, url in zip(d.OFFICIAL, links):
                name = d.CLIENTS[d.OFFICIAL[route]][1].format(build)
                self.assertEqual(url, "https://github.com/GuyueHermit/OneClash/releases/download/v" + build + "/" + name)
                status, headers, body = self.request(route, {"Referer": "https://onevpn.test/s/secret/"})
                self.assertEqual((status, headers["Location"], body), (302, url, b""))
                self.assertEqual(headers["Referrer-Policy"], "no-referrer")
                self.assertNotIn("secret", str(headers))
                self.assertIn("no-store", headers["Cache-Control"])
            self.assertEqual(calls, ["https://api.github.com/repos/GuyueHermit/OneClash/releases/latest"])
            self.assertFalse(list(self.root.iterdir()))
            self.assertEqual(self.request(package + "-github", {"Purpose": "prefetch"})[0], 403)
            self.assertEqual(self.request(package + "-github?url=bad")[0], 404)
            self.assertEqual(self.request("windows-github")[0], 404)
            status, _, body = self.request(package)
            self.assertEqual((status, body), (200, payload))
            self.assertEqual(len(calls), 2)
            d.RELEASE_INFO.clear()
            metadata["tag_name"] = "v1.2.7/../../evil"
            self.assertEqual(d.official_url(package + "-github"), "https://github.com/GuyueHermit/OneClash/releases/latest")

    def test_official_route_api_failure_uses_release_page(self):
        self.mode = "offline"
        for route in d.OFFICIAL:
            self.assertEqual(d.official_url(route), "https://github.com/GuyueHermit/OneClash/releases/latest")
        self.assertEqual(len(self.calls), 1)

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
        # A partial file carries the same bounded metadata as an installed cache.
        # Arbitrary files with the same suffix belong to the administrator.
        (self.root / "windows.part").write_bytes((self.root / "windows.pkg").read_bytes()[:-2])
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

    def test_o03_same_tick_overwrite_never_served_on_cache_hit(self):
        self.get()
        path = self.root / "windows.pkg"
        self.mode = "offline"
        old = d.VERIFIED["windows"][0]
        with patch.object(d, "signature", return_value=old):
            path.write_bytes(path.read_bytes()[:-1] + b"!")
            with self.assertRaises(OSError):
                self.get()
            self.assertEqual(self.request("windows")[0], 503)
            self.assertEqual(self.request("windows", method="HEAD")[0], 503)

    def test_o03_range_rechecks_only_covered_blocks_and_if_range_fallback(self):
        self.data = b"MZ" + b"a" * (2 * d.BLOCK + 17)
        self.get()
        path = self.root / "windows.pkg"
        etag = '"' + hashlib.sha256(self.data).hexdigest() + '"'
        headers = {"Range": f"bytes={d.BLOCK-1}-{d.BLOCK+1}", "If-Range": etag}
        self.mode = "offline"
        with patch.object(d, "signature", return_value=d.VERIFIED["windows"][0]):
            # A valid range is independent of a damaged, unrequested block.
            path.write_bytes(path.read_bytes()[:-1] + b"!")
            code, _, body = self.request("windows", headers)
            self.assertEqual((code, body), (206, b"aaa"))
            self.assertEqual(self.request("windows", {"Range": "bytes=999999999-"})[0], 416)
            # An unmatched If-Range must validate the entire body it would send.
            self.assertEqual(self.request("windows", {**headers, "If-Range": '"stale"'})[0], 503)
            self.assertNotIn("windows", d.VERIFIED)
            self.assertEqual(self.request("windows", {"Range": "bytes=0-0"})[0], 503)
            with path.open("r+b") as f:
                f.seek(-1, os.SEEK_END)
                f.write(b"a")
            self.assertEqual(self.request("windows", {"Range": "bytes=-2"})[0], 206)
            with path.open("r+b") as f:
                f.seek(d.HEADER + d.BLOCK)
                f.write(b"!")
            self.assertEqual(self.request("windows", headers)[0], 503)
            self.assertNotIn("windows", d.VERIFIED)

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
