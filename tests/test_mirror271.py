"""Pinned, synthetic package bytes. No release API or system cache access."""
import concurrent.futures
import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import patch
from urllib.error import HTTPError

import downloads as d
import test_downloads


class Mirror(unittest.TestCase):
    request = test_downloads.Cache.request

    def setUp(self):
        self.stack = contextlib.ExitStack()
        self.addCleanup(self.stack.close)
        self.root = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        for name, value in (("ROOT", self.root), ("QUOTA", self.root / "limit"), ("CHECKS", {}),
                            ("RELEASE_INFO", {}), ("VERIFIED", {}), ("USAGE", {}), ("TOTALS", {})):
            self.stack.enter_context(patch.object(d, name, value))
        self.clock = self.stack.enter_context(patch.object(d.time, "monotonic", return_value=0))
        self.fetch = self.stack.enter_context(patch.object(d, "fetch", side_effect=self.content))
        self.version, self.present = "1.6.0", list(d.OFFICIAL.values())
        self.key, self.second = self.present[:2]
        self.meta = self.files = 0
        self.failure = None

    def package(self, key):
        return d.CLIENTS[key][2] + (self.version + key).encode() + b"a" * (1 << 20)

    def content(self, url):
        if url.startswith("https://api.github.com/"):
            self.meta += 1
            if self.failure:
                raise self.failure
            assets = []
            for key in self.present:
                body = self.package(key)
                assets.append(dict(name=d.CLIENTS[key][1].format(self.version), state="uploaded",
                                   digest="sha256:"+hashlib.sha256(body).hexdigest(), size=len(body)))
            return io.BytesIO(json.dumps(dict(tag_name="v"+self.version, draft=False,
                                              prerelease=False, assets=assets)).encode())
        self.files += 1
        key, = [k for k in self.present if url == d.asset_url(k, self.version)]
        return io.BytesIO(self.package(key))

    def read(self, key, **kwargs):
        reader, info, status = d.acquire(key, **kwargs)
        with reader:
            reader.seek(d.HEADER)
            return reader.read(), status

    def test_one_package_budget_repairs_proved_corruption_without_evicting_readers(self):
        path = self.root / (self.key+".pkg")
        d.QUOTA.write_text(d.quota_text(2))
        reader, _, _ = d.acquire(self.key)
        stamp = d.VERIFIED[self.key][0]
        with reader, patch.object(d, "signature", return_value=stamp):
            with path.open("r+b") as file:
                file.seek(-1, os.SEEK_END)
                file.write(b"x")
            with self.assertRaisesRegex(d.Unavailable, "busy"):
                self.read(self.key)
            self.assertTrue(path.is_file())
        self.clock.return_value = 31
        self.assertEqual(self.read(self.key), (self.package(self.key), "verified"))
        self.assertEqual(self.files, 2)
        self.assertEqual(d.inventory(self.root)["used"], d.HEADER+len(self.package(self.key)))
        self.assertEqual(d.RESERVED, 0)
        self.assertFalse(list(self.root.glob("*.part")))

    def test_unreadable_or_unowned_never_discarded(self):
        self.read(self.key)
        d.VERIFIED.clear()
        path = self.root / (self.key+".pkg")
        before = path.read_bytes()
        with patch.object(d, "check_stream", side_effect=PermissionError()):
            with self.assertRaisesRegex(d.Unavailable, "local"):
                self.read(self.key)
        self.assertEqual(path.read_bytes(), before)
        for value in (b"external", b"[".ljust(d.HEADER)+b"MZ"):
            path.write_bytes(value)
            d.CHECKS.clear()
            with self.assertRaises(OSError):
                self.read(self.key)
            self.assertEqual(path.read_bytes(), value)
        self.assertEqual(self.files, 1)

    def test_partial_rollout_uses_short_shared_negative_window(self):
        self.present = [self.key]
        self.assertEqual(self.read(self.key)[1], "verified")
        self.clock.return_value = 10
        for key in d.OFFICIAL.values():
            if key != self.key:
                with self.assertRaisesRegex(d.Unavailable, "missing"):
                    self.read(key)
        self.assertEqual(self.meta, 1)
        self.present = list(reversed(list(d.OFFICIAL.values())))
        self.clock.return_value = 30
        with concurrent.futures.ThreadPoolExecutor(12) as pool:
            results = list(pool.map(d.official_url, list(d.OFFICIAL)*3))
        self.assertEqual(self.meta, 2)
        self.assertTrue(all("releases/download/v1.6.0/" in entry for entry in results))
        for key in self.present:
            self.assertEqual(self.read(key), (self.package(key), "verified"))
        self.assertEqual(self.files, 6)
        self.assertEqual(self.meta, 2)

    def test_staggered_uploads_avoid_storms_and_obey_upstream_reset(self):
        self.present = []
        self.failure = HTTPError("test", 429, "limited", {"Retry-After": "120"}, None)
        for when in (0, 15, 30, 90, 119):
            self.clock.return_value = when
            for key in d.OFFICIAL.values():
                with self.assertRaisesRegex(d.Unavailable, "rate"):
                    self.read(key)
                self.assertTrue(d.official_url(key+"-github").endswith("/latest"))
        self.assertEqual(self.meta, 1)
        self.failure = None
        for i, key in enumerate(reversed(list(d.OFFICIAL.values()))):
            self.clock.return_value = 120+30*i
            self.present.append(key)
            self.assertEqual(self.read(key), (self.package(key), "verified"))
            for route in d.OFFICIAL:
                self.assertEqual("/download/" in d.official_url(route), d.OFFICIAL[route] in self.present)
            self.assertEqual(self.meta, i+2)

    def test_late_first_get_does_not_extend_source_expiry_or_splice_versions(self):
        self.read(self.key)
        self.clock.return_value = 299
        old = self.package(self.second)
        f, (_, digest, _), _ = d.acquire(self.second)
        self.assertEqual(d.check_state(self.second)[0], 300)
        self.version = "1.6.1"
        with f:
            self.clock.return_value = 300
            self.assertEqual(d.official_url(self.second+"-github"), d.asset_url(self.second, self.version))
            body, state = self.read(self.second, requested="bytes=7-", resume='"'+digest+'"')
            self.assertEqual((body, state), (old, "cached"))
            self.clock.return_value = 301
            if os.name == "posix":
                self.assertEqual(self.read(self.second), (self.package(self.second), "verified"))
            f.seek(d.HEADER)
            self.assertEqual(f.read(), old)
        for when in (301, 598, 599):
            self.clock.return_value = when
            self.assertEqual(self.read(self.second), (self.package(self.second), "verified"))
        self.assertEqual(self.meta, 2)

    def test_single_get_does_not_hash_the_same_file_twice(self):
        self.read(self.key)
        self.clock.return_value = 301
        d.VERIFIED.clear()
        with patch.object(d, "check_stream", wraps=d.check_stream) as whole, \
                patch.object(d, "check_cached_blocks", wraps=d.check_cached_blocks) as part:
            self.read(self.key)
            self.assertEqual((whole.call_count, part.call_count), (1, 0))
            self.read(self.key, requested="bytes=0-1023")
            self.assertEqual((whole.call_count, part.call_count), (1, 1))

    def test_permanent_and_temporary_http_errors(self):
        d.QUOTA.write_text(d.quota_text(1))
        code, headers, body = self.request(self.key)
        self.assertEqual((code, headers["X-OneVPN-Reason"]), (503, "oversize"))
        self.assertIsNone(headers.get("Retry-After"))
        self.assertIn("总配额", body.decode())
        self.assertEqual(self.files, 0)
        d.QUOTA.write_text(d.quota_text(2))
        self.clock.return_value = 31
        with patch.object(d.shutil, "disk_usage") as space:
            space.return_value.free = d.RESERVE - 1
            code, headers, _ = self.request(self.key)
            self.assertEqual((code, headers["X-OneVPN-Reason"]), (503, "disk"))
            self.assertIsNone(headers.get("Retry-After"))
        self.clock.return_value = 62
        code, headers, data = self.request(self.key)
        self.assertEqual((code, data), (200, self.package(self.key)))
        self.assertEqual(headers["X-OneVPN-Version"], self.version)
        self.clock.return_value = 360
        self.failure = OSError()
        code, stale, data = self.request(self.key)
        self.assertEqual((code, data), (200, self.package(self.key)))
        self.assertEqual(stale["X-OneVPN-Cache"], "fallback")
        self.assertEqual(stale["ETag"], headers["ETag"])
        self.assertEqual(stale["Content-Disposition"], headers["Content-Disposition"])

    def test_polling_is_single_flight_does_not_consume_slots_or_retry_errors(self):
        waiting, release = threading.Event(), threading.Event()
        def slow(url):
            if "/releases/download/" in url:
                waiting.set()
                if not release.wait(5):
                    raise OSError()
            return self.content(url)

        headers = {"Range": "bytes=0-64", "X-OneVPN-Prepare": "1"}
        self.fetch.side_effect = slow
        try:
            self.assertEqual(self.request(self.key, headers)[1]["X-OneVPN-Reason"], "pending")
            self.assertTrue(waiting.wait(5))
            for _ in range(7):
                code, h, _ = self.request(self.key, headers)
                self.assertEqual((code, h["X-OneVPN-Reason"], h["Retry-After"]), (503, "pending", "3"))
            self.assertEqual(d.PREPARING, {self.key})
            self.assertEqual(self.meta, 1)
        finally:
            release.set()
            for _ in range(500):
                if not d.PREPARING:
                    break
                threading.Event().wait(.01)
        self.assertFalse(d.PREPARING)
        self.assertEqual(self.request(self.key, headers)[2], self.package(self.key)[:65])
        self.assertEqual((self.files, d.TOTALS["preparing"]), (1, 8))
        d.QUOTA.write_text(d.quota_text(1))
        with self.assertRaisesRegex(d.Unavailable, "oversize"):
            self.read(self.second)
        for _ in range(3):
            self.assertEqual(self.request(self.second, headers)[1]["X-OneVPN-Reason"], "oversize")
        self.assertFalse(d.PREPARING)

    def test_accounting_head_range_failure_interruption_and_fallback(self):
        self.assertEqual(self.request(self.key, method="HEAD")[0], 503)
        self.assertNotIn(self.key, d.USAGE)
        self.request(self.key)
        self.request(self.key, method="HEAD")
        self.request(self.key, {"Range": "bytes=1-20"})
        self.request(self.key, {"Range": "bytes=9000000-"})
        self.clock.return_value = 330
        self.failure = OSError()
        self.assertEqual(self.request(self.key)[1]["X-OneVPN-Cache"], "fallback")
        class Interrupted:
            def sendfile(self, f, offset, count):
                f.seek(offset + 17)
                raise BrokenPipeError()
        with self.assertRaises(BrokenPipeError):
            d.send_body(Interrupted(), io.BytesIO(), 999, 100)
        self.assertEqual(d.TOTALS, dict(opens=5, head=2, unavailable=1, full=2, partial=1, invalid=1,
                                        sent=2*len(self.package(self.key))+37, complete=3, interrupted=1))
        self.assertEqual(d.USAGE[self.key]["fallbacks"], 1)
        self.assertEqual(d.USAGE[self.key]["failures"], 0)
        with patch.object(d, "PERSIST", True):
            d.save_index()
        self.assertEqual(d.inventory(self.root, external=True)["totals"], d.TOTALS)
        (self.root / d.STATS).write_text('{"foreign":1}')
        with patch.object(d, "PERSIST", True):
            d.save_index()
        self.assertFalse(d.read_totals(self.root / d.STATS))
        self.assertEqual((self.root / d.STATS).read_text(), '{"foreign":1}')

    def test_noncritical_stats_batch_writes_outside_space_lock(self):
        self.read(self.key)
        writes, pending = [], []
        def snapshot(target, *args):
            self.assertFalse(d.SPACE_LOCK._is_owned())
            writes.append(target)
        with (patch.object(d, "PERSIST", True), patch.object(d, "BATCH", True),
              patch.object(d, "write_snapshot", side_effect=snapshot), patch.object(d.os, "fsync") as sync,
              patch.object(d.threading, "Timer") as timer):
            timer.side_effect = lambda _, cb: type("Later", (), dict(start=lambda self: pending.append(cb)))()
            for _ in range(64):
                self.read(self.key, requested="bytes=0-63")
            self.assertEqual(len(pending), 1)
            self.assertFalse(writes)
            pending[0]()
            self.assertEqual(writes, [d.INDEX, d.STATS])
            sync.assert_not_called()
