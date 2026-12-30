"""O03. No real release bytes and no system cache paths."""
import concurrent.futures
import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

import downloads as d


class Quota(unittest.TestCase):
    keys = ("windows", "windows-arm64", "windows-fl-amd64", "windows-fl-arm64")

    def setUp(self):
        self.stack = contextlib.ExitStack()
        self.addCleanup(self.stack.close)
        self.root = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        self.quota = self.root / "quota"
        self.data = b"MZ" + b"x" * 254
        self.charge = d.HEADER + len(self.data)
        self.version = "2.0.1"
        for name, val in (("ROOT", self.root), ("QUOTA", self.quota), ("BUDGET", self.charge * 2),
                          ("CHECKS", {}), ("VERIFIED", {}), ("USAGE", {})):
            self.stack.enter_context(patch.object(d, name, val))
        self.stack.enter_context(patch.object(d, "current", self.meta))
        self.fetch = self.stack.enter_context(patch.object(d, "fetch", side_effect=lambda _: io.BytesIO(self.data)))

    def meta(self, key):
        return self.version, hashlib.sha256(self.data).hexdigest(), len(self.data)

    def package(self, index):
        return self.root / (self.keys[index] + ".pkg")

    def get(self, index):
        f, info, status = d.acquire(self.keys[index])
        with f:
            f.seek(d.HEADER)
            return info[0], status, f.read()

    def test_exact_budget_then_idle_lru(self):
        with patch.object(d.time, "time_ns", return_value=1):
            self.get(0)
            self.get(1)
            self.get(0)
            self.get(2)
        self.assertTrue(self.package(0).exists())
        self.assertFalse(self.package(1).exists())
        self.assertEqual(d.inventory(self.root)["used"], 2*self.charge)
        self.assertEqual(d.USAGE["windows"]["hits"], 1)
        self.assertEqual(self.get(1)[2], self.data)

    def test_start_without_new_download_trims_legacy_excess_or_interrupted_reduction(self):
        for i in (0, 1, 2):
            with patch.object(d, "BUDGET", 4*self.charge):
                self.get(i)
            os.utime(self.package(i), (i+1, i+1))
        self.fetch.reset_mock()
        d.USAGE.clear()
        unrelated = self.package(3)
        unrelated.write_bytes(b"administrator file")
        d.start_cache()
        self.assertFalse(self.package(0).exists())
        self.assertEqual(d.inventory(self.root)["used"], 2*self.charge)
        self.assertTrue(self.package(1).exists() and self.package(2).exists())
        with patch.object(d, "PERSIST", True):
            d.note(self.keys[1], True, False, False)
            d.USAGE.clear()
            # An interrupted quota reduction has committed the smaller limit
            # but not yet evicted the idle object.
            with patch.object(d, "BUDGET", self.charge):
                d.start_cache()
                d.start_cache()
        self.assertFalse(self.package(2).exists())
        self.assertTrue(self.package(1).exists())
        self.assertEqual(unrelated.read_bytes(), b"administrator file")
        self.fetch.assert_not_called()

    def test_unknown_quota_preserves_cached_objects_and_stops_fresh_writes(self):
        self.get(0)
        self.quota.write_bytes(b"administrator settings")
        d.start_cache()
        self.assertEqual(self.get(0)[2], self.data)
        with self.assertRaises(OSError):
            self.get(1)
        self.assertEqual(self.fetch.call_count, 1)
        self.assertFalse(self.package(1).exists())

    def test_smaller_than_one_and_low_disk_do_not_fetch(self):
        with patch.object(d, "BUDGET", self.charge - 1), self.assertRaises(OSError):
            self.get(0)
        self.assertEqual(d.USAGE["windows"]["reason"], "oversize")
        with patch.object(d.shutil, "disk_usage") as space, self.assertRaises(OSError):
            space.return_value.free = d.RESERVE + self.charge - 1
            self.get(1)
        self.assertEqual(d.USAGE["windows-arm64"]["reason"], "disk")
        self.fetch.assert_not_called()
        self.assertEqual(d.RESERVED, 0)

    def test_does_not_spend_last_good_copy_on_update(self):
        expected = self.get(0)
        d.CHECKS.clear()
        self.version = "2.0.2"
        with patch.object(d, "BUDGET", self.charge):
            self.assertEqual(self.get(0), (expected[0], "fallback", expected[2]))
        self.assertEqual(d.USAGE["windows"]["fallbacks"], 1)
        self.assertEqual(self.fetch.call_count, 1)

    def test_reader_blocks_eviction_and_clean(self):
        f, _, _ = d.acquire(self.keys[0])
        with f:
            self.get(1)
            self.get(2)
            self.assertTrue(self.package(0).exists())
            self.assertFalse(self.package(1).exists())
            with self.assertRaises(OSError):
                d.clean(self.root)
            f.seek(d.HEADER)
            self.assertEqual(f.read(), self.data)
        self.assertEqual(d.clean(self.root), 2*self.charge)
        self.assertEqual(d.clean(self.root), 0)

    def test_staging_cleanup_keeps_dated_backups_and_unrelated_files(self):
        with patch.object(d, "PERSIST", True):
            self.get(0)
            index = (self.root / d.INDEX).read_bytes()
            part = json.dumps(self.meta("")).encode().ljust(d.HEADER)
            def create(suffix, data):
                file = self.root / (d.INDEX + suffix)
                file.write_bytes(data)
                return file
            backup = create(".20261229", index)
            private = create(".tmp.index.abcdefgh", b"administrator file")
            unknown = create(".tmp.windows.abcdefgh", b"unrelated".ljust(d.HEADER))
            foreign = create(".tmp.other.abcdefgh", part)
            staged_index = create(".tmp.index.0123abcd", index)
            staged_header = create(".tmp.windows.0123abcd", part)
            d.start_cache()
            self.assertTrue(backup.exists())
            self.assertEqual(backup.read_bytes(), index)
            self.assertEqual(private.read_bytes(), b"administrator file")
            self.assertEqual(unknown.read_bytes(), b"unrelated".ljust(d.HEADER))
            self.assertEqual(foreign.read_bytes(), part)
            self.assertFalse(staged_index.exists() or staged_header.exists())

    @unittest.skipUnless(os.name == "posix", "POSIX unlinked open files")
    def test_unlinked_old_reader_counts_until_close(self):
        f, _, _ = d.acquire(self.keys[0])
        with f:
            d.CHECKS.clear()
            self.version = "2.0.2"
            before = self.data
            self.data = b"MZ" + b"y" * 254
            self.get(0)
            self.assertEqual(d.inventory(self.root)["used"], 2*self.charge)
            d.CHECKS.clear()
            self.version = "2.0.3"
            self.assertEqual(self.get(0)[:2], ("2.0.2", "fallback"))
            f.seek(d.HEADER)
            self.assertEqual(f.read(), before)
        self.assertEqual(d.inventory(self.root)["used"], self.charge)

    def test_simultaneous_updates_reserve_once_and_release(self):
        entered, release = threading.Event(), threading.Event()

        def fetch(url):
            entered.set()
            self.assertTrue(release.wait(5))
            return io.BytesIO(self.data)

        self.fetch.side_effect = fetch
        with patch.object(d, "BUDGET", self.charge), concurrent.futures.ThreadPoolExecutor(2) as pool:
            first = pool.submit(self.get, 0)
            try:
                self.assertTrue(entered.wait(4))
                self.assertEqual(d.inventory(self.root)["used"], self.charge)
                second = pool.submit(self.get, 1)
                with self.assertRaises(OSError):
                    second.result(2)
                self.assertEqual(d.RESERVED, self.charge)
            finally:
                release.set()
            self.assertEqual(first.result(5)[2], self.data)
        self.assertEqual(d.RESERVED, 0)

    def test_restart_persistent_lru_validates_part_and_preserves_other_objects(self):
        with patch.object(d, "PERSIST", True):
            self.get(0)
            self.get(1)
            self.get(0)
            d.USAGE.clear()
            d.CHECKS.clear()
            d.VERIFIED.clear()
            part = self.package(2).with_suffix(".part")
            part.write_bytes(json.dumps(self.meta("")).encode().ljust(d.HEADER) + b"M")
            unknown = (self.root / "user.pkg", self.package(3), self.package(3).with_suffix(".part"))
            for file in unknown:
                file.write_bytes(b"unrelated")
            d.start_cache()
            self.assertFalse(part.exists())
            self.assertEqual(d.USAGE["windows"]["hits"], 1)
            self.assertEqual(d.inventory(self.root)["used"], 2*self.charge)
            self.get(2)
            self.assertFalse(self.package(1).exists())
            self.assertTrue(self.package(0).exists())
            d.clean(self.root)
            for file in unknown:
                self.assertEqual(file.read_bytes(), b"unrelated")

    @unittest.skipUnless(os.name == "posix", "isolated SIGKILL")
    def test_kill_while_waiting_for_upstream(self):
        self.get(0)
        failure = subprocess.run([sys.executable, "-B", "-c", """
import downloads as d, os, signal, sys
from pathlib import Path
d.ROOT = Path(sys.argv[1])
d.QUOTA = d.ROOT / 'quota'
d.PERSIST = True
d.current = lambda _: ('2.0.2', 'a' * 64, 4096)
d.fetch = lambda _: os.kill(os.getpid(), signal.SIGKILL)
d.acquire('windows')
""", self.root], timeout=10)
        self.assertEqual(failure.returncode, -9)
        self.assertEqual(d.inventory(self.root)["used"], self.charge + d.HEADER)
        d.start_cache()
        self.assertEqual(d.inventory(self.root)["used"], self.charge)
        self.assertEqual(self.get(0)[2], self.data)

    def test_quota_file_is_strict_and_empty_folder_is_read_only(self):
        self.assertEqual(d.limit(), 2*self.charge)
        self.assertEqual(d.inventory(self.root / "absent")["used"], 0)
        self.assertFalse(list(self.root.iterdir()))
        for val in ("0", "1", "10 GB", "-300", "123\n456"):
            self.quota.write_text(val)
            with self.assertRaises(ValueError):
                d.limit()
        self.quota.write_text(d.quota_text(64))
        self.assertEqual(d.limit(), 64 << 20)

    def test_refuse_to_clean_links_even_with_a_package_header(self):
        self.get(0)
        foreign = self.root / "external"
        try:
            os.link(self.package(0), foreign)
        except OSError:
            self.skipTest("hardlinks unavailable")
        self.assertEqual(d.clean(self.root), 0)
        self.assertTrue(self.package(0).exists())
        self.assertTrue(foreign.exists())

    @unittest.skipUnless(os.name == "posix", "systemd DynamicUser")
    def test_minimal_image_without_nss_systemd(self):
        from types import SimpleNamespace
        import stat
        entry = SimpleNamespace(st_mode=stat.S_IFDIR | 0o700, st_uid=62345)
        with patch.object(Path, "lstat", return_value=entry), patch("pwd.getpwnam", side_effect=KeyError):
            self.assertTrue(d.web_user(62345))
            self.assertFalse(d.web_user(0))
            self.assertFalse(d.web_user(62346))
            entry.st_mode = stat.S_IFLNK | 0o700
            self.assertFalse(d.web_user(62345))
        entry.st_mode = stat.S_IFDIR | 0o700
        with patch.object(Path, "lstat", return_value=entry), patch("pwd.getpwnam", return_value=SimpleNamespace(pw_uid=33)):
            self.assertFalse(d.web_user(62345))
