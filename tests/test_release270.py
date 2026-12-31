"""O06. Offline checks for safe packaging, test entry points and upstream compatibility."""
import contextlib
import hashlib
import io
import json
from pathlib import Path
import sys
import tempfile
import types
import unittest
from unittest.mock import patch
import zipfile

import downloads
import onevpn
import upstream
import verify
from tools import distribution


class Packaging(unittest.TestCase):
    def test_release_files_and_documented_digest(self):
        scripts = distribution.release_files()
        self.assertEqual(set(scripts), {"install.sh", "OneVPN.sh"})
        self.assertEqual(scripts["OneVPN.sh"].count(b"# BUNDLE_MODULES"), 0)
        checksum = hashlib.sha256(scripts["OneVPN.sh"]).hexdigest().encode("ascii")
        self.assertEqual(scripts["install.sh"].count(checksum), 1)
        for name in onevpn.MODULES:
            self.assertIn(('"$src/' + name + '"').encode(), scripts["OneVPN.sh"])

    def test_archive_is_repeatable_and_uses_exact_source_bytes(self):
        files = {"install.sh": b"launch\n", "OneVPN.sh": b"main\n", ".gitignore": b"cache\n"}
        data = distribution.archive(files.items(), files)
        self.assertEqual(data, distribution.archive(files.items(), files))
        prefix = "OneVPN-" + onevpn.VERSION[1:] + "/"
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            self.assertIsNone(archive.testzip())
            for name, body in files.items():
                self.assertEqual(archive.read(prefix + name), body)
                info = archive.getinfo(prefix + name)
                self.assertEqual(info.external_attr >> 16, 0o100755 if name.endswith(".sh") else 0o100644)
                self.assertEqual(info.date_time, (2020, 1, 1, 0, 0, 0))

    def test_archive_rejects_private_files_mismatches_and_traversal(self):
        scripts = {"install.sh": b"one"}
        for name in ("../note", "key.pem", "log/file.key", "state.json", "private/server.json",
                     "/other", "dist/out.txt", "summary.zip", "x\\y", "file:stream", "install.sh"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                distribution.archive([*scripts.items(), (name, b"x")], scripts)
        with self.assertRaises(ValueError):
            distribution.archive([("install.sh", b"different")], scripts)
        with self.assertRaises(ValueError):
            distribution.archive([], scripts)

    def test_package_unchanged_artifact_is_reused_different_one_refused(self):
        scripts = {"install.sh": b"one", "OneVPN.sh": b"two"}
        with tempfile.TemporaryDirectory() as tmp, contextlib.redirect_stdout(io.StringIO()), \
                patch.object(distribution, "release_files", side_effect=scripts.copy), \
                patch.object(distribution, "git_files", side_effect=scripts.items):
            folder = Path(tmp)
            distribution.package(folder)
            targets = {p.name: p.stat().st_mtime_ns for p in folder.iterdir()}
            self.assertEqual(set(targets), {"install.sh", "OneVPN.sh", "OneVPN.zip", "SHA256SUMS"})
            distribution.package(folder)
            self.assertEqual(targets, {p.name: p.stat().st_mtime_ns for p in folder.iterdir()})
            for line in (folder / "SHA256SUMS").read_text().splitlines():
                sha, name = line.split()
                self.assertEqual(sha, hashlib.sha256((folder / name).read_bytes()).hexdigest())
            (folder / "OneVPN.sh").write_bytes(b"other")
            with self.assertRaises(ValueError):
                distribution.package(folder)
            self.assertEqual((folder / "OneVPN.sh").read_bytes(), b"other")

    def test_required_offline_and_integration_entry_points(self):
        def plan(group):
            return [row[0] for row in verify.cases(types.SimpleNamespace(group=group))]
        self.assertIn("bundle", plan("fast"))
        self.assertIn("offline", plan("fast"))
        for browser in ("chromium", "webkit", "firefox"):
            for name in ("portal_browser", "portal_transfer", "portal_cache"):
                self.assertIn(name + "." + browser, plan("browser"))
        for engine in ("MIHOMO", "CONCORD"):
            for name in ("smoke", "selection", "failover", "routing", "rule_mirror", "cold_rules"):
                self.assertIn(name + "." + engine, plan("engine"))
        self.assertIn("dns_failover", plan("engine"))
        missing = {p.stem[:-3] for p in Path(__file__).parent.glob("*_vm.py")} - set(verify.VM_CASES)
        self.assertFalse(missing)
        with patch.dict("os.environ", {"CONCORD": ""}):
            self.assertTrue(verify.missing("CONCORD"))

    def test_upstream_forwards_options_immediately_after_group(self):
        child = ["--rules", "--output", "live rules.json"]
        for options in ([], ["--json", "report.json"]):
            args = verify.parse_args(["upstream", *options, "--", *child])
            self.assertEqual(args.json, Path("report.json") if options else None)
            _, command, _, _ = next(verify.cases(args))
            self.assertEqual(command, (*verify.PY, "tests/upstream.py", *child))

    def test_vm_and_long_keep_child_options_separate(self):
        args = verify.parse_args(["long", "--", "--disposable-qemu", "--seed", "275"])
        self.assertFalse(args.disposable_qemu)
        self.assertEqual(args.operation, ["--disposable-qemu", "--seed", "275"])
        args = verify.parse_args(["vm", "--disposable-qemu", "--case", "changes", "--",
                                  "stage", "policy", "hop-first"])
        self.assertTrue(args.disposable_qemu)
        self.assertEqual(args.case, "changes")
        self.assertEqual(args.operation, ["stage", "policy", "hop-first"])

    def test_gate_rejects_unseparated_and_unsupported_child_options(self):
        for argv in (["upstream", "--rules"], ["fast", "--", "--rules"],
                     ["long", "--dispos"], ["vm", "--case", "changes", "stage"]):
            with self.subTest(argv=argv), contextlib.redirect_stderr(io.StringIO()), \
                    self.assertRaises(SystemExit) as result:
                verify.parse_args(argv)
            self.assertEqual(result.exception.code, 2)

    def test_upstream_metadata_one_request_per_repo_no_automatic_body_download(self):
        with patch.object(upstream, "inspect", return_value={"tag_name": "v1.3.6"}) as read, \
                patch.object(downloads, "asset_info", return_value=("1.3.6", "0"*64, 100)), \
                patch.object(downloads, "fetch") as get:
            rows = list(upstream.packages(sorted(downloads.CLIENTS), [], False))
            self.assertEqual((len(rows), read.call_count), (55, 7))
            self.assertTrue(all(row["body"] == "not_run" and row["status"] == "passed" for row in rows))
            get.assert_not_called()

    def test_missing_fixture_and_ineligible_host_are_reported_without_child_output(self):
        for args, calls in ((["upstream"], 1), (["vm", "--case", "deployment"], 0), (["long"], 0)):
            with self.subTest(args=args), tempfile.TemporaryDirectory() as tmp, \
                    patch.dict("os.environ", {"GITHUB_ACTIONS": "true"}), \
                    patch.object(verify.os, "chdir"), \
                    patch.object(sys, "argv", ["verify", *args, "--json", str(Path(tmp, "gate.json"))]), \
                    patch.object(verify, "missing", return_value=False), \
                    patch.object(verify.subprocess, "run", return_value=types.SimpleNamespace(
                        returncode=2, stdout=b"private marker")) as run, \
                    contextlib.redirect_stdout(io.StringIO()) as stdout, \
                    contextlib.redirect_stderr(io.StringIO()) as stderr:
                self.assertEqual(verify.main(), 2)
                self.assertEqual(run.call_count, calls)
                data = Path(tmp, "gate.json").read_text()
                self.assertNotIn("private marker", data + stdout.getvalue() + stderr.getvalue())
                self.assertEqual(json.loads(data)["summary"]["blocked"], 1)

    def test_upstream_damaged_local_package_and_missing_metadata(self):
        key = "android-oneclash-arm64"
        filename = downloads.CLIENTS[key][1].format("1.3.6")
        with tempfile.TemporaryDirectory() as tmp, patch.object(upstream, "inspect", return_value={}) as read, \
                patch.object(downloads, "asset_info", return_value=("1.3.6", "0"*64, 4)), \
                patch.object(downloads, "fetch") as fetch:
            folder = Path(tmp)
            (folder / filename).write_bytes(downloads.APK)
            item, = upstream.packages([key], [folder], True)
            self.assertEqual(item["status"], "failed")
            read.return_value = "HTTPError"
            item, = upstream.packages([key], [folder], True)
            self.assertEqual(item["status"], "blocked")
            fetch.assert_not_called()
