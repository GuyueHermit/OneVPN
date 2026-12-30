"""D03–D08. System data, DNS, TLS and reports are local fixtures."""
from contextlib import redirect_stdout
import io
import json
import os
from pathlib import Path
import socket
import ssl
from types import SimpleNamespace
from unittest.mock import patch

import doctor
import downloads
import onevpn as app
import performance as perf
import profiles as p
import services as svc
from test_v255 import Local, args


class Diagnostics(Local):
    def test_restore_conflicts_and_unreadable_state_are_not_reported_as_success(self):
        self.mock(app, "read_state", return_value=(self.cfg, self.cred))
        self.mock(app.kernel, "read_state", return_value={})
        self.mock(perf, "notice")
        record = self.mock(perf, "record", side_effect=ValueError("conflict"))
        for plan in ([], ["--plan"]):
            with self.assertRaisesRegex(RuntimeError, "未完成恢复"):
                app.inspect_performance(args("performance", "restore", *plan))
        record.side_effect = None
        record.return_value = None
        app.inspect_performance(args("performance", "restore"))
        record.side_effect = PermissionError()
        with self.assertRaises(PermissionError):
            app.inspect_performance(args("performance", "restore"))

    def test_data_and_cache_are_different_volumes(self):
        hi = 2 << 30
        low = 60 << 20
        self.mock(downloads, "directory", return_value=self.root / "empty")
        self.mock(downloads, "limit", return_value=1 << 30)
        inv = self.mock(downloads, "inventory", return_value=dict(used=0, reserved=0))
        for first, second, expected in ((hi, low, "warn"), (low, hi, "warn"), (hi, hi, "pass"),
                                        (hi, downloads.RESERVE+downloads.HEADER, "warn")):
            with patch.object(doctor, "volume", side_effect=[(1, first), (2, second)]):
                status, detail = doctor.cache()
            self.assertEqual(status, expected)
            self.assertIn("数据卷", detail)
            self.assertIn(f"缓存卷可用 {second >> 20} MiB", detail)
        with patch.object(doctor, "volume", return_value=(1, hi)):
            self.assertIn("同卷", doctor.cache()[1])
            inv.return_value = dict(used=hi, reserved=hi)
            self.assertEqual(doctor.cache()[0], "warn")
        with patch.object(doctor, "volume", side_effect=PermissionError()):
            report = doctor.Report()
            self.assertEqual(report.test(2, "disk", "disk", doctor.cache, "disk"), "unknown")

    def test_no_cache_creation_and_systemd_private_directory(self):
        parent = self.root / "cache"
        parent.mkdir()
        root = parent / "packages"
        self.set(downloads, "ROOT", root)
        private = parent / "private" / "packages"
        with patch.object(doctor.shutil, "disk_usage", return_value=SimpleNamespace(free=1234)) as space:
            self.assertEqual(doctor.volume(downloads.directory())[1], 1234)
            space.assert_called_with(parent)
            self.assertFalse(root.exists())
            private.mkdir(parents=True)
            if os.name == "posix":
                root.symlink_to(private)
            self.assertEqual(doctor.volume(downloads.directory())[1], 1234)
            space.assert_called_with(private)
            with patch.object(Path, "lstat", side_effect=PermissionError()):
                with self.assertRaises(PermissionError):
                    doctor.volume(private)

    def test_unknown_or_foreign_cannot_cancel_observed_drop_counts(self):
        ok = {"owner": "owned", "drops": 0}
        dropped = dict(ok, drops=67)
        other = {"owner": "foreign", "drops": 99}
        missing = {"owner": "unknown", "drops": None}
        for rows, want, count in (([ok, ok], "pass", 0), ([ok, missing], "unknown", 0), ([ok, other], "warn", 0),
                                  ([dropped, other, missing], "warn", 67), ([dropped, missing], "warn", 67),
                                  ([dropped, dict(ok, drops=None)], "warn", 67)):
            with patch.object(perf, "udp_observations", return_value=rows):
                status, detail = doctor.udp(self.cfg)
                self.assertEqual(status, want)
                self.assertIn(f"累计丢弃 {count}", detail)
                self.assertIn("未测增量", detail)
                self.assertNotIn("99", detail)

    def test_network_policy_intersection_and_failure_stage(self):
        v4, v6 = socket.AF_INET, socket.AF_INET6
        both = {v4: ("8.8.8.8", 443), v6: ("2001:db8::1", 443)}
        for family, which, addresses, responses, want, evidence in (
                ("ipv4", "google", both, [OSError(), True, False, True], "fail", "连接失败"),
                ("ipv6", "cloudflare", both, [False, False, False, True], "pass", "IPv6 HTTPS 204"),
                ("dual", "google", both, [False, True, True, True], "pass", "HTTP 响应不符"),
                ("ipv4", "cloudflare", both, [True, True, ssl.SSLError(), True], "fail", "TLS 失败"),
                ("ipv4", "cloudflare", {v6: both[v6]}, [True, True], "unknown", "DNS 无可用"),
                ("dual", "google", {}, [], "unknown", "DNS 无可用"),
                ("dual", None, both, [False]*4, "na", "没有自动检测组")):
            report = doctor.Report()
            report.policy = family, p.CHECK_URLS.get(which)
            with patch.object(doctor, "resolve", return_value=addresses), \
                    patch.object(doctor, "direct", side_effect=responses) as probe:
                doctor.network(report)
            self.assertEqual(probe.call_count, len(responses))
            row = next(r for r in report.rows if r["object"] == "egress.probe")
            self.assertEqual(row["status"], want)
            self.assertIn(evidence, row["evidence"])
            self.assertNotIn("8.8.8.8", str(report.rows))

    def test_client_evidence_dated_and_anonymous(self):
        data = dict(schema=1, client="shadowrocket", scope="public", client_version="2.8.1",
                    run_id="a"*16, core_version="1.19.36", **dict.fromkeys(doctor.CLIENT_FIELDS, "pass"))
        now = 1900000000
        self.mock(doctor.time, "time", return_value=now)
        path = self.root / "report.json"
        for stamp, changed, status, note in ((None, None, "unknown", "时效未知"),
                                             (now + 1, None, "unknown", "校时"),
                                             (now - 86401, None, "unknown", "超过 24"),
                                             (now - 2, now-1, "unknown", "早于"),
                                             (now - 30, now-60, "pass", "距今")):
            path.write_text(json.dumps(data if stamp is None else dict(data, measured_at=stamp)))
            report = doctor.Report()
            report.changed_at = changed
            doctor.client(report, path)
            rows = {r["object"]: r for r in report.rows}
            self.assertEqual(rows["inbound"]["status"], status)
            self.assertIn(note, rows["client.scope"]["evidence"])
        for extra in (dict(measured_at=True), dict(client_version="https://invalid"),
                      dict(core_version="192.0.2.7"), dict(run_id="a"*32), dict(path="secret")):
            path.write_text(json.dumps(dict(data, **extra)))
            with self.assertRaises(ValueError):
                doctor.read_client(path)
        path.write_text(json.dumps(dict(data, scope="lab", measured_at=now)))
        report = doctor.Report()
        doctor.client(report, path)
        self.assertEqual(report.result("v")["summary"].split("，")[-1], "公网可达性尚未验证")


class Pairing(Local):
    def test_private_portal_url_and_aggregate_are_never_saved(self):
        url = "https://onevpn.test:17443/s/" + "a"*43 + "/clash.yaml"
        for bad in ("http" + url[5:], url+"?test=1", url.replace("/s/", "/old/"),
                    url.replace("onevpn", "test@onevpn"), url[:-4]+"old"):
            with self.assertRaises(ValueError):
                perf.portal_target(bad)
        def row(target, size, family="dual", port=None):
            return dict(cache="no-store", http="1.1", bytes=size,
                        ok=True, first_ms=100, total_ms=200)
        with patch.object(perf, "timed_download", side_effect=row) as probe:
            data = perf.baseline("ipv4", 3)
            self.assertEqual(data["summary"]["bytes"], 3 << 20)
            result = perf.paired(data, 7890, "stable", "unknown", url)
            self.assertEqual(result["summary"]["portal"]["bytes"], 6 << 20)
            self.assertEqual(result["summary"]["proxy"]["bytes"], 3 << 20)
            self.assertTrue(result["within_window"])
            self.assertEqual(probe.call_count, 9)
            self.assertEqual(probe.call_args_list[-1].args[0], perf.SPEED_TARGETS[-1][1])
            self.assertEqual(probe.call_args_list[-1].kwargs["port"], 7890)
            self.assertIn("/speed?sample=", probe.call_args_list[-2].args[0])
            self.assertNotIn("a"*43, json.dumps(result))
            self.assertNotIn("onevpn.test", json.dumps(result))
        path = self.root / "file"
        path.write_text(json.dumps(dict(data, summary={"injected": "not-a-summary"})))
        self.assertEqual(perf.read_baseline(path), data)
        for bad in (dict(data, started=data["started"]-1000), dict(data, run_id="private token"),
                    dict(data, server=[dict(data["server"][0], host="example")]),
                    dict(data, server=[dict(data["server"][0], first_ms=float("nan"))])):
            path.write_text(json.dumps(bad))
            with self.assertRaises(ValueError):
                perf.read_baseline(path)

    def test_median_nearest_rank_bytes_and_errors(self):
        rows = [dict(ok=i != 0, bytes=100 if i else 32, first_ms=i, total_ms=2*i) for i in range(21)]
        self.assertEqual(perf.statistics_for(rows), dict(attempts=21, failed=1, bytes=2032,
                                                         first_ms=dict(median=10.5, p95=19),
                                                         total_ms=dict(median=21, p95=38)))
        self.assertIsNone(perf.statistics_for([rows[0]])["first_ms"])

    def test_no_network_on_implicit_flags_or_bad_baseline(self):
        import sys
        with patch.object(perf, "timed_download") as transfer, patch.object(perf, "speed") as speed, \
                patch.object(sys, "stderr", io.StringIO()):
            for flags in ([], ["--compare", "missing"], ["--repeat", "10"],
                          ["--proxy-port", "7890", "--compare", str(self.root / "none"), "--mode", "fast"]):
                with patch.object(sys, "argv", ["tool", *flags]), self.assertRaises(SystemExit):
                    perf.main()
            transfer.assert_not_called()
            speed.assert_not_called()
