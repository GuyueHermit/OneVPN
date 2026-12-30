"""O04. Fail closed on unverifiable files; never repeat user-controlled details."""
import contextlib
import io
import json
import os
from pathlib import Path
import signal
import socket
import ssl
import sys
import tempfile
import time
import unittest
from unittest.mock import Mock, patch

from test_v255 import Local, args
import doctor
import exposure
import onevpn
import services as svc


EXAMPLE = dict(schema=1, client="oneclash-windows", scope="lab", transport="pass",
               subscription="pass", request="pass", selection="pass")
SECRET = "https://unit-test.invalid/s/never-print-device-name-192.0.2.54-private-key/"


class ReportTests(unittest.TestCase):
    def test_client_whitelist_and_no_inbound_assumption(self):
        with tempfile.TemporaryDirectory() as folder:
            file = Path(folder) / "result"
            for sample in (dict(EXAMPLE, extra=SECRET), dict(EXAMPLE, client=SECRET), dict(EXAMPLE, schema=True),
                           dict(EXAMPLE, transport=42), dict(EXAMPLE, request={"detail": SECRET}),
                           dict(EXAMPLE, subscription=SECRET), {}, [SECRET], None):
                file.write_text(json.dumps(sample))
                report = doctor.Report()
                doctor.client(report, file)
                data = report.result("test")
                self.assertEqual(data["exit_code"], 1)
                self.assertNotIn(SECRET, str(data))
            for text in (json.dumps(EXAMPLE)[:-1] + ', "request":"pass"}', " " * 4097, "{", SECRET):
                file.write_text(text)
                with self.assertRaises(ValueError):
                    doctor.read_client(file)
            for scope, result, code, inbound in (("lab", "pass", 0, "unknown"), ("public", "pass", 0, "unknown"),
                                                  ("lab", "fail", 1, "unknown"), ("public", "fail", 1, "unknown"),
                                                  ("lab", "warn", 2, "unknown"), ("lab", "unknown", 3, "unknown")):
                report = doctor.Report()
                file.write_text(json.dumps(dict(EXAMPLE, scope=scope, transport=result)))
                doctor.client(report, file)
                data = report.result("test")
                self.assertEqual(code, data["exit_code"])
                self.assertEqual(inbound, next(r["status"] for r in data["checks"] if r["object"] == "inbound"))

    def test_no_client_and_exit_priority_and_fields(self):
        report = doctor.Report()
        doctor.client(report, None)
        self.assertEqual(report.result("test")["exit_code"], 0)
        for level, expected in (("pass", 0), ("na", 0), ("warn", 2), ("unknown", 3), ("fail", 1)):
            report.add(1, "item", "检查项", level, "说明")
            result = report.result("test")
            self.assertEqual(expected, result["exit_code"])
            self.assertEqual(set(result), {"version", "schema", "exit_code", "summary", "checks"})
            for row in result["checks"]:
                self.assertEqual(set(row), {"layer", "name", "object", "status", "impact", "evidence", "next"})
                self.assertTrue(all(row.values()))
        self.assertEqual(result["checks"][0]["status"], "fail")

    def test_cli_failures_and_error_redaction(self):
        def fail(report, app):
            print(SECRET)
            print(SECRET, file=sys.stderr)
            report.test(1, "programs", "test", Mock(side_effect=ValueError(SECRET)), "failed")
        for flags in ([], ["--json"]):
            with patch.object(sys, "argv", ["onevpn", "doctor", *flags]), patch.dict(os.environ), \
                    patch.object(doctor, "local", fail), patch.object(onevpn, "setup_dirs") as dirs, \
                    patch.object(doctor, "network") as net, patch.object(onevpn.deployment, "recover") as recover, \
                    contextlib.redirect_stdout(io.StringIO()) as output, contextlib.redirect_stderr(io.StringIO()) as errors:
                self.assertEqual(onevpn.main(), 1)
                dirs.assert_not_called()
                net.assert_not_called()
                recover.assert_not_called()
                self.assertNotIn(SECRET, output.getvalue() + errors.getvalue())
                self.assertIn("公网可达性尚未验证", output.getvalue())
                if flags:
                    self.assertEqual(json.loads(output.getvalue())["exit_code"], 1)
                else:
                    self.assertIn("失败", output.getvalue())

    def test_section_deadline_redacts_and_keeps_remaining_layers(self):
        def timeout():
            raise doctor.Deadline()
        report = doctor.Report()
        report.section(3, "network", 2, timeout)
        report.section(4, "client", 1, lambda: doctor.client(report, None))
        self.assertEqual(report.result("test")["exit_code"], 3)
        self.assertEqual(report.rows[-1]["layer"], 4)
        self.assertEqual(report.rows[0]["status"], "unknown")

    @unittest.skipUnless(hasattr(signal, "setitimer"), "POSIX deadline")
    def test_actual_alarm(self):
        old = signal.getsignal(signal.SIGALRM)
        with self.assertRaises(doctor.Deadline), doctor.bounded(.01):
            time.sleep(.1)
        self.assertEqual(signal.getsignal(signal.SIGALRM), old)

    def test_limited_resolution_and_direct_probe(self):
        records = [(socket.AF_INET, 0, 0, "", (addr, 443)) for addr in ("127.0.0.1", "10.0.0.1", "1.1.1.1", "8.8.8.8")]
        with patch.object(socket, "getaddrinfo", return_value=records):
            self.assertEqual(doctor.resolve("example.invalid"), {socket.AF_INET: ("1.1.1.1", 443)})
        with patch.object(socket, "socket") as raw, patch.object(ssl, "create_default_context") as ctx:
            conn = ctx.return_value.wrap_socket.return_value.__enter__.return_value
            for response, success in ((b"HTTP/1.1 204 ok\r\n\r\n", True),
                                      (b"HTTP/1.1 302 moved\r\n\r\n", False), (b"x" * 1024, False)):
                conn.recv.reset_mock()
                conn.recv.return_value = response
                self.assertIs(doctor.direct(socket.AF_INET, ("127.0.0.1", 443),
                                            doctor.urlsplit("https://example.invalid/generate_204")), success)
                self.assertLessEqual(conn.recv.call_count, 8)
                self.assertTrue(conn.sendall.call_args.args[0].startswith(b"HEAD /generate_204 "))
            self.assertEqual(raw.call_count, 3)

    def test_one_bad_resolver_and_both_bad_targets(self):
        endpoint = {socket.AF_INET: ("127.0.0.1", 443), socket.AF_INET6: ("::1", 443)}
        for records, ok, expected in (([{}, endpoint], True, 3), ([endpoint, endpoint], False, 1),
                                      ([{}, {}], False, 1), ([endpoint, endpoint], True, 0)):
            report = doctor.Report()
            with patch.object(doctor, "resolve", side_effect=records), patch.object(doctor, "direct", return_value=ok) as direct:
                doctor.network(report)
                self.assertLessEqual(direct.call_count, 4)
            self.assertEqual(report.result("test")["exit_code"], expected)
            self.assertNotIn("127.0.0.1", str(report.rows))


class Checks(Local):
    def test_permission_and_pending_read_only(self):
        with patch.object(sys, "platform", "linux"), patch.object(os, "geteuid", create=True, return_value=1):
            self.assertEqual(doctor.diagnose(args("doctor"), onevpn)["exit_code"], 3)
        self.pending.write_text(SECRET)
        with patch.object(sys, "platform", "linux"), patch.object(os, "geteuid", create=True, return_value=0):
            report = doctor.diagnose(args("doctor"), onevpn)
        self.assertEqual(report["exit_code"], 1)
        self.assertNotIn(SECRET, str(report))
        self.assertEqual(self.pending.read_text(), SECRET)

    def test_rendered_body_and_old_process(self):
        for name, text in self.files().items():
            (self.live / name).write_bytes(text.encode())
        self.assertEqual(doctor.candidate(onevpn, self.cfg, self.cred)[0], "pass")
        (self.live / "clash.yaml").write_text(SECRET)
        self.assertEqual(doctor.candidate(onevpn, self.cfg, self.cred)[0], "fail")
        for status, name, target in (("ok", "match", "pass"), ("stopped", "inactive", "fail"),
                                     ("stale", "credential", "fail"), ("unknown", "access", "unknown")):
            with patch.object(svc, "runtime_state", return_value=(status, name)):
                self.assertEqual(doctor.runtime(svc.CORE)[0], target)

    def test_timer_and_validation_port(self):
        for enabled, active, planned, expected in ((True, True, "next", "pass"), (None, None, None, "unknown"),
                                                  (True, False, "next", "fail"), (True, True, None, "fail")):
            with patch.object(doctor.renewal, "timer_status", return_value=dict(enabled=enabled, active=active, next=planned)):
                self.assertEqual(doctor.schedule()[0], expected)
        with patch.object(svc, "proc_ports", return_value={("tcp", 443): {"x"}}):
            self.assertEqual(doctor.challenge({"cert": SECRET})[0], "na")
            self.assertEqual(doctor.challenge({})[0], "pass")
            self.assertEqual(doctor.challenge({"challenge": "tls"})[0], "warn")

    def test_dry_run_ufw_requires_live_rules(self):
        key, tag = "8443/tcp", "OneVPN-0123456789abcdef"
        record = {"ufw": {key: tag}}
        def rules(name, valid):
            lines = [f":{name}-user-{suffix} - [0:0]" for suffix in ("input", "forward", "output")]
            if valid:
                lines.append(f"-A {name}-user-input -p tcp -m tcp --dport 8443 -j ACCEPT")
            return "\n".join(lines)
        for valid in (True, False):
            with patch.object(Path, "read_text", return_value="IPV6=yes\n"), \
                    patch.object(exposure, "run", side_effect=[f"ufw allow {key} comment {tag}",
                                 rules("ufw", True), rules("ufw6", valid)]) as run:
                issues = exposure.drift(record, readonly=True)
                self.assertEqual(not issues, valid)
                self.assertEqual(run.call_args_list[0].args, ("ufw", "--dry-run", "show", "added"))
