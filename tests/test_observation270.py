"""B07, B08, B10. Service data is synthetic, clocks do not depend on when CI runs."""
import json
from unittest.mock import patch

from test_v255 import Local, config, app, renewal, svc, args
import performance as perf


class UDP(Local):
    def test_b07_naive_transport_requires_the_actual_port(self):
        cfg = config("--only", "reality,naive", "--port", "naive=23042")
        self.mock(svc, "proc_ports", return_value={("udp", 23042): {"182"}})
        self.mock(svc, "service_sockets", return_value={"182"})
        self.assertEqual(perf.transports(cfg)["quic"], ["Naive QUIC"])
        self.assertEqual(perf.transports(cfg)["naive_https"], "missing")
        self.assertEqual(perf.transports(cfg)["naive_quic"], "owned")
        self.assertFalse(perf.transports(cfg)["web_h3"])
        self.assertTrue(perf.transports(dict(cfg, web_h3=True))["web_h3"])
        cfg.pop("naive_port")
        self.assertFalse(perf.transports(cfg)["quic"])
        self.assertEqual(perf.transports(cfg)["naive_quic"], "disabled")
        self.assertFalse(perf.transports(config("--only", "reality"))["quic"])
        self.assertEqual(perf.transports(config("--mode", "lite"))["quic"], ["hy2"])

    def test_b08_udp_is_derived_from_listeners_not_tuning(self):
        cfg = config("--mode", "full", "--port", "naive=21112", "--hy2-hop", "23000-23007")
        self.mock(svc, "service_sockets", return_value={"10"})
        def rows(*cmd):
            if "-4" in cmd:
                return ("UNCONN 0 0 0.0.0.0:21112 0.0.0.0:* ino:10 sk:ab skmem:(r3,rb456,t2,tb789,f0,w0,o0,bl0,d9)\n"
                        "UNCONN 0 0 0.0.0.0:21112 0.0.0.0:* ino:22 sk:cd skmem:(r8,rb77,t2,tb888,f0,w0,o0,bl0,d4)")
            return "UNCONN 0 0 [::]:443 [::]:* ino:10 sk:ac skmem:(r0,rb77,t0,tb888,f0,w0,o0,bl0,d0)"
        self.mock(perf, "run", side_effect=rows)
        report = perf.udp_observations(cfg)
        self.assertEqual({r["protocol"] for r in report}, {"hy2", "tuic", "ss", "naive", "wg", "ovpn"})
        self.assertFalse(any(23000 <= r["port"] <= 23007 for r in report))
        own, other = [r for r in report if r["protocol"] == "naive"]
        self.assertEqual((own["family"], own["owner"], own["drops"]), (4, "owned", 9))
        self.assertEqual((own["rx"], own["rx_limit"], own["tx"], own["tx_limit"]), (3, 456, 2, 789))
        self.assertEqual((other["owner"], other["drops"]), ("foreign", 4))
        self.assertEqual(next(r for r in report if r["protocol"] == "hy2")["family"], 6)
        self.assertIsNone(next(r for r in report if r["protocol"] == "wg")["drops"])
        with patch.object(perf, "record", return_value={}):
            self.assertFalse(perf.plan(dict(nodes=["naive", "ss", "ovpn", "wg"]))[0])

    def test_b08_unavailable_observations_and_rollback(self):
        self.mock(svc, "service_sockets", side_effect=PermissionError)
        cfg = config("--only", "hy2")
        with patch.object(perf, "run", return_value=""):
            self.assertIsNone(perf.udp_observations(cfg)[0]["drops"])
        with patch.object(perf, "run", return_value="UNCONN 0 0 *:443 *:* skmem:(r0,rb1,t0,tb1,f0,d0)"):
            self.assertEqual(perf.udp_observations(cfg)[0]["owner"], "unknown")
        before = {k: 8 for k in perf.FIELDS}
        after = {k: 1 for k in perf.FIELDS}
        self.assertIsNone(perf.delta(("boot", {"Udp": before}), ("boot", {"Udp": after}))["Udp"]["InErrors"])


class Staleness(Local):
    def setUp(self):
        super().setUp()
        self.now = 2_000_000_000
        self.mock(renewal.time, "time", return_value=self.now)
        self.mock(renewal, "uptime", return_value=86400)
        self.mock(renewal.ssl, "cert_time_to_seconds", return_value=self.now + 3600*72)
        self.mock(renewal, "service_result", return_value="ok")

    def write(self, age, **extra):
        obj = dict(last=self.now-age, success=self.now-age, failures=0, state="ok",
                   host=self.cfg["host"], external=False)
        obj.update(extra)
        (self.root / "renewal.json").write_text(json.dumps(obj))

    def test_b10_exact_thresholds_and_boot_grace(self):
        for age, expected in ((0, "fresh"), (renewal.DUE, "fresh"), (renewal.DUE+1, "overdue"),
                              (renewal.SEVERE, "overdue"), (renewal.SEVERE+1, "severe"), (-90, "clock")):
            self.write(age)
            self.assertEqual(renewal.freshness(self.root, self.cfg, renewal.read(self.root, self.cfg)), expected)
        self.write(2*86400)
        self.assertIn("严重逾期", renewal.report(self.root, self.cfg, "test", app.RENEW))
        with patch.object(renewal, "uptime", return_value=300):
            self.assertEqual(renewal.freshness(self.root, self.cfg, renewal.read(self.root, self.cfg)), "catchup")
            self.write(2*86400, failures=1, state="failed")
            self.assertTrue(renewal.report(self.root, self.cfg, "test", app.RENEW))
        with renewal.track(self.root, lambda: (self.cfg, self.cred)):
            pass
        self.assertFalse(renewal.report(self.root, self.cfg, "test", app.RENEW))

    def test_b10_first_install_and_timer(self):
        self.assertEqual(renewal.freshness(self.root, self.cfg, {}), "unknown")
        self.assertIn("无法确认时效", renewal.report(self.root, self.cfg, "test", app.RENEW))
        renewal.mark_start(self.root, self.cfg)
        self.assertEqual(renewal.freshness(self.root, self.cfg, {}), "first")
        with patch.object(renewal.time, "time", return_value=self.now+renewal.SEVERE+1):
            self.assertEqual(renewal.freshness(self.root, self.cfg, {}), "severe")
        with patch.object(renewal.subprocess, "check_output",
                          return_value="ActiveState=active\nUnitFileState=disabled\nNextElapseUSecRealtime=n/a\n"):
            timer = renewal.timer_status(app.TIMER)
            self.assertFalse(timer["enabled"])
            self.assertIsNone(timer["next"])
            self.assertIn("定时器", renewal.report(self.root, self.cfg, "test", app.RENEW, timer=timer))

    def test_b10_bad_history_and_time_rollback(self):
        self.write(-90)
        self.assertIn("时钟", renewal.report(self.root, self.cfg, "test", app.RENEW))
        self.write(100, last=10**40)
        self.assertIn("无法读取", renewal.report(self.root, self.cfg, "test", app.RENEW))
