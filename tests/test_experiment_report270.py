"""O05. Preserve failed attempts, validate inputs, match controls and account for open bounds."""
import contextlib
import gzip
import io
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import experiment as ex
import experiment_report as ar


class Analysis(unittest.TestCase):
    def setUp(self):
        self.group = ex.settings()
        self.environment = dict(arch="x86_64", binaries={k: "a"*64 for k in (*ex.ENGINES, "SB", "CADDY", "hysteria", "xray")},
                                cpus=3, design=ex.DESIGN, formal_trials=ex.TOTAL, groups=self.group,
                                kernel="6.1.0-59-cloud-amd64", limits=ex.LIMITS, profile_digest=ex.digest(self.group),
                                python="3.11.2", seed=270, version=ex.onevpn.VERSION, worker_sha256="e"*64)
        self.environment.update(event="environment", config=ex.digest(self.environment))
        self.case = ex.case("MIHOMO", "fallback", 100, .5, 20, "disconnect", 30, 7, 270)
        self.start = dict(**self.case, event="start", attempt=10, config=self.environment["config"],
                          version=ex.onevpn.VERSION)
        self.result = dict(self.start, event="result", outcome="failed", reason="no_priority_return",
                           calibration_n=1000, wall_s=150, victim="naive-https", targets=["naive-https"],
                           long_route="naive-https", long_interrupted=True, probes=[[0, "naive-https", 64]],
                           probe_count=1, probe_bytes=64, resources=[[1, .1, 100]], decisions=[],
                           requests=[[500, 550, "reality"], [71000, 71050, "naive-https"], [80000, 81000, "hy2"]],
                           effective_ms=1, restored_ms=68000, cutoff_ms=134000, injection_since_start_s=11,
                           phase_since_probe_ms=35000, failback_ms=3050, recovery_ms=550, cpu_s=.1)

    def test_strict_inputs_and_censored_failback(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder)/"input.jsonl.gz"
            def read(*rows):
                path.write_bytes(gzip.compress("".join(json.dumps(r)+"\n" for r in rows).encode()))
                return list(ar.read_file(path, "formal"))
            rows = read(self.environment, self.start, self.result)
            row, = ar.groups("formal", rows)
            self.assertEqual((row["p50_ms"], row["returned_then_left"], row["probe_phase_overdue"]), (550, 1, 1))
            self.assertEqual((row["long_affected"], row["lost_affected"]), (1, 1))
            for change in ({"cutoff_ms": 70000}, {"probes": []}, {"attempt": 55}, {"private": "example"},
                           {"targets": ["unknown"]}, {"long_route": "invalid"}, {"wall_s": float("inf")}):
                with self.assertRaises(ValueError):
                    read(self.environment, self.start, dict(self.result, **change))
            for args in ((self.environment, self.start), (self.environment, self.result),
                         (dict(self.environment, seed=5), self.start, self.result),
                         (self.environment, dict(self.start, phase=.01), self.result)):
                with self.assertRaises(ValueError):
                    read(*args)

    def test_resume_after_interrupted_write_keeps_both_attempts_and_the_torn_line(self):
        with tempfile.TemporaryDirectory() as folder, contextlib.redirect_stdout(io.StringIO()):
            root = Path(folder)
            lane = root/"lane.jsonl"
            ex.append(lane, self.environment)
            ex.append(lane, self.start)
            torn = b'{"event":"result","config":"partial'
            with lane.open("ab") as stream:
                stream.write(torn)
            ex.recover_tail(lane)
            part, = root.glob("lane.jsonl.partial-*")
            self.assertEqual(part.read_bytes(), torn)
            opts = SimpleNamespace(suite="formal", output=lane, seed=270, input=[], retry_failures=False,
                                   id=[self.start["id"]], limit=1, shard=0, shards=1, engine=None, policy=None,
                                   network=None, interval=None, fault=None)
            env = {k: v for k, v in self.environment.items() if k != "event"}
            blocked = dict(self.start, event="result", outcome="blocked", reason="runner_interrupted", wall_s=None)
            with patch.object(ex, "trial", return_value=dict(outcome="timeout", reason="worker_deadline", wall_s=4)):
                self.assertEqual(ex.run_locked(opts, env), 1)
            resumed = list(ar.read_file(lane, "formal"))
            self.assertEqual(resumed[0], blocked)
            for bad in (dict(blocked, wall_s=0), dict(blocked, outcome="ok"), dict(blocked, private="hidden")):
                with self.assertRaises(ValueError):
                    ar.inspect_result(bad, self.start)
            result, = ar.groups("formal", resumed)
            self.assertEqual((result["attempts"], result["blocked"], result["timeouts"], result["n"]), (2, 1, 1, 1))
            self.assertEqual(result["wall_s"], 4)
            self.assertEqual(list(ex.resume_history(lane)), list(ex.records(lane)))
            self.assertEqual(list(ar.read_file(lane, "formal")), resumed)

    def test_initial_burst_and_delayed_controller_sample(self):
        row = dict(self.result, resources=[[0, 0, 130], [5, 1.0, 120], [65, 1.6, 125]],
                   probes=[[-10000, "hy2", 512], [0, "reality", 400]],
                   decisions=[[90, "hy2", {"naive-https": 0}], [93, "hy2", {"naive-https": 120}]])
        trimmed = ar.trace_summary(row)
        self.assertAlmostEqual(trimmed["trimmed_cpu_pct"], 1)
        self.assertEqual(trimmed["trimmed_bytes_per_min"], 400)
        self.assertEqual(trimmed["preferred_delay_ms"], 0)
        self.assertNotIn("preferred_delay_ms", ar.trace_summary(dict(row, decisions=row["decisions"][1:])))

    def test_recheck_only_flags_timing_and_preserves_the_initial_failure(self):
        row = dict(self.result, requests=[[2, 1100, None], [1, 1101, None], [1752, 1800, "hy2"]],
                   measured_rtt_ms=105, measured_jitter_ms=25, resources=[[0, 0, 1], [2.5, 1, 1]])
        self.assertEqual(ar.timing_checks(row)["timing_flags"], "")
        first = dict(row, measured_rtt_ms=106, measured_jitter_ms=26,
                     resources=[[0, 0, 1], [2.51, 1, 1]], requests=[[1, 1, "hy2"], [1752, 1800, "hy2"]])
        first.update(ar.trace_summary(first))
        self.assertEqual(first["timing_flags"], "rtt jitter sampling requests")
        later = dict(row, attempt=20, outcome="ok", reason="", **ar.trace_summary(row))
        checks = list(ar.rechecks("formal", [later, first]))
        self.assertEqual([(r["primary"], r["outcome"]) for r in checks], [(True, "failed"), (False, "ok")])
        self.assertEqual(ar.first_attempts([later, first]), [first])
        self.assertEqual(list(ar.rechecks("formal", [later])), [])

    def test_intervals_and_order_statistics(self):
        self.assertEqual(ar.quantile_bounds(list(range(1, 31)), .5), [10, 21])
        self.assertEqual(ar.quantile_bounds(list(range(1, 31)), .95), [26, None])
        self.assertEqual(ar.quantile_bounds([100]*29+[None], .99), [100, None])
        self.assertEqual(ar.quantile_bounds([None]*30, .5), [None, None])
        self.assertEqual(ar.quantile_bounds([], .5), [None, None])

    def test_no_substitution_across_versions_pilot_and_control(self):
        base = dict(cohort="formal", config="lab", n=30, measured_n=30, group="key-i30", policy="fallback",
                    interval_s=30, failures=0, false_switches_total=0, p95_ms=25000, probe_bytes_per_min=3500,
                    cpu_pct_one_core=5, peak_rss_mib=125)
        alt = dict(base, group="key-i15", interval_s=15, p95_ms=14000, probe_bytes_per_min=5900)
        result, = ar.pairs([base, alt])
        self.assertEqual(result["p95_improvement_pct"], 44)
        self.assertEqual(result["missed"], "probe_byte_increase_pct")
        self.assertFalse(result["passes_point_estimates"])
        for replacement in ({"config": "other"}, {"cohort": "pilot"}, {"n": 29}, {"group": "other-i15"}):
            self.assertEqual(list(ar.pairs([base, dict(alt, **replacement)])), [])
        missing, = ar.pairs([base, dict(alt, measured_n=0, false_switches_total=None, p95_ms=None)])
        self.assertFalse(missing["passes_point_estimates"])
        self.assertIn("incomplete_measurements", missing["missed"])

    def test_complement_includes_blocked_and_excludes_timeout(self):
        rows = [self.case, dict(self.case, id="blocked"), dict(self.case, id="new")]
        data = [dict(self.start, outcome=outcome, attempt=i) for i, outcome in enumerate(("blocked", "timeout", "ok"))]
        data.append(dict(self.start, outcome="blocked", attempt=5, id="blocked"))
        first, = ar.first_attempts(data)
        self.assertEqual(first["outcome"], "timeout")
        with tempfile.TemporaryDirectory() as folder, patch.object(ex, "plan", return_value=iter(rows)), \
                patch.object(ex, "TOTAL", len(rows)):
            first["wall_s"] = 90
            self.assertEqual(ar.coverage(Path(folder), [first]), 2)
            self.assertEqual(list(ex.records(Path(folder)/"remaining.jsonl.gz")), rows[1:])
