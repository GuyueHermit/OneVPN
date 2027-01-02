"""O05. Offline checks on design, immutable observations and censored recovery."""
import collections
import contextlib
import gzip
import io
import itertools
import json
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import experiment as ex


class Design(unittest.TestCase):
    def test_manifest_and_report_never_truncate_previous_runs(self):
        with tempfile.TemporaryDirectory() as folder:
            data, output = Path(folder, "observations"), Path(folder, "existing")
            ex.append(data, self.result(0, "ok", 150, 1))
            for action in ("manifest", "report"):
                output.write_bytes(b"previous run")
                with self.subTest(action=action), patch.object(sys, "argv", [
                        "experiment", action, "--output", str(output), "--suite", "pilot", "--input", str(data)
                ]), self.assertRaises(FileExistsError):
                    ex.main()
                self.assertEqual(output.read_bytes(), b"previous run")

    def test_production_order_and_unchanged_periods(self):
        groups = ex.settings()
        fallback, speed = groups["fallback"], groups["url-test"]
        self.assertEqual(fallback["proxies"], ["Naive HTTPS", "Naive QUIC", "VLESS REALITY Vision",
                                               "AnyTLS", "VLESS XHTTP", "Hysteria 2"])
        self.assertCountEqual(fallback["proxies"], speed["proxies"])
        self.assertEqual((fallback["interval"], speed["interval"], speed["tolerance"]), (30, 60, 15))
        for g in groups.values():
            self.assertEqual((g["timeout"], g["expected-status"], g["lazy"]), (4000, 204, True))

    def test_blocked_attempt_stops_and_is_resumable(self):
        with tempfile.TemporaryDirectory() as folder, contextlib.redirect_stdout(io.StringIO()):
            opts = SimpleNamespace(suite="formal", output=Path(folder, "raw"), seed=270,
                                   input=[], retry_failures=False, id=None, limit=1, shard=0, shards=1,
                                   engine=None, policy=None, network=None, interval=None, fault=None)
            opts.output.touch()
            for expected, outcome in ((2, "blocked"), (1, "timeout"), (0, "ok")):
                with patch.object(ex, "trial", return_value=dict(outcome=outcome, wall_s=1)):
                    self.assertEqual(ex.run_locked(opts, dict(config="example", version=ex.onevpn.VERSION)), expected)
            rows = [r for r in ex.records(opts.output) if r["event"] == "result"]
            self.assertEqual([r["outcome"] for r in rows], ["blocked", "timeout", "ok"])
            self.assertEqual(rows[0]["id"], rows[1]["id"])
            self.assertNotEqual(rows[1]["id"], rows[2]["id"])

    def test_plans(self):
        self.assertEqual(ex.TOTAL, 172800)
        pilot = list(ex.plan("pilot", 270))
        self.assertEqual(len(set(c["id"] for c in pilot)), 480)
        self.assertEqual(len(list(ex.plan("controls", 270))), 2880)
        self.assertTrue(all(c["interval_s"] == {"fallback": 30, "url-test": 60}[c["policy"]] for c in pilot))
        first = list(itertools.islice(ex.plan("formal", 270), 720))
        self.assertEqual(len(set(c["id"] for c in first)), 720)
        self.assertEqual(len(set(c["seed"] for c in first)), 30)
        for _, block in itertools.groupby(first, lambda r: r["repeat"]):
            self.assertEqual(len(set(r["phase"] for r in block)), 1)
        buckets = collections.Counter((r["engine"], r["policy"], r["interval_s"], int(r["phase"]*3))
                                      for r in first)
        self.assertEqual(set(buckets.values()), {10})
        self.assertEqual(first, list(itertools.islice(ex.plan("formal", 270), 720)))
        self.assertNotEqual(first[0]["phase"], next(ex.plan("formal", 271))["phase"])

    def test_shortened_plan_and_additional_cases_preserve_ids_and_phases(self):
        sample = list(ex.plan("sampled", 270))
        self.assertEqual(len(sample), 6000)
        self.assertEqual(len({c["id"] for c in sample}), 6000)
        self.assertEqual(collections.Counter(c["rtt_ms"] for c in sample),
                         {30: 1080, 100: 2880, 200: 960, 300: 1080})
        self.assertEqual(set(collections.Counter(c["id"].rsplit("-", 1)[0] for c in sample).values()), {30})
        self.assertEqual(sample[:30], list(itertools.islice(ex.plan("formal", 270), 30)))
        # Check the full partition without spending time creating 172,800 RNGs on ARM emulation.
        with patch.object(ex, "case", new=lambda *args: args):
            included, other = iter(ex.plan("sampled", 270)), iter(ex.plan("additional", 270))
            groups = ex.settings()
            for item in ex.plan("formal", 270):
                seq = included if ex.sampled(item[2:5], item[5], item[1], item[6], groups) else other
                self.assertEqual(item, next(seq))
            self.assertIsNone(next(included, None))
            self.assertIsNone(next(other, None))

    def result(self, n, outcome, recovery, attempt, config="lab", **more):
        item = ex.case("MIHOMO", "fallback", 100, .5, 20, "disconnect", 30, n, 270)
        return dict(**item, event="result", config=config, attempt=attempt, outcome=outcome,
                    recovery_ms=recovery, **more)

    def test_resume_and_analysis_respect_first_attempt_and_config(self):
        blocked = self.result(0, "blocked", None, 1)
        failed = self.result(0, "timeout", None, 2)
        new = self.result(0, "ok", 200, 3)
        ctrl = self.result(0, "ok", 500, 4, "lab2")
        history = [new, blocked, ctrl, failed, dict(ctrl, event="start", config="lab3")]
        self.assertEqual(ex.finished([blocked], "lab"), set())
        self.assertEqual(ex.finished([failed], "lab"), {failed["id"]})
        self.assertEqual(ex.finished([failed], "lab", retry=True), set())
        self.assertEqual(ex.finished(history, "lab3"), set())
        a, b = ex.aggregate(history)
        self.assertEqual((a["attempts"], a["blocked"], a["timeouts"], a["failures"], a["n"]), (3, 1, 1, 1, 1))
        self.assertIsNone(a["p50_ms"])
        self.assertEqual(b["p50_ms"], 500)

    def test_nearest_rank_does_not_discard_timeouts(self):
        data = [self.result(i, "ok", i, i) if i < 28 else self.result(i, "timeout", None, i)
                for i in range(30)]
        result, = ex.aggregate(data)
        self.assertEqual(result["p50_ms"], 14)
        self.assertIsNone(result["p95_ms"])
        self.assertIsNone(result["p99_ms"])
        self.assertEqual(result["failure_95pct"], [1.85, 21.32])
        self.assertEqual(ex.wilson(0, 30), [0, 11.35])
        self.assertIsNone(ex.wilson(0, 0))
        self.assertEqual(ex.percentile([1, 2, 3, 4], .5), 2)
        self.assertIsNone(ex.percentile([], .5))

    def test_group_rounding_is_independent_of_sample_order(self):
        # Naive running totals on Python 3.10 round the same samples to 0.101 or 0.102.
        for values in ((.100, .100, .102, .104), (.104, .102, .100, .100)):
            rows = [self.result(i, "ok", 100, i, measured_jitter_ms=v, wall_s=v,
                                cpu_s=v, injection_since_start_s=99, cutoff_ms=1000)
                    for i, v in enumerate(values)]
            result, = ex.aggregate(rows)
            for key in ("measured_jitter_ms", "wall_s", "cpu_pct_one_core"):
                self.assertEqual(result[key], .102)

    def test_first_alternate_is_different_from_sustained_and_end_of_recovery(self):
        item = self.result(0, "failed", 1200, 1, sustained_ms=2700, failback_ms=1300,
                           reason="no_priority_return", probe_count=12, probe_bytes=600,
                           injection_since_start_s=5, cutoff_ms=115000, long_interrupted=True,
                           longest_failed_run=3, cpu_s=3, oscillations=2)
        result, = ex.aggregate([item, self.result(1, "timeout", None, 2)])
        self.assertEqual((result["p50_ms"], result["sustained_p50_ms"], result["first_return_p50_ms"]),
                         (1200, 2700, 1300))
        self.assertEqual((result["no_first_return"], result["not_preferred_at_end"], result["no_sustained"]), (1, 1, 1))
        self.assertEqual((result["long_n"], result["long_interrupted"], result["measured_n"]), (1, 1, 1))
        self.assertEqual((result["cpu_pct_one_core"], result["probes_per_min"], result["probe_bytes_per_min"]),
                         (2.5, 6, 300))
        self.assertEqual((result["max_failed_run"], result["oscillations_total"]), (3, 2))

    def test_recover_torn_tail_only(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder, "raw.jsonl")
            row = self.result(0, "timeout", None, 2)
            ex.append(path, row)
            valid = path.read_bytes()
            tail = b'{"event":"result","data":"' + b'z'*70000
            path.write_bytes(valid + tail)
            ex.recover_tail(path)
            self.assertEqual(path.read_bytes(), valid)
            saved, = path.parent.glob("raw.jsonl.partial-*")
            self.assertEqual(saved.read_bytes(), tail)
            path.write_bytes(valid.rstrip())
            ex.recover_tail(path)
            self.assertEqual(path.read_bytes(), valid)
            gz = path.with_suffix(".gz")
            gz.write_bytes(gzip.compress(valid))
            self.assertEqual(list(ex.records(gz)), [row])
            path.write_bytes(b"broken\n" + valid)
            ex.recover_tail(path)
            with self.assertRaises(json.JSONDecodeError):
                list(ex.records(path))
