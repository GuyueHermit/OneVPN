"""The worker, resumer, reader and archive must agree about every trial."""
from collections import Counter
import contextlib
import io
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import zipfile

import experiment as ex
import experiment_lab as lab
import experiment_report as report
import focused_trials
import lab_archive
import test_experiment_report270 as baseline


class Recording(unittest.TestCase):
    def setUp(self):
        self.data = baseline.Analysis()
        self.data.setUp()

    def test_all_phases_roundtrip_including_unknown_exceptions_and_retries(self):
        class UnexpectedNameWithSecret(Exception):
            pass

        initial = self.data.start
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            original = root/"run"
            original.mkdir()
            path = original/"trials.jsonl"
            ex.append(path, self.data.environment)
            records = []
            for stage in ex.STAGES:
                for error in (TimeoutError("secret"), ValueError("secret"), UnexpectedNameWithSecret("secret")):
                    blocked = ex.blocked(stage, error)
                    self.assertNotIn("secret", str(blocked).lower())
                    expect = "unclassified" if isinstance(error, UnexpectedNameWithSecret) else type(error).__name__
                    self.assertEqual(blocked["reason"], stage+"_"+expect)
                    records.append(dict(blocked, wall_s=.5))
                records.extend([None, {"reason": "worker_deadline", "wall_s": 30, "outcome": "timeout"},
                                self.data.result, dict(self.data.result, outcome="ok", reason="", sustained_ms=1222,
                                                       requests=[[123, 500, "hy2"], [71000, 71050, "naive-https"]])])
            for i, data in enumerate(records):
                start = dict(initial, attempt=i+1)
                ex.append(path, start)
                if data is None:
                    list(ex.resume_history(path))
                    continue
                row = dict(start, **{k: v for k, v in data.items() if k not in start})
                row.update(event="result")
                ex.append(path, dict(row, flags=ex.issues(row)))
            archive = root/"evidence.zip"
            lab_archive.pack(original, archive)
            with zipfile.ZipFile(archive) as z:
                self.assertIsNone(z.testzip())
                self.assertNotIn(b"secret", z.read(path.name).lower())
                out = root/path.name
                out.write_bytes(z.read(path.name))
            measured = list(report.read_file(out, "formal"))
            self.assertEqual(len(measured), len(records))
            self.assertEqual(Counter(r["outcome"] for r in measured),
                             dict(blocked=len(ex.STAGES)*4, timeout=len(ex.STAGES), failed=len(ex.STAGES), ok=len(ex.STAGES)))
            self.assertEqual([r["attempt"] for r in measured], list(range(1, len(records)+1)))
            first, = report.first_attempts(measured)
            self.assertEqual(first["outcome"], "timeout")
            self.assertEqual(ex.finished(measured, initial["config"]), {initial["id"]})
            self.assertEqual(ex.blocked("secret", UnexpectedNameWithSecret()), dict(outcome="blocked",
                                                                                   reason="worker_unclassified"))
            with self.assertRaises(ValueError):
                report.inspect_result(dict(self.data.result, reason="client_Secret"), initial)

    def test_minimum_target_and_boundary(self):
        for checks, requests, grade in [(0, 0, "insufficient"), (0, 4, "insufficient"), (5, 0, "insufficient"),
                                        (1, 1, "partial"), (4, 3, "partial"), (5, 4, "full"), (7, 6, "full")]:
            warm = lab.warm_counts([(45,)]*checks + [(45.0001,)], [(44, 45, "hy2")]*requests +
                                   [(44, 45, None), (44, 45.0001, "reality")], 0, 45, 48)
            self.assertEqual(warm, dict(warm_probes=checks, warm_requests=requests, warm_ms=45000))
            self.assertEqual(ex.warmup(warm), grade)
            row = dict(self.data.result, **warm)
            if grade == "insufficient":
                with self.assertRaises(ValueError):
                    report.inspect_result(dict(row, outcome="ok", reason=""), self.data.start)
            report.inspect_result(row, self.data.start)
        self.assertEqual(ex.warmup(self.data.result), "unknown")
        self.assertEqual(lab.warm_counts([(33.001,)], [(23, 33, "hy2")], 30, 45, 33),
                         dict(warm_probes=0, warm_requests=1, warm_ms=3000))

    def test_independent_flags_and_old_reader(self):
        old = {k: v for k, v in self.data.environment.items() if k not in ("config", "event")}
        old["binaries"] = {k: v for k, v in old["binaries"].items() if k not in ("hysteria", "xray")}
        previous = ex.settings(previous=True)
        old.update(version="v2.7.0", design=3, groups=previous, profile_digest=ex.digest(previous))
        old.update(config=ex.digest(old), event="environment")
        report.inspect_env(old, "formal")
        current = dict(self.data.result, sustained_ms=None, measured_rtt_ms=100,
                       measured_loss_pct=.5, measured_jitter_ms=20)
        self.assertEqual(ex.issues(current), ["no_priority_return", "no_sustained_alternate"])
        self.assertEqual(ex.issues(dict(current, policy="url-test", outcome="timeout",
                                        reason="no_sustained_alternate")), ["no_sustained_alternate"])
        self.assertEqual(ex.issues(dict(current, fault="all")), ["no_priority_return"])
        with self.assertRaises(ValueError):
            report.inspect_result(dict(current, flags=["no_priority_return"]), self.data.start)
        with self.assertRaises(ValueError):
            report.inspect_env(self.data.environment, "study")
        with tempfile.TemporaryDirectory() as tmp, contextlib.redirect_stdout(io.StringIO()):
            root = Path(tmp)
            path = root/"formal"/"lane-Mf.jsonl.gz"
            path.parent.mkdir()
            import gzip
            import json
            with gzip.open(path, "wt") as out:
                for row in (old, self.data.start, current):
                    print(json.dumps(dict(row, version=old["version"], config=old["config"])), file=out)
            with patch.object(report, "coverage", return_value=0):
                report.report(root, root/"results")
            table = (root/"results"/"warmup.csv").read_text()
            self.assertIn("formal,unknown,1,0,0,1", table)
            self.assertIn("formal,full,0,0,0,0", table)
            self.assertIn("formal,partial,0,0,0,0", table)
            self.assertIn("no_priority_return no_sustained_alternate", (root/"results"/"attempts.csv").read_text())

    def test_recommended_schedule(self):
        for engine in ex.ENGINES:
            for policy, interval in (("fallback", 30), ("url-test", 60)):
                cases = list(focused_trials.cases("recommended-" + policy, engine))
                self.assertEqual({(s["probe"], s["windows"], seed) for s, seed, _ in cases}, {("http", 2, 275)})
                self.assertEqual(len({item["id"] for _, _, item in cases}), 30)
                self.assertEqual({(i["policy"], i["interval_s"]) for _, _, i in cases}, {(policy, interval)})
                self.assertEqual(Counter((i["repeat"], i["fault"]) for _, _, i in cases),
                                 Counter((n, f) for n in range(3) for f in ("loss", "loss", "disconnect",
                                         "disconnect", "all", "vps", "probe", "steady", "tcp", "udp")))

    def test_schedule(self):
        for engine in ex.ENGINES:
            probe = list(focused_trials.cases("probe", engine))
            risk = list(focused_trials.cases("risk", engine))
            self.assertEqual((len(probe), len(risk)), (120, 288))
            self.assertEqual(len({(s["probe"], seed, r["id"]) for s, seed, r in probe+risk}), 408)
            self.assertEqual(Counter((s["probe"], seed) for s, seed, _ in probe),
                             {(p, seed): 30 for p in ("http", "https") for seed in (271, 272)})
            for i in range(0, len(probe), 2):
                self.assertEqual(probe[i][2], probe[i+1][2])
            self.assertEqual(Counter(r["policy"] for _, _, r in risk), {"fallback": 192, "url-test": 96})
            for _, _, row in probe + risk:
                self.assertEqual(row["interval_s"], self.data.group[row["policy"]]["interval"])
