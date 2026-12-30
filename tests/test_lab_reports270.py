"""O05. Test data format and charts independently of any measurements."""
import copy
import io
import json
from pathlib import Path
import tempfile
import unittest
import xml.etree.ElementTree as xml
import zipfile

import experiment
import lab_archive
import lab_charts
import selection_followup
import tolerance
import soak_report as lab


class Series(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.input = self.root / "soak.jsonl"
        self.ops = self.root / "activity"
        self.ops.write_text("1040 cache start\n1050 cache end 0\n1110 device start\n1118 device end 0\n")
        process = dict(pid=4, rss_KiB=30000, cpu_s=.2, fd=12)
        self.rows = [dict(at=1000+i*60, elapsed_s=i*60, operation=op, complete=i == 3,
                          ok=1+i*20, failed=int(i >= 2), reconnects=int(i >= 2), subscription=True,
                          errors_total=0, free_MiB=15000-i, web=dict(process), core=dict(process),
                          renewal=dict(state="ok", last=1000, success=1000, failures=0, freshness="fresh"))
                     for i, op in enumerate(("steady", "cache", "device", "steady"))]
        for row in self.rows[2:]:
            row["core"]["pid"] = 7
        self.rows[-1]["core"]["cpu_s"] = .8

    def prepare(self):
        self.input.write_text("".join(json.dumps(r)+"\n" for r in self.rows))
        return lab.samples(self.input)

    def test_interval_does_not_splice_cpu_counters_across_restart(self):
        rows, actions = self.prepare(), lab.activities(self.ops)
        data, parts = lab.summary(rows, actions)
        self.assertEqual(data["core"]["pid_transitions"], 1)
        self.assertEqual(data["core"]["cpu_observed_s"], 120)
        self.assertIsNone(parts[1]["core_cpu_pct_one_core"])
        self.assertEqual(parts[2]["core_cpu_pct_one_core"], 1)
        self.assertEqual(data["by_interval"]["device"]["failed"], 1)
        self.assertEqual(data["by_interval"]["steady"]["ok"], 21)
        self.assertEqual(data["renewal_success"], [1000])
        lab_charts.stability(rows, actions).save(self.root / "soak.svg")
        self.assertTrue(xml.parse(self.root / "soak.svg").getroot().tag.endswith("svg"))
        lab.report(self.root, self.root / "results")
        self.assertEqual(json.loads((self.root / "results/summary.json").read_text()), data)
        with self.assertRaises(FileExistsError):
            lab.report(self.root, self.root / "results")

    def test_rejects_incomplete_run_private_fields_or_broken_counters(self):
        for change in ({"complete": False}, {"ok": 0}, {"subscription": "token"},
                       {"client": "address"}, {"web": dict(self.rows[0]["web"], name="device")}):
            saved = copy.deepcopy(self.rows)
            self.rows[-1].update(change)
            with self.subTest(key=next(iter(change))), self.assertRaises(ValueError):
                self.prepare()
            self.rows = saved
        for line in ("1 cache start", "3 cache end 1", "2 device start\n1 device end 0",
                     "1 token start\n2 token end 1"):
            self.ops.write_text(line + "\n")
            with self.assertRaises(ValueError):
                lab.activities(self.ops)

    def test_selection_requires_both_seeds_and_does_not_replace_missing_quantiles(self):
        rows = [dict(engine=engine, policy=policy, cohort=cohort, interval_s=str(i),
                     fault="disconnect", rtt_ms="100", loss_pct="0.5", jitter_ms="20",
                     n="30", measured_n="30", p95_ms=str(i*1000), probe_bytes_per_min=str(66000/i))
                for engine in ("MIHOMO", "CONCORD") for policy in ("fallback", "url-test")
                for i in lab_charts.INTERVALS for cohort in ("formal", "repeat")]
        for source in (rows[:-1], rows+[rows[0]], rows[:-1]+[dict(rows[-1], n="29")]):
            with self.assertRaises(ValueError):
                lab_charts.selection(source)
        rows[0]["p95_ms"] = ""
        out = self.root / "compare.svg"
        lab_charts.selection(rows).save(out)
        root = xml.parse(out).getroot()
        self.assertIn("—", list(root.itertext()))
        self.assertNotIn("script", {el.tag.split("}")[-1] for el in root.iter()})

    def test_extended_windows_use_only_completed_post_repair_responses(self):
        row = dict(engine="MIHOMO", fault="disconnect", id="control", attempt=1, phase=.2, outcome="ok",
                   reason="", restored_ms=68000, cutoff_ms=254000, interval_s=30,
                   requests=[[67000, 69000, "naive-https"], [97000, 97500, "naive-quic"],
                             [102000, 104000, None], [132000, 135000, "naive-https"],
                             [187000, 188000, "hy2"], [250000, 250100, "naive-https"]])
        result = selection_followup.endpoints(row)
        self.assertEqual(result["failure_2"], 1)
        self.assertFalse(result["preferred_seen_2"])
        self.assertTrue(result["preferred_seen_4"])
        self.assertEqual([result[f"last_route_{k}"] for k in (2, 4, 6)], ["naive-quic", "hy2", "naive-https"])
        with self.assertRaises(ValueError):
            selection_followup.endpoints(dict(row, cutoff_ms=160000))

    def test_probe_control_requires_the_two_matched_networks_with_all_phases(self):
        rows = [dict(experiment.case("MIHOMO", "fallback", *link, "steady", 30, n, 270),
                     attempt=i*30+n, config="reference", outcome="ok")
                for i, link in enumerate(((30, 0, 0), (100, .5, 20))) for n in range(30)]
        check = selection_followup.health_cases
        self.assertEqual(check(rows, "MIHOMO", "steady"), "reference")
        self.assertEqual(check(rows+[dict(rows[0], outcome="timeout", attempt=99)], "MIHOMO", "steady"),
                         "reference")
        for sample in (rows[:-1], rows[:-1]+[rows[0]], rows+[dict(rows[0], config="other")]):
            with self.assertRaises(ValueError):
                check(sample, "MIHOMO", "steady")
        with self.assertRaises(ValueError):
            check(rows, "CONCORD", "steady")
        with self.assertRaises(ValueError):
            check(rows, "MIHOMO", "disconnect")
        self.assertTrue(lab_archive.HEALTH.fullmatch("https/control/steady-Mf.jsonl.gz"))
        self.assertFalse(lab_archive.HEALTH.fullmatch("https/formal/steady-Cf.jsonl.gz"))

    def test_tolerance_records_route_separately_from_controller_selection(self):
        rows = [dict(phase=i, delays=[150, 142, 300, 400, 500], selected="B", route="A")
                for i, _ in enumerate(tolerance.PHASES) for n in range(5)]
        summary = tolerance.summarize(rows)
        self.assertEqual(summary[2]["min_a_minus_b_ms"], 8)
        self.assertEqual(summary[2]["routes"], "AAAAA")
        self.assertEqual(summary[2]["selected"], "BBBBB")
        with self.assertRaises(ValueError):
            tolerance.summarize(rows[:-1])

    def test_archive_rejects_unrecognized_sources_and_uses_stable_relative_paths(self):
        target = self.root / "study"
        raw = target / "samples/provenance"
        raw.mkdir(parents=True)
        meta = {"profiles.py": "a"*64, "tests/smoke.py": "b"*64, "tests/experiment.py": "c"*64,
                "tests/experiment_lab.py": lab_archive.PINNED_WORKER}
        note = raw / "test.json"
        note.write_text(json.dumps(dict(meta, private="do not serialize")))
        with self.assertRaises(ValueError):
            lab_archive.copy_inputs(target, self.root / "rejected")
        note.write_text(json.dumps(meta))
        (target / "extra.log").touch()
        with self.assertRaises(ValueError):
            lab_archive.copy_inputs(target, self.root / "also-rejected")
        (target / "extra.log").unlink()
        lab_archive.copy_inputs(target, self.root / "allowed")
        a, b = io.BytesIO(), io.BytesIO()
        lab_archive.pack(target, a)
        lab_archive.pack(self.root / "allowed", b)
        self.assertEqual(a.getvalue(), b.getvalue())
        with zipfile.ZipFile(a) as z:
            self.assertEqual(z.namelist(), ["samples/provenance/test.json"])
            self.assertEqual(json.loads(z.read(z.namelist()[0])), meta)
        for version in ("2.6.7", "2.7.0"):
            folder = target / f"service-v{version}"
            folder.mkdir()
            (folder/"activity").touch()
            (folder/"soak.jsonl").touch()
        copy = self.root/"paired"
        lab_archive.copy_inputs(target, copy)
        self.assertTrue((copy/"service-v2.6.7/activity").is_file())
        self.assertTrue((copy/"service-v2.7.0/soak.jsonl").is_file())
        (copy/"service").mkdir()
        (copy/"service/activity").touch()
        ordered = io.BytesIO()
        lab_archive.pack(copy, ordered)
        with zipfile.ZipFile(ordered) as z:
            self.assertEqual(z.namelist(), sorted(z.namelist()))
        (folder/"credentials.json").touch()
        with self.assertRaises(ValueError):
            lab_archive.copy_inputs(target, self.root/"private")
