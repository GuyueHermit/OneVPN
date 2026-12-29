"""O05. Test data format and charts independently of any measurements."""
import copy
import json
from pathlib import Path
import tempfile
import unittest
import xml.etree.ElementTree as xml

import lab_charts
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
