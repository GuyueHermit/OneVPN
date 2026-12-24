"""Summarize every measurement, including failed trials. Run from any checkout."""
import csv
import json
from pathlib import Path
import statistics
import sys

METRICS = ("idle", "down", "up", "load_p50", "load_p95", "udp_mbps", "udp_p50", "udp_p95",
           "jitter", "loss", "s_rcv", "s_snd", "c_rcv", "c_snd", "cpu_pct", "rss_mib")
BASE = ("run", "scene", "proto", "group", "mbps", "rtt", "loss_pct")
ROOT = Path(__file__).resolve().parent / "results"


def rows(files):
    grouped = {}
    for path in files:
        for line in path.read_text().splitlines():
            row = json.loads(line)
            row["run"] = path.stem
            key = tuple(row[k] for k in BASE)
            grouped.setdefault(key, []).append(row)
    for key, batch in sorted(grouped.items()):
        trials = {r["trial"] for r in batch}
        if len(trials) != len(batch):
            raise ValueError(f"duplicate trial {key}")
        good = [r for r in batch if r["ok"]]
        result = list(key) + [len(batch), len(good)]
        for k in METRICS:
            data = [r[k] for r in good if r.get(k) is not None]
            result.extend([round(statistics.mean(data), 3) if data else "",
                           round(statistics.stdev(data), 3) if len(data) >= 2 else ""])
        yield result


if __name__ == "__main__":
    files = [Path(arg) for arg in sys.argv[1:]] or list(ROOT.glob("*.jsonl"))
    if not files:
        sys.exit("No measurement files")
    writer = csv.writer(sys.stdout, lineterminator="\n")
    writer.writerow([*BASE, "trials", "ok"] + [k + suffix for k in METRICS for suffix in ("_mean", "_sd")])
    writer.writerows(rows(files))
