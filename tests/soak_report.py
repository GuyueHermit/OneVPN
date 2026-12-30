"""Reduce only the anonymous time series produced by soak_vm.py. Python 3.9+."""
import argparse
import csv
import json
import math
from pathlib import Path


OPS = ("steady", "upgrade", "policy", "device", "rollback", "cache", "recovery")
COUNTS = ("ok", "failed", "reconnects")
SERVICES = ("core", "web")


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def uint(n):
    return type(n) is int and n >= 0


def samples(path, final=True):
    """Reject extra fields, invalid data and a partial run masquerading as complete."""
    rows = []
    for line in path.read_text(encoding="ascii").splitlines():
        r = json.loads(line)
        require(set(r) == {"at", *SERVICES, "errors_total", "free_MiB", "subscription", "renewal",
                           "elapsed_s", *COUNTS, "operation", "complete"}, "unrecognized time series")
        require(all(uint(r[k]) for k in ("at", *COUNTS, "elapsed_s", "free_MiB"))
                and (r["errors_total"] is None or uint(r["errors_total"]))
                and r["operation"] in OPS and type(r["subscription"]) is type(r["complete"]) is bool,
                "bad counters")
        for name in SERVICES:
            p = r[name]
            if p is not None:
                require(set(p) == {"pid", "rss_KiB", "cpu_s", "fd"} and p["pid"]
                        and all(uint(p[k]) for k in ("pid", "rss_KiB", "fd"))
                        and type(p["cpu_s"]) in (int, float) and math.isfinite(p["cpu_s"])
                        and p["cpu_s"] >= 0, "bad process sample")
        log = r["renewal"]
        if log is not None:
            require(set(log) == {"state", "last", "success", "failures", "freshness"}
                    and log["state"] in ("none", "running", "failed", "ok")
                    and log["freshness"] in ("first", "fresh", "clock", "catchup", "overdue", "severe")
                    and uint(log["failures"]) and all(log[k] is None or uint(log[k]) for k in ("last", "success")),
                    "bad renewal sample")
        if rows:
            prev = rows[-1]
            require(not prev["complete"] and prev["at"] <= r["at"]
                    and all(prev[k] <= r[k] for k in ("elapsed_s", *COUNTS)), "time or counters moved backwards")
        rows.append(r)
    require(len(rows) >= 2 and (not final or rows[-1]["complete"]), "observation not complete")
    return rows


def activities(path):
    """Unix timestamp, operation ID and start/end, with the exit code on end."""
    actions = []
    pending = None
    for line in path.read_text(encoding="ascii").splitlines():
        t, name, phase, *rest = line.split()
        require(name in OPS and t.isdigit() and len(t) <= 12, "unexpected action")
        t = int(t)
        if phase == "start":
            require(pending is None and not rest and (not actions or t >= actions[-1]["end"]),
                    "overlap or invalid start")
            pending = dict(operation=name, start=t)
        else:
            require(phase == "end" and pending and name == pending["operation"] and t >= pending["start"]
                    and len(rest) == 1 and rest[0].isdigit() and int(rest[0]) <= 255, "invalid end")
            actions.append(dict(**pending, end=t, code=int(rest[0])))
            pending = None
    require(pending is None, "activity still in progress")
    return [a for a in actions if a["operation"] != "steady"]


def deltas(rows, actions):
    """Cross-check the operation marker against the measured action window."""
    for prev, curr in zip(rows, rows[1:]):
        span = curr["elapsed_s"] - prev["elapsed_s"]
        overlapping = [a["operation"] for a in actions if a["start"] <= curr["at"] and a["end"] >= prev["at"]]
        label = "multiple" if len(overlapping) > 1 else overlapping[0] if overlapping else "steady"
        result = dict(at=curr["at"], elapsed_s=curr["elapsed_s"], span_s=span, intersects=label,
                      marker=curr["operation"], **{k: curr[k]-prev[k] for k in COUNTS})
        for name in SERVICES:
            before, after = prev[name], curr[name]
            changed = before["pid"] != after["pid"] if before and after else None
            # A sample grid cannot account for all work around process restarts.
            cpu = None
            if changed is False and span > 0 and before["cpu_s"] <= after["cpu_s"]:
                cpu = round(100 * (after["cpu_s"]-before["cpu_s"])/span, 5)
            result[name + "_pid_changed"] = changed
            result[name + "_cpu_pct_one_core"] = cpu
        yield result


def summary(rows, actions):
    periods = list(deltas(rows, actions))
    first, last = rows[0], rows[-1]
    require(all(first["at"] <= a["start"] <= a["end"] <= last["at"] for a in actions),
            "activity outside observation")
    require(first["elapsed_s"] <= 10 and first["ok"] == 1 and not first["failed"]
            and not first["reconnects"], "invalid initial observation")
    events = [r["renewal"] for r in rows if r["renewal"]]
    data = dict(start=first["at"], end=last["at"], elapsed_s=last["elapsed_s"], samples=len(rows),
                max_sample_gap_s=max(p["span_s"] for p in periods), complete=last["complete"],
                **{k: last[k] for k in COUNTS},
                subscription_failures=sum(not r["subscription"] for r in rows),
                journal_errors=last["errors_total"], journal_unknown=sum(r["errors_total"] is None for r in rows),
                renewal_unknown=len(rows)-len(events),
                renewal_issues=sum(r["state"] == "failed" or r["freshness"] in ("clock", "severe", "overdue")
                                   for r in events),
                renewal_success=sorted({r["success"] for r in events if r["success"] and r["success"] >= first["at"]}),
                free_mib_start=first["free_MiB"], free_mib_end=last["free_MiB"],
                free_mib_min=min(r["free_MiB"] for r in rows),
                activity_errors=sum(a["code"] != 0 for a in actions))
    for name in SERVICES:
        valid = [r[name] for r in rows if r[name]]
        cpu = [(p[name + "_cpu_pct_one_core"], p["span_s"]) for p in periods
               if p[name + "_cpu_pct_one_core"] is not None]
        seconds = sum(s for _, s in cpu)
        numbers = dict(samples=len(valid), missing=len(rows)-len(valid),
                       pid_transitions=sum(p[name + "_pid_changed"] is True for p in periods),
                       cpu_observed_s=seconds, cpu_peak_interval_pct=max((v for v, _ in cpu), default=None),
                       cpu_time_weighted_pct=round(math.fsum(v*s for v, s in cpu)/seconds, 5) if seconds else None)
        for field in ("rss_KiB", "fd"):
            if valid:
                series = [r[field] for r in valid]
                numbers[field] = dict(min=min(series), max=max(series), first=series[0], last=series[-1])
        data[name] = numbers
    data["by_interval"] = {}
    for label in (*OPS, "multiple"):
        subset = [p for p in periods if p["intersects"] == label]
        if subset:
            data["by_interval"][label] = dict(intervals=len(subset), **{k: sum(p[k] for p in subset) for k in COUNTS})
    for k in COUNTS:
        data["by_interval"].setdefault("steady", dict(intervals=0, ok=0, failed=0, reconnects=0))[k] += first[k]
    return data, periods


def table(path, rows):
    if rows:
        with path.open("x", encoding="utf-8", newline="") as output:
            writer = csv.DictWriter(output, fieldnames=list(rows[0]), lineterminator="\n")
            writer.writeheader()
            writer.writerows(rows)


def report(folder, out):
    rows = samples(folder / "soak.jsonl")
    actions = activities(folder / "activity")
    data, periods = summary(rows, actions)
    out.mkdir(parents=True, exist_ok=False)
    table(out / "activity.csv", actions)
    table(out / "intervals.csv", periods)
    with (out / "summary.json").open("x", encoding="utf-8", newline="\n") as stream:
        json.dump(data, stream, indent=2)
        stream.write("\n")
    print(len(rows), "samples,", len(actions), "operations,", len(data["renewal_success"]), "renewal checks")


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--input", type=Path, required=True)
    cli.add_argument("--output", type=Path, required=True)
    args = cli.parse_args()
    report(args.input, args.output)
