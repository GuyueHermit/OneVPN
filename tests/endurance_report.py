"""Aggregate a pair of isolated endurance runs. Never publish a journal or profile.

A sample is labelled near a change if its counting interval overlaps the
operation or the next 60 seconds. Integer wall time has one second of slack.
Do not infer an exact request timestamp, outage cause or service SLA.
"""
from collections import Counter
import argparse
import itertools
import math
from pathlib import Path

import experiment as ex
from experiment_report import require
from focused_report import save


OPS = {"check", "device", "remove", "rollback", "certificate"}
PATHS = {a+"_"+b for a, b in itertools.product(("fixed", "hopping", "stable", "fast"), ("fresh", "tunnel"))}
STATS = {"ok", "failed", "reconnects", "longest_gap_ms", "longest_outage_ms"}
SECS = 60


def positive(value):
    return type(value) in (float, int) and math.isfinite(value) and value >= 0


def integer(value):
    return type(value) is int and value >= 0


def inspect(row, previous):
    require(set(row) == {"at", "core", "web", "errors_total", "free_MiB", "subscription", "renewal",
                         "elapsed_s", "operation", "complete", "paths", "probes", "hops", "timer", "leaf_changes"}
            and row["operation"] in OPS | {"steady"} and positive(row["elapsed_s"])
            and set(row["paths"]) == PATHS and all(type(row[k]) is bool for k in ("complete", "subscription", "timer"))
            and all(integer(row[k]) for k in ("at", "free_MiB", "probes", "leaf_changes"))
            and isinstance(row["hops"], list) and len(row["hops"]) == 8 and all(map(integer, row["hops"]))
            and (row["errors_total"] is None or integer(row["errors_total"])), "bad sample")
    if previous:
        require(previous["elapsed_s"] < row["elapsed_s"] and previous["at"] <= row["at"]
                and previous["leaf_changes"] <= row["leaf_changes"] and previous["probes"] <= row["probes"]
                and all(b >= a for a, b in zip(previous["hops"], row["hops"])), "clock or counters moved backwards")
    for unit in ("web", "core"):
        info = row[unit]
        if info is not None:
            require(set(info) == {"pid", "cpu_s", "rss_KiB", "fd"} and positive(info["cpu_s"])
                    and all(integer(info[k]) for k in ("pid", "rss_KiB", "fd")), "invalid process sample")
    renew = row["renewal"]
    if renew is not None:
        require(set(renew) == {"state", "last", "success", "failures", "freshness"}
                and renew["state"] in ("running", "ok", "failed", "none")
                and renew["freshness"] in ("fresh", "first", "overdue", "unknown", "clock", "severe", "catchup")
                and integer(renew["failures"]) and all(renew[k] is None or integer(renew[k]) for k in ("last", "success")),
                "unexpected renewal fields")
    for key, counts in row["paths"].items():
        require(set(counts) == STATS | {"disrupted"} and type(counts["disrupted"]) is bool
                and all(integer(counts[name]) and (not previous or counts[name] >= previous["paths"][key][name])
                        for name in STATS), "invalid or decreasing request counters")


def periods(events, start, end):
    for item in events:
        require(set(item) == {"operation", "start", "end", "leaf_changed"} and item["operation"] in OPS
                and item["leaf_changed"] is (item["operation"] == "certificate")
                and positive(item["start"]) and positive(item["end"]) and start <= item["start"] <= item["end"] <= end+1,
                "unverified change event")
    require(all(a["end"] <= b["start"] for a, b in zip(events, events[1:])),
            "overlapping or unordered maintenance events")
    return [{"operation": item["operation"], "start": item["start"], "end": item["end"]} for item in events]


def overlap(changes, left, right):
    result = [event["operation"] for event in changes
              if left-1 <= event["end"]+SECS and event["start"] <= right+1]
    return "+".join(result) or "steady"


def service(rows, unit):
    present = [r[unit] for r in rows if r[unit]]
    changes = []
    cpu, seconds = [], []
    for a, b in zip(rows, rows[1:]):
        if a[unit] and b[unit] and a[unit]["pid"] == b[unit]["pid"]:
            delta = b[unit]["cpu_s"]-a[unit]["cpu_s"]
            require(delta >= 0, "decreasing process CPU")
            cpu.append(delta)
            seconds.append(b["elapsed_s"]-a["elapsed_s"])
    for a, b in zip(present, present[1:]):
        if a["pid"] != b["pid"]:
            changes.append(b["pid"])
    rss = [item["rss_KiB"] for item in present]
    elapsed = math.fsum(seconds)
    return dict(missing=len(rows)-len(present), observed_pid_changes=len(changes),
                pids=sorted({item["pid"] for item in present}), cpu_seconds=round(math.fsum(cpu), 2),
                cpu_window_s=round(elapsed, 2),
                cpu_pct=round(100*math.fsum(cpu)/elapsed, 5) if elapsed else None,
                rss_initial_KiB=rss[0] if rss else None, rss_p95_KiB=ex.percentile(rss, .95),
                rss_peak_KiB=max(rss, default=None), rss_last_KiB=rss[-1] if rss else None,
                max_fds=max((item["fd"] for item in present), default=None))


def read(path, events_path=None, *, minimum=0):
    rows = list(ex.records(path))
    require(bool(rows), "empty soak")
    for i, row in enumerate(rows):
        inspect(row, rows[i-1] if i else None)
        require(row["complete"] == (i == len(rows)-1), "truncated or concatenated soak")
    last = rows[-1]
    require(last["elapsed_s"] >= minimum, "insufficient duration")
    require(all(p["ok"] and not p["disrupted"] for p in last["paths"].values()) and last["probes"]
            and sum(last["hops"]), "unfinished or inactive path")
    events = list(ex.records(events_path)) if events_path is not None else []
    changes = periods(events, rows[0]["at"], last["at"])
    if events_path is not None:
        require(Counter(e["operation"] for e in events) == Counter({name: 1 for name in OPS}),
                "missing or repeated maintenance")
    require(all(r["operation"] in {"steady", *(e["operation"] for e in events)} for r in rows),
            "unmatched maintenance marker")
    require(sum(item["leaf_changed"] for item in events) == last["leaf_changes"], "unverified TLS transition")
    windows, increases = {}, []
    checks = {}
    for i, row in enumerate(rows):
        start = rows[i-1]["at"] if i else row["at"]-math.ceil(row["elapsed_s"])
        phase = overlap(changes, start, row["at"])
        item = windows.setdefault(phase, dict(samples=0, subscription_errors=0, inactive_timers=0,
                                            missing_observations=0, paths={key: Counter() for key in sorted(PATHS)}))
        item["samples"] += 1
        item["subscription_errors"] += int(not row["subscription"])
        item["inactive_timers"] += int(not row["timer"])
        item["missing_observations"] += int(any(row[k] is None for k in ("core", "web", "renewal", "errors_total")))
        for name, trace in row["paths"].items():
            previous = rows[i-1]["paths"][name] if i else {}
            delta = {k: trace[k]-previous.get(k, 0) for k in ("ok", "failed", "reconnects")}
            item["paths"][name].update(delta)
            if delta["failed"] or delta["reconnects"] or trace["longest_outage_ms"] > previous.get("longest_outage_ms", 0):
                increases.append(dict(start_at=start, end_at=row["at"], phase=phase, path=name, **delta,
                                      longest_outage_ms_to_date=trace["longest_outage_ms"]))
        renewal = row["renewal"]
        if renewal and renewal["success"] and renewal["success"] >= rows[0]["at"]:
            when = renewal["success"]
            matching = [e["operation"] for e in changes if e["start"]-1 <= when <= e["end"]+1]
            checks[when] = dict(success=when, coincides_with=matching)
    for key in PATHS:
        for k in ("ok", "failed", "reconnects"):
            require(sum(window["paths"][key][k] for window in windows.values()) == last["paths"][key][k],
                    "counter totals do not match")
    report = dict(elapsed_s=last["elapsed_s"], first_at=rows[0]["at"], last_at=last["at"],
                  samples=len(rows), changes=events, leaf_changes=last["leaf_changes"],
                  probes=last["probes"], hops=last["hops"], paths=last["paths"],
                  peak_journal_errors=max((r["errors_total"] for r in rows if r["errors_total"] is not None), default=None),
                  free_min_MiB=min(r["free_MiB"] for r in rows), renewal_successes=list(checks.values()),
                  renewal_failures_seen=sum(bool(r["renewal"] and r["renewal"]["failures"]) for r in rows),
                  renewals=dict(Counter(r["renewal"]["state"] if r["renewal"] else "missing" for r in rows)),
                  freshness=dict(Counter(r["renewal"]["freshness"] if r["renewal"] else "missing" for r in rows)),
                  core=service(rows, "core"), web=service(rows, "web"), windows=windows)
    for k in ("ok", "failed", "reconnects"):
        report[k] = sum(x[k] for x in last["paths"].values())
    return report, increases


def assemble(folder, minimum=51300):
    groups, details = {}, []
    for role in ("control", "maintenance"):
        path = folder/(role+".jsonl")
        if not path.is_file():
            path = path.with_suffix(".jsonl.gz")
        changes = folder/"events.jsonl" if role == "maintenance" else None
        if changes and not changes.is_file():
            changes = folder/"events.jsonl.gz"
        groups[role], rows = read(path, changes, minimum=minimum)
        details.extend(dict(role=role, **row) for row in rows)
    a, b = groups.values()
    overlap_s = min(a["last_at"], b["last_at"]) - max(a["first_at"], b["first_at"])
    require(overlap_s > 0, "not contemporaneous")
    return dict(**groups, overlap_s=overlap_s), details


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--minimum", type=int, default=51300)
    args = parser.parse_args()
    save(args.output, *assemble(args.input, args.minimum))
