"""Audit and reduce historical and current isolated lab measurements. Standard library only."""
import argparse
from collections import Counter, defaultdict
import csv
import gzip
import hashlib
import json
import math
from pathlib import Path
import re
import statistics

import experiment as ex
from workers271 import WORKERS


COHORTS = ("formal", "control", "repeat", "pilot")
SERIES = {"decisions", "probes", "requests", "resources", "history", "receipts"}
ROUTES = frozenset((*ex.p.RECOMMENDED, *ex.p.NAIVE_NAMES))
PREVIOUS = frozenset(("naive-https", "naive-quic", "reality", "trojan", "hy2"))
NUMBERS = set("""warm_probes warm_requests warm_ms restore_start_ms calibration_n cpu_s cutoff_ms delay_samples dns_drops effective_ms failback_ms
    false_switches fault_switches injection_since_start_s long_interrupted longest_failed_run
    measured_jitter_ms measured_loss_pct measured_rtt_ms oscillations outside_tolerance peak_rss_mib
    phase_since_probe_ms probe_bytes probe_count recovery_ms restored_ms sustained_ms wall_s""".split())
HASH = re.compile("[0-9a-f]{64}")


def require(ok, message):
    if not ok:
        raise ValueError(message)


def number(value):
    return isinstance(value, (int, float)) and math.isfinite(value)


def previous(row):
    return row["version"] == "v2.7.0" or row["worker_sha256"] == WORKERS["tests/experiment_lab.py"]


def groups_for(row):
    return ex.settings(previous=previous(row), anytls271=row["version"] == "v2.7.1" and not previous(row))


def inspect_env(row, cohort):
    require(row.get("event") == "environment" and ("study" in row) == (cohort == "study"),
            "mixed or unidentified study")
    fields = set("arch binaries cpus design formal_trials groups kernel limits profile_digest python seed version worker_sha256".split())
    if "study" in row:
        fields.add("study")
        s = row["study"]
        require(isinstance(s, dict) and set(s) == {"probe", "windows"} and s["probe"] in ("http", "https")
                and s["windows"] in (2, 6) and row["design"] == ex.DESIGN, "invalid study")
    info = {k: row[k] for k in fields}
    require(set(row) <= fields | {"event", "config", "readiness_sha256"}
            and row["config"] == ex.digest(info), "unrecognized environment")
    require(row["groups"] == groups_for(row) and row["limits"] == ex.LIMITS
            and row["profile_digest"] == ex.digest(row["groups"])
            and (row["version"], row["design"]) in {
                (ex.onevpn.VERSION, ex.DESIGN), ("v2.7.1", ex.DESIGN), ("v2.7.0", 3)}
            and row["formal_trials"] == ex.TOTAL and type(row["seed"]) is int
            and (0 <= row["seed"] < 2**31 if row["design"] == ex.DESIGN and cohort == "study"
                 else row["seed"] == {"repeat": 271, "applications": 274}.get(cohort, 270)),
            "different design, strategy or seed")
    require(row["arch"] == "x86_64" and re.fullmatch(r"[0-9.-]+cloud-amd64", row["kernel"])
            and re.fullmatch(r"3\.\d+\.\d+", row["python"]) and type(row["cpus"]) is int
            and set(row["binaries"]) == ({*ex.ENGINES, "SB", "CADDY"} |
                ({"hysteria", "xray"} if row["version"] == ex.onevpn.VERSION else set()))
            and all(HASH.fullmatch(v) for v in [row["worker_sha256"], row.get("readiness_sha256", "0"*64),
                                                *row["binaries"].values()]), "unexpected build information")


def inspect_start(row, env, cohort):
    args = [row[k] for k in ("engine", "policy", "rtt_ms", "loss_pct", "jitter_ms", "fault", "interval_s", "repeat")]
    options = (ex.CONTROLS if cohort == "control" else ex.FAULTS + ex.CONTROLS
               if cohort in ("pilot", "study") else ex.FAULTS)
    ranges = (ex.ENGINES, ex.POLICIES, ex.RTT, ex.LOSS, ex.JITTER, options, ex.INTERVALS,
              range(3 if cohort == "pilot" else ex.N))
    require(all(v in choices for v, choices in zip(args, ranges)) and type(row["attempt"]) is int,
            "unrecognized case")
    expected = ex.case(*args, env["seed"])
    require(row == dict(expected, event="start", version=env["version"], config=env["config"],
                        attempt=row["attempt"]), "case ID, phase or configuration changed")
    if row["fault"] in ex.CONTROLS or cohort == "pilot":
        require(row["interval_s"] == env["groups"][row["policy"]]["interval"], "invalid pilot or control")
    if cohort == "repeat":
        require(args[2:6] == [100, .5, 20, "disconnect"], "unrecognized replication")


def inspect_result(row, start, allowed=ROUTES):
    if row.get("reason") == "runner_interrupted":
        require(row == dict(start, event="result", outcome="blocked", reason="runner_interrupted", wall_s=None),
                "unexpected interruption record")
        return
    require(row["event"] == "result" and all(k == "event" or row[k] == v for k, v in start.items())
            and set(row) <= set(start) | SERIES | NUMBERS | {"outcome", "reason", "targets", "long_route", "victim", "flags"}
            and row["outcome"] in ("ok", "timeout", "failed", "blocked")
            and isinstance(row["reason"], str) and row["reason"] in ex.FAILURES,
            "unexpected measurement or mismatched attempt")
    require(all(row[k] is None or number(row[k]) for k in NUMBERS & row.keys())
            and number(row["wall_s"]) and row["wall_s"] >= 0, "invalid numerical value")
    if ex.WARM.intersection(row):
        require(ex.WARM <= row.keys() and type(row["warm_probes"]) is type(row["warm_requests"]) is int
                and min(row["warm_probes"], row["warm_requests"]) >= 0 and number(row["warm_ms"])
                and 0 <= row["warm_ms"] <= (row["interval_s"]+15)*1000, "invalid warmup")
        require(ex.warmup(row) != "insufficient" or row["outcome"] in ("blocked", "failed"), "warmup not admitted")
    if "flags" in row:
        require(row["flags"] == ex.issues(row), "inconsistent failure flags")
    if "history" in row or "receipts" in row:
        require("history" in row and "receipts" in row
                and all(number(t) and n in allowed and code in (204, 503) and reuse in (0, 1)
                        for t, n, code, reuse in row["receipts"])
                and all(number(t) and set(routes) == allowed
                        and all(len(items) <= 4 and all(number(at) and number(delay) for at, delay in items)
                                for items in routes.values()) for t, routes in row["history"]), "bad probe history")
    if not SERIES.intersection(row):
        require(row["outcome"] != "ok" and not ({"victim", "targets", "long_route", "cutoff_ms"} & row.keys()),
                "missing observation")
        return
    require({"requests", "decisions", "resources", "probes", "victim", "targets", "long_route"} <= row.keys(),
            "incomplete observation")
    require(row["victim"] in allowed and isinstance(row["targets"], list) and set(row["targets"]) <= allowed
            and (row["long_route"] is None or row["long_route"] in allowed), "unrecognized transport")
    require(all(number(a) and number(b) and b >= a and (name is None or name in allowed)
                for a, b, name in row["requests"]), "invalid request trace")
    require(all(number(s) and name in allowed and number(n) for s, name, n in row["probes"])
            and len(row["probes"]) == row["probe_count"]
            and sum(n for _, _, n in row["probes"]) == row["probe_bytes"], "invalid probe trace")
    require(all(len(v) == 3 and all(map(number, v)) for v in row["resources"]), "invalid resource trace")
    require(all(number(t) and name in allowed and set(delays) == allowed
                and all(v is None or number(v) for v in delays.values())
                for t, name, delays in row["decisions"]), "invalid delay trace")
    require(row["calibration_n"] == 1000 and row["cutoff_ms"] - row["restored_ms"] >= 2000*row["interval_s"]
            and row["restored_ms"] - row["effective_ms"] >= 2000*row["interval_s"],
            "short or uncalibrated observation")


def timing_checks(row):
    """Post-hoc scheduling diagnostics. Never use these to drop a failed run."""
    def gap(samples):
        return max((b-a for a, b in zip(samples, samples[1:])), default=0)
    request_gap = gap(sorted(t for t, _, _ in row["requests"]))
    stat_gap = gap([t for t, _, _ in row["resources"]])
    reasons = []
    if abs(row.get("measured_rtt_ms", row["rtt_ms"]) - row["rtt_ms"]) > max(5, row["rtt_ms"]*.05):
        reasons.append("rtt")
    if row.get("measured_jitter_ms", row["jitter_ms"]) - row["jitter_ms"] > max(5, row["jitter_ms"]*.1):
        reasons.append("jitter")
    if stat_gap > 2.5:
        reasons.append("sampling")
    if request_gap > 1750:
        reasons.append("requests")
    return dict(timing_flags=" ".join(reasons), max_sampling_gap_s=round(stat_gap, 3),
                max_request_gap_ms=round(request_gap, 2))


def trace_summary(row):
    result = {**timing_checks(row), "victim_affected": row["victim"] in row["targets"],
              "hold_affected": row["long_route"] in row["targets"]}
    last = next(((b, n) for a, b, n in reversed(row["requests"])
                 if n and a >= row["restored_ms"]), None)
    result["last_success"] = last[1] if last else None
    # Controller history is asynchronous: describe the closest preceding sample
    # without treating it as the exact routing decision for a particular request.
    offset = row["injection_since_start_s"]
    if last and row["reason"] == "no_priority_return":
        for t, _, delays in reversed(row["decisions"]):
            age = offset + last[0]/1000 - t
            if 0 <= age <= 4 and delays.get("naive-https") is not None:
                result["preferred_delay_ms"] = delays["naive-https"]
                break
    # Also estimate rates away from initialization. Watch for a short interval
    # appearing more expensive merely because it amortizes startup over less time.
    samples = [(t, cpu) for t, cpu, _ in row["resources"] if t >= 5]
    if len(samples) >= 2:
        (begin, c0), (end, c1) = samples[0], samples[-1]
        if end > begin and c1 >= c0:
            result["trimmed_cpu_pct"] = 100*(c1-c0)/(end-begin)
            sizes = [size for t, _, size in row["probes"] if begin <= t/1000 + offset < end]
            result["trimmed_bytes_per_min"] = 60*sum(sizes)/(end-begin)
    return result


def observations(path, cohort):
    """Yield complete validated pairs, including blocked and interrupted attempts."""
    env = pending = None
    for row in ex.records(path):
        if row["event"] == "environment":
            require(pending is None, "interrupted attempt before environment change")
            inspect_env(row, cohort)
            env = row
        elif row["event"] == "start":
            require(env and pending is None, "unexpected start")
            inspect_start(row, env, cohort)
            pending = row
        else:
            require(pending is not None, "result without start")
            inspect_result(row, pending, PREVIOUS if previous(env) else (
                ROUTES - {"xhttp"} if env["version"] == "v2.7.1" else ROUTES))
            yield env, row
            pending = None
    require(env and pending is None, "unfinished input")


def read_file(path, cohort):
    for _, row in observations(path, cohort):
        compact = {k: v for k, v in row.items() if k not in SERIES}
        if "cutoff_ms" in row:
            compact.setdefault("flags", ex.issues(row))
            compact.update(trace_summary(row))
        yield compact


def table(path, rows):
    rows = iter(rows)
    first = next(rows, None)
    if first is not None:
        with path.open("x", encoding="utf-8", newline="") as out:
            writer = csv.DictWriter(out, fieldnames=list(first), lineterminator="\n")
            writer.writeheader()
            writer.writerow(first)
            writer.writerows(rows)


def quantile_bounds(values, p):
    """Two-sided, distribution-free order statistics. An open upper end is None."""
    n = len(values)
    if not n:
        return [None, None]
    ordered = sorted(values, key=lambda x: math.inf if x is None else x)
    mass = [math.comb(n, k)*p**k*(1-p)**(n-k) for k in range(n+1)]
    low = next(k for k in range(n+1) if math.fsum(mass[:k+1]) > .025)
    high = next(k for k in reversed(range(n+1)) if math.fsum(mass[k:]) > .025)
    return [ordered[low-1] if low else None, ordered[high] if high < n else None]


def first_attempts(rows):
    by_id = {}
    for r in sorted(rows, key=lambda v: v["attempt"]):
        if r["outcome"] != "blocked":
            by_id.setdefault((r["config"], r["id"]), r)
    return list(by_id.values())


def rechecks(cohort, rows):
    """Keep the first measurement and every follow-up, even if the latter also misses a target."""
    by_id = defaultdict(list)
    for r in sorted(rows, key=lambda item: item["attempt"]):
        by_id[r["config"], r["id"]].append(r)
    for attempts in by_id.values():
        first = next((r for r in attempts if r["outcome"] != "blocked"), None)
        if not first or not first.get("timing_flags"):
            continue
        for r in attempts:
            yield dict(cohort=cohort, id=r["id"], primary=first["attempt"] == r["attempt"],
                       attempt_ns=r["attempt"], outcome=r["outcome"], reason=r["reason"],
                       **{k: r.get(k) for k in ("timing_flags", "measured_rtt_ms", "measured_jitter_ms",
                                                 "max_sampling_gap_s", "max_request_gap_ms", "recovery_ms",
                                                 "sustained_ms", "failback_ms", "last_success")})


def groups(cohort, rows):
    selected = defaultdict(list)
    for row in first_attempts(rows):
        selected[row["config"], row["id"].rsplit("-n", 1)[0]].append(row)
    for agg in ex.aggregate(rows):
        values = selected[agg["config"], agg["group"]]
        measured = [v for v in values if "cutoff_ms" in v]
        alternate = agg["fault"] in (*ex.FAULTS, "tcp", "udp")
        recovery = [v.get("recovery_ms") for v in values] if alternate else []
        for q in (50, 95, 99):
            agg[f"p{q}_low_ms"], agg[f"p{q}_high_ms"] = quantile_bounds(recovery, q/100)
        agg["recovery_miss_95pct"] = ex.wilson(agg["no_alternate"], len(recovery)) if recovery else None
        agg["victim_affected"] = sum(v["victim_affected"] for v in measured)
        pending = [v["long_interrupted"] for v in measured
                   if v["hold_affected"] and v["long_interrupted"] is not None]
        agg.update(long_affected=len(pending), lost_affected=sum(pending),
                   lost_affected_95pct=ex.wilson(sum(pending), len(pending)))
        # Recorded phase relative to the *victim's* most recent observed probe
        # may differ from the randomized schedule relative to the first probe.
        phases = [v["phase_since_probe_ms"]/(1000*agg["interval_s"]) for v in measured
                  if v["phase_since_probe_ms"] is not None]
        agg.update(probe_phase_missing=len(measured)-len(phases),
                   probe_phase_overdue=sum(p >= 1 for p in phases))
        for k, bin_name in enumerate(("early", "middle", "late")):
            agg["probe_" + bin_name] = sum(k <= p*3 < k+1 for p in phases)
        # The engine can have returned to the preferred path once, then left it.
        agg["returned_then_left"] = sum(v.get("failback_ms") is not None and
                                        v.get("last_success") not in (None, "naive-https") for v in measured)
        if agg["policy"] == "fallback":
            delays = [v.get("preferred_delay_ms") for v in measured if v["reason"] == "no_priority_return"]
        else:
            delays = []
        agg.update(last_preferred_delay_missing=delays.count(None), last_preferred_delay_zero=delays.count(0),
                   last_preferred_delay_positive=sum(bool(d) for d in delays))
        for name in ("trimmed_bytes_per_min", "trimmed_cpu_pct"):
            samples = [v[name] for v in measured if name in v]
            agg[name] = round(statistics.mean(samples), 4) if samples else None
        agg["trimmed_n"] = len(samples)
        yield dict(cohort=cohort, **agg)


def pairs(rows):
    # Compare within one engine, scenario, seed and strategy only.
    pairs = defaultdict(dict)
    for row in rows:
        if row["cohort"] in ("formal", "repeat"):
            key = row["config"], row["group"].rsplit("-i", 1)[0]
            pairs[key][row["interval_s"]] = row

    def change(a, b, key):
        if a.get(key) is None or not b.get(key):
            return None
        return round(100*(a[key]/b[key] - 1), 3)

    for group in pairs.values():
        for row in group.values():
            base = group.get(ex.settings()[row["policy"]]["interval"])
            if base is None or row is base or min(base["n"], row["n"]) < ex.N:
                continue
            fp = round(100*(row["failures"] - base["failures"])/ex.N, 4)
            fs = None if any(r["false_switches_total"] is None for r in (base, row)) else round(
                (row["false_switches_total"] - base["false_switches_total"])/ex.N, 4)
            tests = {"failure_increase_pp": fp,
                     "false_switch_increase_per_trial": fs,
                     "probe_byte_increase_pct": change(row, base, "probe_bytes_per_min"),
                     "cpu_increase_pct": change(row, base, "cpu_pct_one_core"),
                     "rss_increase_pct": change(row, base, "peak_rss_mib")}
            gain = change(row, base, "p95_ms")
            issues = [key for key, value in tests.items() if value is None or value > ex.LIMITS[key]]
            if gain is None or -gain < ex.LIMITS["p95_improvement_pct"]:
                issues.append("p95_improvement_pct")
            if any(r["measured_n"] != r["n"] for r in (base, row)):
                issues.append("incomplete_measurements")
            yield dict(cohort=row["cohort"], group=row["group"], default_s=base["interval_s"],
                       alternative_s=row["interval_s"], default_p95_ms=base["p95_ms"],
                       alternative_p95_ms=row["p95_ms"], p95_improvement_pct=None if gain is None else -gain,
                       **tests, trimmed_byte_change_pct=change(row, base, "trimmed_bytes_per_min"),
                       trimmed_cpu_change_pct=change(row, base, "trimmed_cpu_pct"),
                       passes_point_estimates=not issues, missed=" ".join(issues))


def coverage(folder, formal):
    """Write the exact complement of the first seed's non-blocked formal IDs."""
    done = {r["id"] for r in formal}
    require(len(done) == len(formal), "multiple formal configurations")
    waiting = Counter()
    with (folder/"remaining.jsonl.gz").open("xb") as f, gzip.GzipFile(
            filename="", fileobj=f, mode="wb", mtime=0) as out:
        for item in ex.plan("formal", 270):
            if item["id"] in done:
                done.remove(item["id"])
            else:
                waiting[item["interval_s"]] += 1
                out.write((json.dumps(item, separators=(",", ":"))+"\n").encode("ascii"))
    require(not done and sum(waiting.values()) + len(formal) == ex.TOTAL, "unknown formal case")
    costs = []
    for period in ex.INTERVALS:
        data = [row for row in formal if row["interval_s"] == period]
        def avg(key):
            values = [r[key] for r in data if r.get(key) is not None]
            return round(statistics.mean(values), 4) if values else None
        mean = avg("wall_s")
        costs.append(dict(interval_s=period, done=len(data), remaining=waiting[period],
                          mean_wall_s=mean, mean_cpu_s=avg("cpu_s"), mean_peak_mib=avg("peak_rss_mib"),
                          serial_remaining_hours=round(waiting[period]*mean/3600, 2) if mean else None))
    table(folder/"coverage.csv", costs)
    return sum(waiting.values())


def calibration(rows):
    by_link = defaultdict(list)
    for row in rows:
        if "calibration_n" in row:
            by_link[row["rtt_ms"], row["loss_pct"], row["jitter_ms"]].append(row)
    for (rtt, loss, jitter), data in sorted(by_link.items()):
        stats = dict(rtt_ms=rtt, loss_pct=loss, jitter_ms=jitter, trials=len(data),
                     datagrams=sum(v["calibration_n"] for v in data))
        for name in ("measured_rtt_ms", "measured_loss_pct", "measured_jitter_ms"):
            numbers = [v[name] for v in data]
            stats["mean_"+name] = round(statistics.mean(numbers), 3)
            for q in (5, 50, 95):
                stats[f"p{q}_"+name] = ex.percentile(numbers, q/100)
        yield stats


def report(root, out):
    entries, totals, output, inventory, selected, cases = [], [], [], [], {}, defaultdict(set)
    strata = []
    timing = []
    for cohort in COHORTS:
        data = []
        for file in sorted((root/cohort).glob("*.jsonl.gz")):
            require(re.fullmatch(r"[a-z0-9]+-[MC][fu]?\.jsonl\.gz", file.name), "invalid file name")
            batch = list(read_file(file, cohort))
            require(batch, "empty lane")
            inventory.append(dict(cohort=cohort, name=file.name, attempts=len(batch),
                                  config=batch[0]["config"], bytes=file.stat().st_size,
                                  sha256=hashlib.sha256(file.read_bytes()).hexdigest()))
            for r in batch:
                cases[cohort].add(r["config"])
                entries.append(dict(cohort=cohort, file=file.name, id=r["id"], attempt_ns=r["attempt"],
                                    config=r["config"], outcome=r["outcome"], reason=r["reason"],
                                    flags=" ".join(r.get("flags", ex.issues(r))), warmup=ex.warmup(r),
                                    warm_probes=r.get("warm_probes"), warm_requests=r.get("warm_requests"),
                                    warm_ms=r.get("warm_ms"), last_success=r.get("last_success"), duration_s=r["wall_s"]))
            data.extend(batch)
        require(len(cases[cohort]) <= 1, "mixed configurations within one cohort")
        timing.extend(rechecks(cohort, data))
        output.extend(groups(cohort, data))
        selected[cohort] = first_attempts(data)
        counts = Counter(v["outcome"] for v in selected[cohort])
        for status in ("full", "partial", "insufficient", "unknown"):
            subset = [v for v in selected[cohort] if ex.warmup(v) == status]
            strata.append(dict(cohort=cohort, warmup=status, n=len(subset),
                               ok=sum(v["outcome"] == "ok" for v in subset),
                               timeout=sum(v["outcome"] == "timeout" for v in subset),
                               failed=sum(v["outcome"] == "failed" for v in subset)))
        totals.append(dict(cohort=cohort, attempts=len(data), blocked=sum(r["outcome"] == "blocked" for r in data),
                           unique=len(selected[cohort]), ok=counts["ok"], failed=counts["failed"],
                           timeout=counts["timeout"],
                           wall_hours=round(math.fsum(r["wall_s"] for r in data if r["wall_s"] is not None)/3600, 3)))
    require(entries, "no observations")
    require(len(cases["formal"] | cases["pilot"] | cases["control"]) <= 1, "different reference configurations")
    out.mkdir(parents=True, exist_ok=False)
    table(out/"attempts.csv", entries)
    table(out/"inventory.csv", inventory)
    table(out/"rechecks.csv", timing)
    table(out/"totals.csv", totals)
    table(out/"warmup.csv", strata)
    table(out/"groups.csv", output)
    table(out/"comparison.csv", pairs(output))
    table(out/"calibration.csv", calibration(selected["formal"]))
    remaining = coverage(out, selected["formal"])
    print(len(entries), "attempts,", len(selected["formal"]), "formal IDs,", remaining, "remaining")


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--input", type=Path, required=True, help="Directory with formal, control, pilot, repeat subdirectories")
    cli.add_argument("--output", type=Path, required=True, help="New report directory (must not exist)")
    options = cli.parse_args()
    report(options.input, options.output)
