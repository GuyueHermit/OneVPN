"""Offline replay of the predefined v2.7.1 recovery supplement.

All reported times come from successful application responses. A controller
sample can explain context, never the destination of a particular request.
Read raw files only through the same strict reader used by the worker.
"""
import argparse
from collections import Counter, defaultdict
import itertools
import json
import math
from pathlib import Path

import experiment as ex
import experiment_report as audit
from experiment_report import require
from workers271 import expected
import focused_trials as schedule


PREFERRED = "naive-https"
KINDS = ("probe", "risk")
RECOMMENDED = ("recommended-fallback", "recommended-url-test")
GRADES = ("full", "partial", "insufficient", "unknown")


def summary(values):
    """Nearest ranks, with every non-observation in the tail, including open bounds."""
    out = dict(n=len(values), observed=len(values)-values.count(None))
    for q in (50, 95):
        out[f"p{q}"] = ex.percentile(values, q/100)
        out[f"p{q}_95"] = audit.quantile_bounds(values, q/100)
    return out


def average(values):
    observed = [x for x in values if x is not None]
    return round(math.fsum(observed)/len(observed), 4) if observed else None


def statuses(rows):
    flags = [k for row in rows for k in row["flags"]]
    intersections = [",".join(row["flags"]) or "none" for row in rows]
    counts = Counter(r["outcome"] for r in rows)
    return dict(n=len(rows), outcomes=dict(counts), failed_95pct=ex.wilson(len(rows)-counts["ok"], len(rows)),
                primary=dict(Counter(r["reason"] or "none" for r in rows)), flags=dict(Counter(flags)),
                intersections=dict(Counter(intersections)))


def first_three(series):
    first, third, streak = None, None, 0
    for stamp, route in series:
        if not route:
            streak = 0
            continue
        if first is None:
            first = stamp
        streak += 1
        if streak == 3 and third is None:
            third = stamp
    return first, third


def preferred_near(row, sent, completed):
    """Align a switch with observed context. No nearest-neighbour lookahead
    for the last known choice. A delayed history snapshot can contain an
    earlier timestamp; keep acquisition lag explicit. Zero is not 0 ms RTT.
    """
    offset = row["injection_since_start_s"] * 1000
    known = [(now*1000-offset, choice) for now, choice, _ in row["decisions"]
             if 0 <= sent-(now*1000-offset) <= 4000]
    # Keep only events timestamped before the response. Account for the ~3 s
    # polling cadence and use at most one additional sampling cycle.
    events = {}
    for now, histories in row["history"]:
        if now*1000-offset > completed + 4000:
            continue
        for t, delay in histories[PREFERRED]:
            stamp = t*1000-offset
            if 0 <= completed-stamp <= 4000:
                events.setdefault(stamp, (delay, now*1000-offset))
    last = max(events, default=None)
    if last is None:
        detail = dict(history="unobserved")
    else:
        delay, seen = events[last]
        detail = dict(history="zero" if delay == 0 else "positive", delay=delay,
                      age_ms=round(completed-last, 2), sampled_after_ms=round(seen-completed, 2))
    nearby = [(t, code, reuse) for t, name, code, reuse in row["receipts"]
              if name == PREFERRED and 0 <= completed-t <= 4000]
    detail.update(last_controller=known[-1][1] if known else None, receipts=len(nearby),
                  receipt_204=sum(code == 204 for _, code, _ in nearby),
                  reused=sum(reuse for _, _, reuse in nearby))
    return detail


def timeline(row, windows):
    restored = row["restored_ms"]
    start, end = row["effective_ms"], row["restore_start_ms"]
    require(0 <= start <= end <= restored <= row["cutoff_ms"] and
            row["cutoff_ms"]-restored >= windows*1000*row["interval_s"], "invalid fault window")
    requests = row["requests"]
    require(all(a[1] <= b[1] for a, b in zip(requests, requests[1:])), "unordered completions")
    during = [(b, n) for a, b, n in requests if start <= a and b <= end]
    after = [(a, b, n) for a, b, n in requests if a >= restored and b <= row["cutoff_ms"]]
    first, third = first_three([(round(b-restored, 2), n) for _, b, n in after])
    selected = [(a, b, n) for a, b, n in after if n]
    info = dict(post_first_ms=first, post_third_ms=third, successful_after=len(selected),
                successful_during=sum(bool(n) for _, n in during),
                stable_during_ms=first_three(during)[1],
                lost_after=sum(n is None for _, _, n in after),
                last_success=selected[-1][2] if selected else None, departures=[])
    if row["policy"] == "fallback":
        last = None
        for a, b, name in selected:
            if last == PREFERRED and name != PREFERRED:
                info["departures"].append(dict(start_ms=round(a-restored, 2), end_ms=round(b-restored, 2),
                                                route=name, **preferred_near(row, a, b)))
            last = name
        wanted = [b for _, b, name in selected if name == PREFERRED]
        first_return = row.get("failback_ms")
        require((first_return is None and not wanted) or
                (wanted and first_return is not None and abs(wanted[0]-restored-first_return) <= .03),
                "inconsistent first return")
        info.update(finished_preferred=last == PREFERRED,
                    returned_then_left=bool(wanted and last != PREFERRED),
                    windows={})
        for k in range(2, windows+1, 2):
            cut = min(row["cutoff_ms"], restored+1000*(k*row["interval_s"]+6))
            successes = [n for _, b, n in selected if b <= cut]
            info["windows"][str(k)] = successes[-1] if successes else None
    # Count observed requests, not failed probes which did not reach the fixture.
    receipts = row["receipts"]
    seconds = row["injection_since_start_s"] + row["cutoff_ms"]/1000
    info.update(reused=sum(r[3] for r in receipts), unavailable=sum(r[2] == 503 for r in receipts),
                receipts=len(receipts), count_min=round(60*row["probe_count"]/seconds, 4),
                bytes_min=round(60*row["probe_bytes"]/seconds, 4),
                timing=audit.timing_checks(row)["timing_flags"])
    return info


def selected(row, env, kind):
    cfg = env["study"]
    result = {k: v for k, v in row.items() if k not in audit.SERIES}
    result.update(kind=kind, design_seed=env["seed"], warmup=ex.warmup(row),
                  probe=cfg["probe"], windows_n=cfg["windows"], flags=ex.issues(row))
    if "cutoff_ms" in row:
        require({"history", "receipts", "restore_start_ms"} | ex.WARM <= row.keys(), "missing timeline")
        require(row.get("flags") == result["flags"], "missing failure dimensions")
        result.update(timeline(row, cfg["windows"]))
    return result


def summarize(rows):
    first = audit.first_attempts(rows)
    measured = [r for r in first if "cutoff_ms" in r]
    alternate = rows[0]["fault"] in ex.FAULTS + ("tcp", "udp")
    fallback = rows[0]["policy"] == "fallback"
    departures = [d for r in measured for d in r["departures"]]
    output = dict(attempts=len(rows), blocked=sum(r["outcome"] == "blocked" for r in rows),
                  measured=len(measured), **statuses(first),
                  warmup={grade: statuses([r for r in first if r["warmup"] == grade]) for grade in GRADES},
                  timing_flags=dict(Counter(r["timing"] or "none" for r in measured)),
                  victims=dict(Counter(r["victim"] for r in measured)),
                  no_probe_receipt=sum(not r["receipts"] for r in measured),
                  probe_count_min=average([r["count_min"] for r in measured]),
                  http_bytes_min=average([r["bytes_min"] for r in measured]),
                  receipts=sum(r["receipts"] for r in measured),
                  reuse=sum(r["reused"] for r in measured),
                  unavailable=sum(r["unavailable"] for r in measured),
                  cpu_pct_one_core=average([100*r["cpu_s"]/(r["injection_since_start_s"]+r["cutoff_ms"]/1000)
                                            for r in measured]),
                  peak_rss_mib=average([r["peak_rss_mib"] for r in measured]),
                  abnormal_switches=sum(r["false_switches"] for r in measured),
                  post_switches_extra=sum(r["oscillations"] for r in measured),
                  series_with_loss_after=sum(r["lost_after"] > 0 for r in measured))
    for key in ("post_first_ms", "post_third_ms", "stable_during_ms", "recovery_ms", "sustained_ms", "failback_ms"):
        if ((key == "failback_ms" and not fallback) or
                (key in ("recovery_ms", "sustained_ms") and not alternate) or
                (key == "stable_during_ms" and rows[0]["fault"] not in ("steady", "probe"))):
            continue
        output[key] = summary([r.get(key) for r in first])
    if fallback:
        output.update(final_preferred=sum(r["finished_preferred"] for r in measured),
                      first_return_then_off=sum(r["returned_then_left"] for r in measured),
                      ever_left_after_return=sum(bool(r["departures"]) for r in measured),
                      departures=len(departures), history=dict(Counter(d["history"] for d in departures)),
                      zero_without_receipt=sum(d["history"] == "zero" and not d["receipts"] for d in departures),
                      receipt_before_departure=sum(bool(d["receipts"]) for d in departures),
                      histogram={str(k): dict(Counter(r["windows"][str(k)] or "none" for r in measured))
                                 for k in range(2, rows[0]["windows_n"]+1, 2)})
    return output


def paired(rows):
    """Pair by engine, schedule, and repetition. Never equate two netem realizations."""
    cohorts = defaultdict(dict)
    for row in audit.first_attempts(rows):
        if row["kind"] == "probe":
            key = row["engine"], row["design_seed"], row["repeat"]
            cohorts[key][row["probe"]] = row
    for engine in ex.ENGINES:
        for seed in (271, 272):
            data = [pair for (core, n, _), pair in cohorts.items() if core == engine and n == seed and len(pair) == 2]
            records = []
            for pair in data:
                a, b = pair["http"], pair["https"]
                require((a["id"], a["seed"], a["phase"]) == (b["id"], b["seed"], b["phase"]), "unmatched pair")
                records.append((a["outcome"] == "ok", b["outcome"] == "ok"))
            yield dict(engine=engine, seed=seed, n=len(data), both_ok=records.count((True, True)),
                       only_http_ok=records.count((True, False)), only_https_ok=records.count((False, True)),
                       neither_ok=records.count((False, False)))


def compact(path, kind, engine, partial=False, *, release=False):
    allowed = {(s["probe"], seed, r["id"]): (s, r) for s, seed, r in schedule.cases(kind, engine)}
    seen, done, builds = set(), set(), set()
    worker = expected("experiment_lab.py", release, recommended=kind in RECOMMENDED)
    readiness = expected("smoke.py", release, recommended=kind in RECOMMENDED)
    for env, row in audit.observations(path, "study"):
        spec = env["study"]
        key = spec["probe"], env["seed"], row["id"]
        require(key in allowed and row["attempt"] not in seen, "unexpected or duplicate attempt")
        case = allowed[key]
        require(case[0] == spec and all(row[k] == v for k, v in case[1].items()), "out-of-plan case")
        require(env["worker_sha256"] == worker and env.get("readiness_sha256") == readiness, "worker changed")
        builds.add(ex.digest({k: v for k, v in env.items() if k not in ("config", "seed", "study")}))
        require(len(builds) == 1, "build changed within lane")
        seen.add(row["attempt"])
        if row["outcome"] != "blocked":
            done.add(key)
        yield selected(row, env, kind), next(iter(builds))
    require(partial or done == set(allowed), "incomplete study")


def assemble(root, partial=False, *, release=False, recommended=False):
    groups = defaultdict(list)
    details, builds = [], set()
    for kind, engine in itertools.product(RECOMMENDED if recommended else KINDS, ex.ENGINES):
        path = root/f"{kind}-{engine}.jsonl.gz"
        if not path.is_file():
            path = path.with_suffix("")
        for row, build in compact(path, kind, engine, partial, release=release):
            tag = (kind, row["design_seed"], row["probe"], row["id"].rsplit("-n", 1)[0])
            groups[tag].append(row)
            builds.add(build)
            details.append(row)
    require(len(builds) == 1, "different environment or dependencies")
    trials = audit.first_attempts(details)
    report = dict(environment=next(iter(builds)), attempts=len(details), **statuses(trials),
                  paired=list(paired(details)), groups=[])
    for (kind, seed, probe, group), data in sorted(groups.items()):
        report["groups"].append(dict(kind=kind, seed=seed, probe=probe, group=group, **summarize(data)))
    return report, details


def save(out, report, details):
    out.mkdir(parents=True, exist_ok=False)
    (out/"summary.json").write_bytes((json.dumps(report, sort_keys=True, indent=2, allow_nan=False)+"\n").encode())
    with (out/"attempts.jsonl").open("xb") as stream:
        for row in details:
            stream.write((json.dumps(row, sort_keys=True, separators=(",", ":"), allow_nan=False)+"\n").encode())


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--release", action="store_true", help="check the pinned v2.7.1 workers instead of local files")
    parser.add_argument("--recommended", action="store_true", help="use the separate, shorter AnyTLS schedule")
    args = parser.parse_args()
    save(args.output, *assemble(args.input, release=args.release, recommended=args.recommended))
