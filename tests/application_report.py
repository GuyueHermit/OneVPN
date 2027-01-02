"""Strict, offline summary of concurrent applications in the isolated T04 trials."""
import argparse
from collections import Counter, defaultdict
from pathlib import Path

import application_series as schedule
import experiment as ex
import experiment_report as audit
from experiment_report import require
from workers271 import expected
from focused_report import save, summary

CLIENTS = ("file", "poll", "socket", "audio", "commit")
FILES = {"app-MIHOMO": ("MIHOMO", 3), "app-CONCORD": ("CONCORD", 3), "app-CONCORD-2cpu": ("CONCORD", 2)}
RECOMMENDED = {"app-" + e: (e, 3) for e in ex.ENGINES}
MEASURES = set("""phase_since_probe_ms injected_ms restore_ms cutoff_ms duplicate_writes manual_interventions
    probes_503 warm_probes warm_requests warm_ms calibration_n measured_rtt_ms measured_jitter_ms measured_loss_pct""".split())


def count(x):
    return type(x) is int and x >= 0


def positive(x):
    return type(x) in (float, int) and audit.number(x) and x >= 0


def verify_window(sample):
    require(set(sample) == {"attempts", "ok", "first_ms", "third_ms"} and count(sample["ok"])
            and count(sample["attempts"]) and sample["ok"] <= sample["attempts"], "bad probe counts")
    first, third = sample["first_ms"], sample["third_ms"]
    require((first is None) == (sample["ok"] == 0) and (first is None or positive(first))
            and (third is None or sample["ok"] >= 3 and positive(third) and third >= first), "bad probe timing")


def verify_path(kind, data, allowed=audit.ROUTES):
    extra = {"file": {"resume", "bytes", "digest"}, "commit": {"ack"}}.get(kind, set())
    require(set(data) == {"route", "original", "reconnects", "errors", "first_ms", "third_ms", "completed"} | extra
            and data["route"] in allowed and type(data["original"]) in (bool, type(None))
            and count(data["reconnects"]) and count(data["errors"]) and type(data["completed"]) is bool,
            "unexpected application data")
    first, third = data["first_ms"], data["third_ms"]
    require((first is None or positive(first)) and
            (third is None or positive(third) and first is not None and third >= first), "bad application timing")
    if kind == "file":
        require(count(data["resume"]) and count(data["bytes"]) and data["bytes"] <= 2097152
                and data["digest"] is data["completed"] and (data["bytes"] == 2097152) == data["digest"],
                "missing or inconsistent file digest")
    else:
        require((third is not None) == data["completed"], "missing third operation")
    if kind == "commit":
        require(type(data["ack"]) in (bool, type(None)), "unexpected receipt")


def inspect(start, row, allowed=audit.ROUTES):
    if row.get("reason") == "runner_interrupted":
        require(row == dict(start, event="result", status="blocked", reason="runner_interrupted", wall_s=None),
                "invalid application interruption")
        return
    require(row["event"] == "result" and positive(row["wall_s"]) and all(
        k == "event" or v == row[k] for k, v in start.items()), "unknown application trial")
    extra = row.keys()-start.keys()-{"wall_s", "status"}
    status = row["status"]
    if status == "timeout":
        require(extra == {"reason"} and row["reason"] == "worker_deadline", "invalid worker timeout")
        return
    if status == "blocked":
        if extra == ex.WARM | {"stage"}:
            require(row["stage"] == "warmup" and count(row["warm_probes"]) and count(row["warm_requests"])
                    and positive(row["warm_ms"]) and ex.warmup(row) != "full", "bad blocked warmup")
        else:
            stage, frames = row.get("stage", "worker"), row.get("frames", [])
            require(extra in ({"reason"}, {"stage", "reason", "frames"}) and row["reason"] in ex.FAILURES
                    and stage in ex.STAGES and row["reason"].startswith(stage+"_")
                    and isinstance(frames, list) and all(count(i) for i in frames), "bad worker failure")
        return
    require(extra == MEASURES | {"paths", "victims", "after", "during"} and status in ("ok", "failed"),
            "unexpected result fields")
    require(all(positive(row[k]) for k in MEASURES-{"phase_since_probe_ms"})
            and (row["phase_since_probe_ms"] is None or positive(row["phase_since_probe_ms"]))
            and row["calibration_n"] == 1000 and ex.warmup(row) == "full"
            and row["injected_ms"] >= 2000*row["interval_s"]
            and row["injected_ms"] <= row["restore_ms"] <= row["cutoff_ms"]-2000*row["interval_s"],
            "invalid application observation")
    require(all(count(row[k]) for k in ("duplicate_writes", "manual_interventions", "probes_503", "warm_probes",
                                        "warm_requests")), "invalid counts")
    require(isinstance(row["paths"], dict) and set(row["paths"]) == set(CLIENTS)
            and isinstance(row["victims"], list)
            and set(row["victims"]) <= allowed, "invalid scenario")
    for k, v in row["paths"].items():
        verify_path(k, v, allowed)
    for key in ("during", "after"):
        verify_window(row[key])
    expected = {"probe": 0, "disconnect": 1, "all": len(allowed)}
    require(len(set(row["victims"])) == len(row["victims"]) == expected[row["fault"]]
            and (row["fault"] == "probe") == (row["probes_503"] > 0)
            and (row["fault"] != "all" or not row["during"]["ok"]), "unverified injection")
    if row["fault"] == "disconnect":
        by_route = Counter(path["route"] for path in row["paths"].values())
        require(by_route[row["victims"][0]] == max(by_route.values()), "target was not the active route")
    success = all(x["completed"] for x in row["paths"].values()) and row["after"]["third_ms"] is not None
    require(success == (status == "ok"), "inconsistent outcome")


def environment(row, engine, cpus, *, release=False, recommended=False):
    fields = {"application_sha256", "repeats", "engine"}
    require(row["engine"] == engine and row["cpus"] == cpus and row["repeats"] == (3 if recommended else 30) and row["seed"] == 274
            and row["version"] in (ex.onevpn.VERSION, "v2.7.1") and "study" not in row, "unexpected application environment")
    info = {k: v for k, v in row.items() if k not in fields}
    # Seed 274 is reserved for applications, outside the historic cohort.
    digested = {k: v for k, v in info.items() if k not in ("event", "config", "readiness_sha256")}
    require(ex.digest(digested) == row["config"], "bad application environment digest")
    audit.inspect_env(info, "applications")
    for name, filename in (("application_sha256", "application_vm.py"), ("worker_sha256", "experiment_lab.py"),
                           ("readiness_sha256", "smoke.py")):
        require(row[name] == expected(filename, release, recommended=recommended),
                "application worker changed")
    return ex.digest({k: v for k, v in digested.items() if k != "cpus"})


def read(path, engine, cpus, partial=False, *, release=False, recommended=False):
    records = iter(ex.records(path))
    env = next(records, None)
    require(isinstance(env, dict), "missing application environment")
    build = environment(env, engine, cpus, release=release, recommended=recommended)
    cases = {c["id"]: c for c in schedule.plan(engine, env["repeats"])}
    pending, done, results, attempts = {}, set(), [], set()
    for row in records:
        if row["event"] == "start":
            require(row["id"] in cases and not pending and count(row["attempt"]) and row["attempt"] not in attempts
                    and row == dict(cases[row["id"]], attempt=row["attempt"], event="start"), "invalid application start")
            attempts.add(row["attempt"])
            pending = row
        else:
            require(bool(pending), "no application start")
            inspect(pending, row, audit.PREVIOUS if audit.previous(env) else audit.ROUTES)
            primary = row["status"] != "blocked" and row["id"] not in done
            if primary:
                done.add(row["id"])
            results.append(dict(row, primary=primary, cpus=cpus, config=env["config"]))
            pending = {}
    require(not pending and (partial or done == cases.keys()), "incomplete application trial")
    return build, results


def summarize(rows):
    primary = [r for r in rows if r["primary"]]
    measured = [r for r in primary if "paths" in r]
    counts = Counter(r["status"] for r in primary)
    result = dict(attempts=len(rows), n=len(primary), outcomes=dict(counts), measured=len(measured),
                  blocked=sum(r["status"] == "blocked" for r in rows), clients={},
                  phase_since_probe_ms=summary([r.get("phase_since_probe_ms") for r in primary]),
                  duplicate_writes=sum(r["duplicate_writes"] for r in measured),
                  manual_interventions=sum(r["manual_interventions"] for r in measured),
                  probe_503=sum(r["probes_503"] for r in measured),
                  resumed=sum(r["paths"]["file"]["resume"] > 0 for r in measured),
                  files_complete=sum(r["paths"]["file"]["digest"] for r in measured),
                  missing_receipts=sum(r["paths"]["commit"]["ack"] is False for r in measured))
    for phase in ("during", "after"):
        result[phase] = dict(attempts=sum(r[phase]["attempts"] for r in measured),
                             ok=sum(r[phase]["ok"] for r in measured),
                             **{k: summary([r.get(phase, {}).get(k) for r in primary]) for k in ("first_ms", "third_ms")})
    for kind in CLIENTS:
        paths = [r["paths"][kind] for r in measured]
        affected = [p for p, r in zip(paths, measured) if p["route"] in r["victims"]]
        intact = sum(p["completed"] and p["original"] is True and not p["reconnects"] for p in paths)
        result["clients"][kind] = dict(
            original=sum(p["original"] is True for p in paths), intact=intact,
            intact_95pct=ex.wilson(intact, len(paths)), errors=sum(p["errors"] for p in paths),
            reconnect_attempts=sum(p["reconnects"] for p in paths),
            any_reconnect=sum(p["reconnects"] > 0 for p in paths),
            completed=sum(p["completed"] for p in paths),
            affected=len(affected), original_affected=sum(p["original"] is True for p in affected),
            intact_affected=sum(p["completed"] and p["original"] is True and not p["reconnects"] for p in affected),
            **{k: summary([r.get("paths", {}).get(kind, {}).get(k) for r in primary])
               for k in ("first_ms", "third_ms")})
    return result


def assemble(root, partial=False, *, release=False, recommended=False):
    groups, details, builds = defaultdict(list), [], set()
    lanes = RECOMMENDED if recommended else FILES
    for stem, (engine, cpus) in lanes.items():
        path = root/(stem+".jsonl.gz")
        if not path.is_file():
            path = path.with_suffix("")
        build, rows = read(path, engine, cpus, partial, release=release, recommended=recommended)
        builds.add(build)
        for row in rows:
            groups[stem, row["fault"], row["policy"]].append(row)
            details.append(row)
    require(len(builds) == 1, "inconsistent application environments")
    report = dict(environment=next(iter(builds)), attempts=len(details), groups=[])
    for (stem, fault, policy), rows in sorted(groups.items()):
        report["groups"].append(dict(lane=stem, policy=policy, fault=fault, **summarize(rows)))
    return report, details


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--release", action="store_true", help="check the pinned v2.7.1 workers instead of local files")
    parser.add_argument("--recommended", action="store_true", help="use the separate, shorter AnyTLS schedule")
    args = parser.parse_args()
    save(args.output, *assemble(args.input, release=args.release, recommended=args.recommended))
