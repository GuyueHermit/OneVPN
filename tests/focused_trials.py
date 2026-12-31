"""Preregistered v2.7.1 replication. Run inside a dedicated QEMU guest only.

Interleave HTTP/HTTPS and seeds, or run a separate risk-based supplement.
One worker per guest. Never back-fill historical measurements with this data.
"""
import argparse
import json
from pathlib import Path
import sys
import time

import experiment as ex
import experiment_report as audit

RISKS = (
    (100, .5, 20, "loss"),
    (300, .5, 20, "disconnect"),
    (300, 5, 50, "disconnect"),
    (200, 3, 50, "loss"),
    (100, .5, 20, "probe"),
    (100, .5, 20, "all"),
    (100, .5, 20, "vps"),
    (100, .5, 20, "steady"),
)


def cases(study, engine):
    if study == "probe":
        for repeat in range(ex.N):
            for seed in (271, 272):
                for name in (("http", "https") if (repeat+seed) % 2 else ("https", "http")):
                    yield dict(probe=name, windows=6), seed, ex.case(
                        engine, "fallback", 100, .5, 20, "disconnect", 30, repeat, seed)
    elif study in ("recommended-fallback", "recommended-url-test"):
        # Keep post-switch trials separate from the archived Trojan series.
        # A block of three places the fault once in each third of the cycle.
        policy = study.removeprefix("recommended-")
        networks = (*RISKS, (100, .5, 20, "tcp"), (100, .5, 20, "udp"))
        for repeat in range(3):
            for k in range(len(networks)):
                network = networks[(k + repeat) % len(networks)]
                yield dict(probe="http", windows=2), 275, ex.case(
                    engine, policy, *network, ex.settings()[policy]["interval"], repeat, 275)
    else:
        for repeat in range(24):
            for k in range(len(RISKS)):
                network = RISKS[(k+repeat) % len(RISKS)]
                for policy in ex.POLICIES:
                    if policy == "url-test" and repeat >= 12:
                        continue
                    interval = 30 if policy == "fallback" else 60
                    yield dict(probe="http", windows=2), 273, ex.case(
                        engine, policy, *network, interval, repeat, 273)


def run(args):
    import fcntl
    ex.guard()
    path = args.output
    if path.suffix != ".jsonl" or path.is_symlink():
        raise ValueError("use plain JSONL")
    with path.open("ab") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        ex.recover_tail(path)
        for _ in ex.resume_history(path):
            pass
        environments = {}
        done = {(r["config"], r["id"]) for r in audit.read_file(path, "study")
                if r["outcome"] != "blocked"} if path.stat().st_size else set()
        for study, seed, item in cases(args.study, args.engine):
            key = (study["probe"], seed)
            if key not in environments:
                environments[key] = ex.environment(seed, study)
            env = environments[key]
            if (env["config"], item["id"]) in done:
                continue
            if args.stop and args.stop.exists():
                return 3
            descriptor = dict(env, event="environment")
            audit.inspect_env(descriptor, "study")
            start = dict(**item, config=env["config"], version=env["version"], attempt=time.time_ns(), event="start")
            audit.inspect_start(start, descriptor, "study")
            ex.append(path, descriptor)
            ex.append(path, start)
            data = ex.trial(dict(**item, study=study))
            row = dict(start, event="result", **data)
            row["flags"] = ex.issues(row)
            ex.append(path, row)
            audit.inspect_result(row, start)
            print(seed, study["probe"], item["id"], row["outcome"], row["reason"], ex.warmup(row),
                  row["wall_s"], flush=True)
            if row["outcome"] == "blocked":
                return 2
        print("COMPLETE", len(list(cases(args.study, args.engine))), flush=True)
    return 0


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--disposable-qemu", action="store_true", required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--stop", type=Path)
    parser.add_argument("--engine", choices=ex.ENGINES, required=True)
    parser.add_argument("--study", choices=("probe", "risk", "recommended-fallback", "recommended-url-test"),
                        required=True)
    sys.exit(run(parser.parse_args()))
