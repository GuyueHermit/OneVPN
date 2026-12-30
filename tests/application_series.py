"""Collect a balanced application recovery series without sharing a network namespace."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import time

import experiment as ex

FAULTS = ("disconnect", "all", "probe")
WORKER = Path(__file__).with_name("application_vm.py")


def plan(engine, count):
    intervals = ex.settings()
    for n in range(count):
        for k in range(len(FAULTS)):
            fault = FAULTS[(n+k) % len(FAULTS)]
            for policy in ex.POLICIES[::(-1 if (n+k) % 2 else 1)]:
                yield ex.case(engine, policy, 100, 0, 0, fault, intervals[policy]["interval"], n, 274)


def measure(item):
    cmd = ["unshare", "--net", "--", sys.executable, "-B", str(WORKER), "--disposable-qemu",
           "--engine", item["engine"], "--policy", item["policy"], "--fault", item["fault"],
           "--repeat", str(item["repeat"])]
    with subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, start_new_session=True) as child:
        try:
            out, _ = child.communicate(timeout=115 + 6*item["interval_s"])
            row = json.loads(out)
            assert all(row[k] == v for k, v in item.items())
            assert row["status"] in ("ok", "failed", "blocked")
            assert child.returncode == {"ok": 0, "failed": 1, "blocked": 2}[row["status"]]
            return row
        except subprocess.TimeoutExpired:
            return dict(item, status="timeout", reason="worker_deadline")
        except (AssertionError, ValueError, KeyError, TypeError) as error:
            return dict(item, status="blocked", reason=ex.blocked("worker", error)["reason"])
        finally:
            if child.poll() is None:
                os.killpg(child.pid, signal.SIGKILL)
                child.wait()


def run(args):
    import fcntl
    ex.guard()
    if not __debug__ or args.output.is_symlink() or args.output.suffix != ".jsonl":
        raise ValueError("requires assertions and a plain .jsonl file")
    env = dict(ex.environment(274), application_sha256=hashlib.sha256(WORKER.read_bytes()).hexdigest(),
               event="environment", repeats=args.repeats, engine=args.engine)
    with args.output.open("a+", encoding="utf-8") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        lock.seek(0)
        records = [json.loads(line) for line in lock]
        if not records:
            ex.append(args.output, env)
        elif records[0] != env:
            raise ValueError("different environment")
        done = {row["id"] for row in records[1:] if row["event"] == "result" and row["status"] != "blocked"}
        for item in plan(args.engine, args.repeats):
            if item["id"] in done:
                continue
            if args.stop and args.stop.exists():
                return 3
            attempt = time.time_ns()
            ex.append(args.output, dict(item, attempt=attempt, event="start"))
            start = time.monotonic()
            row = measure(item)
            ex.append(args.output, dict(row, attempt=attempt, event="result", wall_s=round(time.monotonic()-start, 3)))
            print(item["id"], row["status"], row.get("reason", ""), row.get("frames", []), flush=True)
            if row["status"] == "blocked":
                return 2
        print("COMPLETE", len(list(plan(args.engine, args.repeats))), flush=True)
    return 0


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--disposable-qemu", required=True, action="store_true")
    parser.add_argument("--engine", choices=ex.ENGINES, required=True)
    parser.add_argument("--repeats", type=int, choices=range(1, 31), default=30)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--stop", type=Path)
    sys.exit(run(parser.parse_args()))
