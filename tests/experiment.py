"""Resumable O05 experiment planner and runner. No wall-clock acceleration."""
import argparse
import csv
import gzip
import hashlib
import itertools
import json
import math
import os
from pathlib import Path
import platform
import random
import shutil
import signal
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import onevpn
import profiles as p

ENGINES = ("MIHOMO", "CONCORD")
POLICIES = ("fallback", "url-test")
RTT = (30, 100, 200, 300)
LOSS = (0, 0.5, 1, 3, 5)
JITTER = (0, 20, 50)
FAULTS = ("disconnect", "loss", "throttle", "dns")
CONTROLS = ("steady", "tcp", "udp", "all", "vps", "probe")
INTERVALS = (10, 15, 20, 30, 45, 60)
N = 30
DESIGN = 4
STAGES = ("isolation", "credentials", "caddy", "netem", "calibration", "transport", "client",
          "warmup", "fault", "restore", "summarize", "worker")
EXCEPTIONS = frozenset(("AssertionError", "ValueError", "RuntimeError", "KeyError", "TypeError",
                        "FileNotFoundError", "OSError", "TimeoutError", "TimeoutExpired", "CalledProcessError",
                        "ConnectionError", "PermissionError", "JSONDecodeError", "SSLError", "unclassified"))
FAILURES = {"", "no_priority_return", "unexpected_route", "dns_not_exercised", "no_warm_route",
            "no_sustained_alternate", "no_post_fault_route", "worker_deadline", "worker_start",
            "runner_interrupted", "unclassified"} | {s+"_"+k for s in STAGES for k in EXCEPTIONS}
WARM = {"warm_probes", "warm_requests", "warm_ms"}
IDEAL = (5, 4)


def blocked(stage, error):
    # No arguments, repr or arbitrary exception class name crosses the lab boundary.
    kind = type(error).__name__
    stage = stage if stage in STAGES else "worker"
    return dict(outcome="blocked", reason=stage+"_"+(kind if kind in EXCEPTIONS else "unclassified"))


def warmup(row):
    if not WARM <= row.keys():
        return "unknown"
    counts = row["warm_probes"], row["warm_requests"]
    if min(counts) < 1:
        return "insufficient"
    return "full" if all(a >= b for a, b in zip(counts, IDEAL)) else "partial"


def issues(row):
    """Independent dimensions. Preserve the primary historical verdict verbatim."""
    flags = set()
    if row.get("reason"):
        flags.add(row["reason"] if row["reason"] in FAILURES else "unclassified")
    if "cutoff_ms" in row:
        if row["fault"] in FAULTS + ("tcp", "udp") and row.get("sustained_ms") is None:
            flags.add("no_sustained_alternate")
        if "requests" in row:
            after = [route for start, _, route in row["requests"] if start >= row["restored_ms"] and route]
            if not after:
                flags.add("no_post_fault_route")
            elif row["policy"] == "fallback" and after[-1] != "naive-https":
                flags.add("no_priority_return")
            if row["fault"] in ("all", "vps") and any(
                    name and start >= row["effective_ms"] and row["effective_ms"]+4000 < end <= row["restored_ms"]
                    for start, end, name in row["requests"]):
                flags.add("unexpected_route")
        if row["fault"] == "dns" and row.get("dns_drops") == 0:
            flags.add("dns_not_exercised")
    return sorted(flags)

# Pre-registered limits. Never change production defaults from a pilot run.
LIMITS = {"failure_increase_pp": 1, "false_switch_increase_per_trial": 0.05,
          "probe_byte_increase_pct": 25, "cpu_increase_pct": 10, "rss_increase_pct": 10,
          "p95_improvement_pct": 15}
TOTAL = len(RTT) * len(LOSS) * len(JITTER) * len(FAULTS) * len(INTERVALS) * N * 4


def settings(*, previous=False, anytls271=False):
    # Pre-AnyTLS measurements used the old default. Recreate its exact order
    # without changing the live default or accepting mixed route identities.
    nodes = ("reality", "trojan", "hy2") if previous else p.RECOMMENDED
    if anytls271:
        nodes = ("reality", "anytls", "hy2")
    keys = [*nodes, *p.NAIVE_NAMES]
    names = [p.NAIVE_NAMES[k] if k in p.NAIVE_NAMES else p.NODES[k][2] for k in keys]
    checks = ",".join((*nodes, "naive")) if previous else "default"
    doc = p.profile([{"name": n} for n in names], health_check=checks)
    return {g["type"]: g for g in doc["proxy-groups"][1:]}


def digest(data):
    return hashlib.sha256(json.dumps(data, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def case(engine, policy, rtt, loss, jitter, fault, interval, repeat, seed):
    ident = f"{engine.lower()}-{policy}-r{rtt}-l{loss}-j{jitter}-{fault}-i{interval}-n{repeat:02d}"
    # Matched phase across intervals and engines, stratified in each block of three.
    phase_key = [seed, rtt, loss, jitter, fault, repeat]
    sub_seed = int(digest(phase_key)[:12], 16)
    phase = (repeat % 3 + random.Random(sub_seed).random()) / 3
    return dict(id=ident, engine=engine, policy=policy, rtt_ms=rtt, loss_pct=loss, jitter_ms=jitter,
                fault=fault, interval_s=interval, repeat=repeat, seed=sub_seed, phase=round(phase, 8))


def sampled(network, fault, policy, interval, groups):
    """Membership of the shortened 2.7.0 run, independent of observed outcomes."""
    if network == (100, 0.5, 20):
        return True
    if network in ((30, 0, 0), (300, 5, 50)):
        return fault == "disconnect" or interval == groups[policy]["interval"]
    return network in ((200, 1, 20), (200, 3, 50)) and interval == groups[policy]["interval"]


def plan(suite, seed):
    groups = settings()
    networks = list(itertools.product(RTT, LOSS, JITTER))
    typical = [(100, 0.5, 20), (30, 0, 0), (300, 5, 50), (200, 1, 20)]
    networks = typical + [row for row in networks if row not in typical]
    if suite == "pilot":
        for rep, (rtt, loss, jitter), fault, policy, engine in itertools.product(
                range(3), typical, FAULTS + CONTROLS, POLICIES, ENGINES):
            yield case(engine, policy, rtt, loss, jitter, fault, groups[policy]["interval"], rep, seed)
        return
    if suite == "controls":
        for rep, network, fault, policy, engine in itertools.product(
                range(N), typical, CONTROLS, POLICIES, ENGINES):
            yield case(engine, policy, *network, fault, groups[policy]["interval"], rep, seed)
        return
    # Interleave matched defaults and alternatives, rotating the starting interval.
    for network, fault, rep in itertools.product(networks, FAULTS, range(N)):
        offset = rep % len(INTERVALS)
        for interval, policy, engine in itertools.product(
                INTERVALS[offset:] + INTERVALS[:offset], POLICIES, ENGINES):
            if suite in ("sampled", "additional"):
                if sampled(network, fault, policy, interval, groups) != (suite == "sampled"):
                    continue
            yield case(engine, policy, *network, fault, interval, rep, seed)


def percentile(values, level):
    """Nearest rank, including nonrecoveries at +infinity (reported as null)."""
    if not values:
        return None
    ranked = sorted(float("inf") if x is None else x for x in values)
    value = ranked[max(0, math.ceil(len(values) * level) - 1)]
    return value if math.isfinite(value) else None


def wilson(errors, n):
    if not n:
        return None
    p0, z = errors / n, 1.95996398454
    scale = 1 + z*z/n
    center = (p0 + z*z/(2*n)) / scale
    radius = z * math.sqrt(p0*(1-p0)/n + z*z/(4*n*n)) / scale
    return [round(100 * max(0, center-radius), 2), round(100 * min(1, center+radius), 2)]


def records(path):
    op = gzip.open if path.suffix == ".gz" else open
    with op(path, "rt", encoding="utf-8") as f:
        for line in f:
            if line.strip():
                yield json.loads(line)


def recover_tail(path):
    """Handle power loss during the last write. Never skip a damaged complete line."""
    with path.open("r+b") as stream:
        end = stream.seek(0, os.SEEK_END)
        if not end:
            return
        cursor = end
        while cursor:
            start = max(0, cursor - 65536)
            stream.seek(start)
            split = stream.read(cursor - start).rfind(b"\n")
            if split >= 0:
                cursor = start + split + 1
                break
            cursor = start
        if cursor == end:
            return
        stream.seek(cursor)
        tail = stream.read()
        try:
            json.loads(tail)
        except (ValueError, UnicodeError):
            # Preserve the exact torn bytes under a separate name before resuming.
            copy = path.with_name(path.name + ".partial-" + str(time.time_ns()))
            with copy.open("xb") as f:
                f.write(tail)
                f.flush()
                os.fsync(f.fileno())
            stream.truncate(cursor)
        else:
            stream.write(b"\n")
        stream.flush()
        os.fsync(stream.fileno())


def finished(rows, config, retry=False):
    return {r["id"] for r in rows if r.get("event") == "result" and r["config"] == config
            and r["outcome"] != "blocked" and (not retry or r["outcome"] == "ok")}


def append(path, obj):
    # A crash leaves a separate "start" event. Never overwrite earlier failures.
    with path.open("a", encoding="utf-8", newline="\n") as out:
        out.write(json.dumps(obj, ensure_ascii=False, separators=(",", ":")) + "\n")
        out.flush()
        os.fsync(out.fileno())


def environment(seed, study=None):
    groups = settings()
    binary = {}
    for name in (*ENGINES, "SB", "CADDY"):
        path = shutil.which(os.environ.get(name, ""))
        if not path:
            raise ValueError("missing " + name)
        binary[name] = hashlib.sha256(Path(path).read_bytes()).hexdigest()
    for name in ("hysteria", "xray"):
        path = Path(shutil.which(os.environ["SB"])).resolve().with_name(name)
        binary[name] = hashlib.sha256(path.read_bytes()).hexdigest()
    info = dict(design=DESIGN, version=onevpn.VERSION, profile_digest=digest(groups), groups=groups,
                binaries=binary, seed=seed, limits=LIMITS, kernel=platform.release(), arch=platform.machine(),
                worker_sha256=hashlib.sha256((ROOT / "tests/experiment_lab.py").read_bytes()).hexdigest(),
                python=platform.python_version(), cpus=os.cpu_count(), formal_trials=TOTAL)
    if study:
        info["study"] = study
    info["config"] = digest(info)
    # Publish the preflight helper separately from the timed worker. A setup
    # timeout can be corrected without invalidating completed measurements.
    info["readiness_sha256"] = hashlib.sha256((ROOT / "tests/smoke.py").read_bytes()).hexdigest()
    return info


def guard():
    if (sys.platform != "linux" or os.geteuid() != 0 or os.uname().nodename != "onevpn-lab"
            or "QEMU" not in Path("/sys/class/dmi/id/sys_vendor").read_text()
            or not Path("/root/lab.crt").is_file() or os.environ.get("GITHUB_ACTIONS")):
        raise ValueError("requires a disposable onevpn-lab QEMU guest")
    for tool in ("tc", "unshare", "ip", "openssl"):
        if not shutil.which(tool):
            raise ValueError("missing " + tool)


def trial(item):
    start = time.monotonic()
    with tempfile.TemporaryDirectory() as tmp:
        result = Path(tmp) / "measurement.json"
        cmd = ["unshare", "--net", "--", sys.executable, "-B", str(ROOT / "tests/experiment_lab.py"),
               json.dumps(item), str(result)]
        proc = None
        try:
            proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                    start_new_session=True, cwd=tmp)
            windows = item.get("study", {}).get("windows", 2)
            proc.wait(timeout=150 + (6+windows) * item["interval_s"])
            if result.is_file():
                data = json.loads(result.read_bytes())
            else:
                data = dict(outcome="blocked", reason="worker_start")
        except subprocess.TimeoutExpired:
            data = dict(outcome="timeout", reason="worker_deadline")
        except (OSError, ValueError) as exc:
            data = blocked("worker", exc)
        finally:
            if proc and proc.poll() is None:
                os.killpg(proc.pid, signal.SIGKILL)
                proc.wait()
        if not isinstance(data, dict) or data.get("reason") not in FAILURES:
            data = dict(outcome="blocked", reason="unclassified")
        data["wall_s"] = round(time.monotonic()-start, 3)
        return data


def run(args):
    if not args.disposable_qemu:
        raise ValueError("--disposable-qemu required")
    guard()
    env = environment(args.seed)
    import fcntl
    with args.output.open("ab") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        recover_tail(args.output)
        return run_locked(args, env)


def resume_history(path, *, field="outcome"):
    """Under the run lock, close a start left behind by an interrupted writer."""
    last = None
    for last in records(path):
        yield last
    if last and last["event"] == "start":
        # Downtime is unknown. Do not count it as measured latency or a timeout.
        interrupted = dict(last, event="result", reason="runner_interrupted", wall_s=None, **{field: "blocked"})
        append(path, interrupted)
        yield interrupted


def run_locked(args, env):
    extra = itertools.chain.from_iterable(records(path) for path in args.input or ())
    history = itertools.chain(resume_history(args.output), extra)
    done = finished(history, env["config"], args.retry_failures)
    append(args.output, dict(event="environment", **env))
    taken = failures = 0
    for i, item in enumerate(plan(args.suite, args.seed)):
        if item["id"] in done or args.id and item["id"] not in args.id:
            continue
        if i % args.shards != args.shard or args.engine and item["engine"] != args.engine:
            continue
        if args.policy and item["policy"] != args.policy or args.fault and item["fault"] != args.fault:
            continue
        if args.interval and item["interval_s"] != args.interval:
            continue
        if args.network and args.network != f"{item['rtt_ms']},{item['loss_pct']},{item['jitter_ms']}":
            continue
        tag = dict(**item, config=env["config"], version=env["version"], attempt=time.time_ns())
        append(args.output, dict(event="start", **tag))
        data = trial(dict(item, study=env["study"]) if "study" in env else item)
        row = dict(event="result", **tag, **data)
        row["flags"] = issues(row)
        append(args.output, row)
        print(item["id"], data["outcome"], data.get("reason", ""), data["wall_s"], flush=True)
        taken += 1
        failures += int(data["outcome"] != "ok")
        if data["outcome"] == "blocked":
            return 2
        if args.limit and taken >= args.limit:
            break
    if not taken:
        print("No pending matches. Verify case ID, selection and existing results.")
        return 2
    return int(bool(failures))


def rounded_mean(values):
    # Keep rounding stable across runtimes with different float sum implementations.
    return round(math.fsum(values)/len(values), 3) if values else None


def aggregate(rows):
    grouped = {}
    for row in rows:
        if row["event"] != "result":
            continue
        key = (row["config"], row["id"].rsplit("-n", 1)[0])
        # Do not hold every request, decision and /proc sample in memory.
        compact = {k: v for k, v in row.items() if k not in ("requests", "decisions", "probes", "resources", "receipts", "history")}
        grouped.setdefault(key, []).append(compact)
    for (config, name), items in sorted(grouped.items()):
        # The first non-blocked observation per ID is the primary analysis.
        unique = {}
        for r in sorted(items, key=lambda v: v["attempt"]):
            if r["outcome"] != "blocked":
                unique.setdefault(r["id"], r)
        data = list(unique.values())
        n = len(data)
        failures = sum(r["outcome"] != "ok" for r in data)
        bounds = wilson(failures, n)
        example = items[0]
        params = {k: example[k] for k in ("engine", "policy", "rtt_ms", "loss_pct", "jitter_ms", "fault", "interval_s")}
        phases = [sum(int(r["phase"] * 3) == i for r in data) for i in range(3)]
        result = dict(config=config, group=name, **params, attempts=len(items), n=n, failures=failures,
                      blocked=sum(r["outcome"] == "blocked" for r in items),
                      timeouts=sum(r["outcome"] == "timeout" for r in data),
                      failure_pct=round(100*failures/n, 2) if n else None, failure_95pct=bounds,
                      pilot=n < N, planned_early=phases[0], planned_middle=phases[1], planned_late=phases[2])
        alternate = example["fault"] in FAULTS + ("tcp", "udp")
        fallback = example["policy"] == "fallback"
        result["no_alternate"] = sum(r.get("recovery_ms") is None for r in data) if alternate else None
        result["no_sustained"] = sum(r.get("sustained_ms") is None for r in data) if alternate else None
        result["no_first_return"] = sum(r.get("failback_ms") is None for r in data) if fallback else None
        result["not_preferred_at_end"] = sum(r.get("reason") == "no_priority_return" for r in data) if fallback else None
        for q in (50, 95, 99):
            for field, prefix, enabled in (("recovery_ms", "", alternate), ("sustained_ms", "sustained_", alternate),
                                           ("failback_ms", "first_return_", fallback)):
                values = [r.get(field) for r in data] if enabled else []
                result[f"{prefix}p{q}_ms"] = percentile(values, q / 100)
        for field in ("false_switches", "oscillations", "fault_switches", "longest_failed_run", "long_interrupted",
                      "probe_count", "probe_bytes", "cpu_s", "peak_rss_mib", "wall_s", "measured_rtt_ms",
                      "measured_loss_pct", "measured_jitter_ms", "delay_samples", "outside_tolerance"):
            values = [r[field] for r in data if r.get(field) is not None]
            result[field] = rounded_mean(values)
            if field in ("false_switches", "oscillations", "fault_switches", "probe_bytes", "probe_count",
                         "long_interrupted", "delay_samples", "outside_tolerance"):
                result[field + "_total"] = sum(values) if values else None
            if field == "longest_failed_run":
                result["max_failed_run"] = max(values, default=None)
        result["long_n"] = sum(r.get("long_interrupted") is not None for r in data)
        result["measured_n"] = sum("cutoff_ms" in r for r in data)
        for field, suffix, factor in (("cpu_s", "cpu_pct_one_core", 100), ("probe_count", "probes_per_min", 60),
                                      ("probe_bytes", "probe_bytes_per_min", 60)):
            values = [factor*r[field] / (r["injection_since_start_s"] + r["cutoff_ms"]/1000)
                      for r in data if field in r and r.get("cutoff_ms")]
            result[suffix] = rounded_mean(values)
        yield result


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("operation", choices=("manifest", "run", "report"))
    cli.add_argument("--output", required=True, type=Path)
    cli.add_argument("--input", type=Path, nargs="+")
    cli.add_argument("--suite", choices=("formal", "pilot", "controls", "sampled", "additional"), default="formal")
    cli.add_argument("--limit", type=int)
    cli.add_argument("--seed", type=int, default=270)
    cli.add_argument("--engine", choices=ENGINES)
    cli.add_argument("--policy", choices=POLICIES)
    cli.add_argument("--fault", choices=FAULTS + CONTROLS)
    cli.add_argument("--network", help="RTT,loss,jitter e.g. 100,0.5,20")
    cli.add_argument("--interval", type=int, choices=INTERVALS)
    cli.add_argument("--id", action="append")
    cli.add_argument("--shards", type=int, default=1)
    cli.add_argument("--shard", type=int, default=0)
    cli.add_argument("--retry-failures", action="store_true")
    cli.add_argument("--disposable-qemu", action="store_true")
    args = cli.parse_args()
    if not 0 <= args.shard < args.shards or args.limit is not None and args.limit < 1:
        cli.error("invalid shard or limit")
    if args.input and any(p.resolve() == args.output.resolve() or not p.is_file() for p in args.input):
        cli.error("provide existing inputs different from --output")
    if args.operation == "run":
        if args.output.suffix == ".gz":
            cli.error("run writes plain append-only JSONL")
        return run(args)
    if args.operation == "manifest":
        with args.output.open("xb") as file, gzip.GzipFile(fileobj=file, mode="wb", filename="", mtime=0) as out:
            info = dict(event="design", version=onevpn.VERSION, groups=settings(), seed=args.seed,
                        design=DESIGN, limits=LIMITS, suite=args.suite)
            out.write((json.dumps(info) + "\n").encode())
            for n, item in enumerate(plan(args.suite, args.seed), 1):
                out.write((json.dumps(item, separators=(",", ":")) + "\n").encode())
        print(n, "trials", hashlib.sha256(args.output.read_bytes()).hexdigest())
        return 0
    if not args.input:
        cli.error("report requires existing --input files")
    with args.output.open("x", encoding="utf-8", newline="") as out:
        writer = None
        for row in aggregate(itertools.chain.from_iterable(records(p) for p in args.input)):
            if writer is None:
                writer = csv.DictWriter(out, fieldnames=list(row))
                writer.writeheader()
            writer.writerow(row)
    return 0 if writer else 2


if __name__ == "__main__":
    sys.exit(main())
