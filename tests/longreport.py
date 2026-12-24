"""Audit temporary trials, then export *aggregate* tables only. See docs/performance-v2.1.1.md."""
import argparse
from collections import defaultdict, Counter
import csv
import datetime as dt
import itertools
import json
import math
from pathlib import Path
import re
import statistics

import numpy as np
from matrix import matrix, tuic_recheck, LINKS, SEED, STEADY, WARM

BASE = ("stage", "scene", "proto", "mode", "flows", "split", "size", "offered", "direction")
# Two-sided Student t, alpha=.05. All designs have at most ten independent trials.
T95 = (None, None, 12.7062, 4.3027, 3.1824, 2.7764, 2.5706, 2.4469, 2.3646, 2.3060, 2.2622)


def stats(xs):
    n = len(xs)
    mu = statistics.mean(xs)
    sd = statistics.stdev(xs) if n >= 2 else None
    half = T95[n]*sd/math.sqrt(n) if n >= 2 else None
    return dict(n=n, mean=mu, sd=sd, median=statistics.median(xs),
                low=mu-half if half is not None else None, high=mu+half if half is not None else None,
                minimum=min(xs), maximum=max(xs))


def export(path, records):
    if not records:
        return
    with path.open("w", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=list(records[0]), lineterminator="\n")
        writer.writeheader()
        for row in records:
            writer.writerow({k: round(v, 6) if isinstance(v, float) else v for k, v in row.items()})


def audit(row, job):
    if not all(row[k] == v for k, v in job.items()):
        raise ValueError("trial not in schedule "+row["id"])
    if not 1 <= row["attempt"] <= 3:
        raise ValueError("unexpected attempt")
    if "error" in row:
        return
    assert tuple(row["link"]) == LINKS[job["scene"]]
    assert 3 <= row["idle_samples"] <= 8
    rate, rtt, loss = row["link"]
    if rate:
        assert len(row["qdisc"]) == 2
        for qdisc in row["qdisc"]:
            speed = re.search(r"rate ([\d.]+)([KMGT])bit", qdisc)
            delay = re.search(r"delay ([\d.]+)([um]s)", qdisc)
            assert speed and float(speed[1])*dict(K=.001, M=1, G=1000, T=1e6)[speed[2]] == rate
            assert delay and float(delay[1])*(.001 if delay[2] == "us" else 1) == rtt/2
            if loss:
                assert abs(float(re.search(r"loss(?: random)? ([\d.]+)%", qdisc)[1])-loss) < .001
            else:
                assert "loss" not in qdisc
        assert .85*rtt <= row["idle"] <= 1.15*rtt+5
    assert row["cap"] == (8388608 if job["group"] in "BD" else 212992)
    if row["proto"] not in ("direct", "native"):
        assert row["rb_tb"] == [row["cap"]*2]*2
        max_stream = dict(C=32, D=32, M=16, N=24).get(job["group"])
        assert row["options"] == ({"max-stream-receive-window": max_stream << 20,
                                   "max-connection-receive-window": max_stream*5 << 19} if max_stream else {})
    phases = row["phases"]
    mode = row["mode"]
    assert len(phases) == (2 if mode[:2] in ("ud", "du") and mode != "udp" else 1)
    assert row["sockets"] and all(k >= 0 for k in row["errors"])
    for index, phase in enumerate(phases):
        assert phase["end"] - phase["first"] >= WARM+STEADY-.001
        expected = {"udp"} if mode == "udp" else {"d", "u"} if mode == "bi" else {mode[index]}
        assert set(phase["flows"]) == expected and phase["resources"]["samples"] >= 20
        for key, result in phase["flows"].items():
            if key == "udp":
                assert 0 <= result["received"] <= result["sent"] and result["sent"] > 0
                assert result["rb"] == 2*row["cap"]
                elapsed = result["end"]-result["first"]-WARM
                assert abs(result["received"]*8e-6*job["size"]/elapsed-result["mbps"]) < 1e-6
                assert abs(result["sent"]*8e-6*job["size"]/elapsed-result["actual"]) < 1e-6
                assert abs(result["loss"]-100*(1-result["received"]/result["sent"])) < 1e-6
            else:
                assert len(result["series"]) == WARM+STEADY and min(result["durations"]) >= WARM+STEADY
                assert len(result["durations"]) == row["flows"]
                assert abs(statistics.mean(result["series"][WARM:])-result["mbps"]) < 1e-5


def observed_sockets(row, phase):
    samples = [data for t, data in row["sockets"] if phase["first"]+WARM <= t < phase["end"]]
    result = {}
    if not samples:
        return result
    for i, name in enumerate(("client", "server")):
        views = [sample[i] for sample in samples]
        result[name+"_estab"] = max(view["established"] for view in views)
        queue = [v["qdisc"] for v in views]
        for k, regex in (("drops", r"dropped (\d+)"), ("backlog_pkts", r"backlog \S+ (\d+)p")):
            result[name+"_netem_"+k] = max((int(x[1]) for q in queue if (x := re.search(regex, q))), default=None)
        if row["proto"] == "hy2":
            sockets = []
            ports = set()
            for v in views:
                for header, line in zip(*[iter(v["udp"].splitlines())]*2):
                    if (i == 0 and "127.0.0.1:3" in header) or (i == 1 and ":30443 " not in header):
                        continue
                    fields = re.search(r"skmem:\(r(\d+),rb(\d+),t(\d+),tb(\d+),.*?,d(\d+)\)", line)
                    if fields:
                        sockets.append(tuple(map(int, fields.groups())))
                        ports.add(header.split()[3])
            result[name+"_udp_endpoints"] = len(ports)
            if sockets:
                for ix, field in enumerate(("r", "rb", "t", "tb", "drops")):
                    result[name+"_udp_"+field] = max(s[ix] for s in sockets)
    return result


def flatten(row, phase, key):
    flow = phase["flows"][key]
    data = dict(idle=row["idle"], mbps=flow["mbps"], elapsed_s=row["elapsed"],
                phase_s=phase["end"]-phase["first"], cap=row["cap"])
    for i, metric in enumerate(("client_rcv_err", "client_snd_err", "server_rcv_err", "server_snd_err")):
        data[metric] = row["errors"][i]
    for metric in ("ping", "echo", "gap_rtt"):
        data.update({metric+"_"+k: v for k, v in phase.get(metric, {}).items()})
    if phase["ping"]["p95"] is not None:
        data["queue_p95"] = phase["ping"]["p95"]-row["idle"]
    if key == "udp":
        for k in ("actual", "loss", "jitter", "sent", "received", "send_pps", "receive_pps", "p50",
                  "p95", "p99", "max", "missed", "send_errors", "reordered", "duplicates", "disorder", "rb"):
            data["udp_"+k] = flow[k]
        data["send_attainment"] = 100*flow["actual"]/row["offered"]
    else:
        data.update({k: flow[k] for k in ("warm_mbps", "full_mbps", "tail_mbps", "spread")})
        data["initial_mbps"] = flow["series"][0]
        data["first_two_mbps"] = statistics.mean(flow["series"][:2])
        data["start_delay"] = phase["first"]-phase["start"]
        data["gap_s"] = phase["gap"]
        data["max_flow_s"] = max(flow["durations"])
        data["min_flow_s"] = min(flow["durations"])
        if "recovered" in phase:
            data["recovery_timeout"] = int(phase["recovered"] is None)
            data["recovery_s"] = phase["recovered"]
    data.update(observed_sockets(row, phase))
    for name, value in phase["resources"].items():
        if isinstance(value, dict):
            data.update({name+"_"+k: v for k, v in value.items()})
        else:
            data[name] = value
    if "mi_cpu" in data:
        data["core_pct"] = data["mi_cpu"]+data["sb_cpu"]
        data["rss"] = data["mi_rss"]+data["sb_rss"]
        if data["mi_pss"] is not None and data["sb_pss"] is not None:
            data["pss"] = data["mi_pss"]+data["sb_pss"]
        goodput = sum(r["mbps"] for r in phase["flows"].values())
        if goodput and data["core_pct"]:
            data["mbps_per_core"] = goodput*100/data["core_pct"]
            data["cpu_s_gib"] = (8*(1 << 30)/1e6)/data["mbps_per_core"]
    return data


def groupkey(row, direction):
    return tuple(row[k] if k != "direction" else direction for k in BASE)


def describe(key):
    result = dict(zip(BASE, key))
    mbps, rtt, loss = LINKS[result["scene"]]
    result.update(rate=mbps, rtt=rtt, loss_pct=loss, bdp_mib=mbps*rtt*125/(1 << 20))
    return result


def gather(records, partial, recheck):
    manifest = {j["id"]: j for j in matrix()+(tuic_recheck() if recheck else [])}
    attempted = set()
    successes = {}
    failures = defaultdict(list)
    for row in records:
        token = row["id"]
        audit(row, manifest[token])
        if (token, row["attempt"]) in attempted:
            raise ValueError(f"duplicate attempt {token}")
        attempted.add((token, row["attempt"]))
        if "error" in row:
            failures[token].append(row)
        elif token not in successes:
            successes[token] = row
        else:
            raise ValueError(f"duplicate successful trial {token}")
    assert len({r["profile"] for r in successes.values()}) <= 1
    for token, row in successes.items():
        assert sorted(r["attempt"] for r in failures.get(token, ())) == list(range(1, row["attempt"]))
    missing = set(manifest)-set(successes)
    if missing and not partial:
        raise ValueError(f"{len(missing)} unfinished trials, e.g. {sorted(missing)[0]}")
    return manifest, successes, failures

def contrasts(groups):
    rng = np.random.default_rng(SEED)
    fields = ("mbps", "initial_mbps", "warm_mbps", "tail_mbps", "ping_p95", "queue_p95", "echo_p95",
              "core_pct", "cpu_s_gib", "rss", "pss", "udp_loss", "udp_actual", "udp_p95", "udp_jitter",
              "client_rcv_err", "server_rcv_err", "recovery_s")

    def compare(key, label, blocks, a, b):
        # Pair by replication within the same lane. The unit is a complete transfer.
        shared = sorted(set.intersection(*(set(t) for t in blocks)))
        if len(shared) < 2:
            return
        timing = ("first_two_mbps", "gap_rtt_p95", "start_delay") if key[0] in ("order", "wait") else ()
        for metric in fields + timing:
            pairs = []
            for index in shared:
                point = [t[index].get(metric) for t in blocks]
                if None not in point:
                    pairs.append([a(point), b(point)])
            n = len(pairs)
            if n < 2:
                continue
            left, right = np.asarray(pairs, dtype=float).T
            delta = right-left
            resample = rng.integers(0, n, (10000, n))
            low, high = np.percentile(delta[resample].mean(axis=1), [2.5, 97.5])
            ref = float(left.mean())
            pct, pct_lo, pct_hi = None, None, None
            if np.all(left > 0) and not label.endswith("interaction"):
                pct = 100*(right.mean()/ref-1)
                pct_lo, pct_hi = np.percentile(100*(right[resample].mean(axis=1)/left[resample].mean(axis=1)-1),
                                               [2.5, 97.5])
            yield dict(**describe(key), comparison=label, metric=metric, n=n,
                       reference=ref, treatment=float(right.mean()), change=float(delta.mean()),
                       low=low, high=high, pct=pct, pct_low=pct_lo, pct_high=pct_hi)

    def direct(key, label, x, y):
        yield from compare(key, label, [x, y], lambda v: v[0], lambda v: v[1])

    for key, block in sorted(groups.items()):
        info = describe(key)
        stage, mode, direction = info["stage"], info["mode"], info["direction"]
        for x, y in ("AC", "AB", "CD", "BD", "VA", "AM", "AN", "MC", "NC"):
            if x in block and y in block:
                yield from direct(key, y+"-"+x, block[x], block[y])
        if set(block) == set("ABCD"):
            four = [block[t] for t in "ABCD"]
            yield from compare(key, "window", four, lambda v: (v[0]+v[1])/2, lambda v: (v[2]+v[3])/2)
            yield from compare(key, "buffer", four, lambda v: (v[0]+v[2])/2, lambda v: (v[1]+v[3])/2)
            yield from compare(key, "interaction", four, lambda v: v[1]-v[0], lambda v: v[3]-v[2])
        if stage in ("wait", "order"):
            control = groups.get(groupkey({**info, "stage":"main", "mode":direction}, direction), {})
            for g in sorted(block.keys() & control.keys()):
                yield from direct(key, g+"-independent", control[g], block[g])
            if "A" in block and "C" in block and "A" in control and "C" in control:
                yield from compare(key, "order-window-interaction", [control["A"], control["C"], block["A"], block["C"]],
                                   lambda v: v[1]-v[0], lambda v: v[3]-v[2])
        if stage == "wait" and direction == mode[1]:
            immediate = groups.get(groupkey({**info, "stage":"order", "mode":mode[:2]+"0"}, direction), {})
            for g in sorted(block.keys() & immediate.keys()):
                yield from direct(key, g+"-immediate", immediate[g], block[g])


def aggregate(records, environments, out, partial=False, recheck=False):
    manifest, successes, failures = gather(records, partial, recheck)
    if not successes:
        raise ValueError("no complete measurements")
    out.mkdir(exist_ok=True, parents=True)
    groups = defaultdict(lambda: defaultdict(dict))
    series = defaultdict(list)
    lanes = defaultdict(list)
    counts = Counter()
    errors = Counter()
    for token, job in manifest.items():
        row = successes.get(token)
        state = tuple(job[k] for k in BASE[:-1])+ (job["group"],)
        counts[state, "planned"] += 1
        counts[state, "failed"] += len(failures.get(token, ()))
        for attempt in failures.get(token, ()):
            errors[job["stage"], attempt["error"]] += 1
        if not row:
            continue
        counts[state, "ok"] += 1
        if row["mode"] == "udp" and not row["phases"][0]["flows"]["udp"]["received"]:
            # This is a valid measurement of a delivery failure. Do not discard or retry it.
            counts[state, "zero_delivery"] += 1
        counts[state, "retried"] += int(row["attempt"] > 1)
        for phase in row["phases"]:
            for direction, flow in phase["flows"].items():
                key = groupkey(row, direction)
                idx = (job["lane"], job["trial"])
                assert idx not in groups[key][job["group"]]
                groups[key][job["group"]][idx] = flatten(row, phase, direction)
                if job["stage"] == "main":
                    lanes[key, job["group"], "1-4" if job["lane"] < 5 else "5"].append(flow["mbps"])
                if job["stage"] in ("main", "order", "wait"):
                    for sec, value in enumerate(flow["series"], 1):
                        series[key, job["group"], sec].append(value)
    summary = []
    measures = []
    for key, blocks in sorted(groups.items()):
        for g, block in sorted(blocks.items()):
            base = dict(**describe(key), group=g)
            values = defaultdict(list)
            for data in block.values():
                for k, v in data.items():
                    if v is not None:
                        values[k].append(v)
            for metric, samples in sorted(values.items()):
                measures.append(dict(**base, metric=metric, **stats(samples)))
            stats_row = dict(**base, **stats(values["mbps"]))
            for name in ("idle", "initial_mbps", "warm_mbps", "full_mbps", "tail_mbps", "ping_p95", "queue_p95",
                         "echo_p95", "core_pct", "rss", "pss", "cpu_s_gib", "recovery_s", "gap_s", "udp_actual",
                         "udp_loss", "udp_p95", "udp_jitter", "client_rcv_err", "server_rcv_err"):
                stats_row[name] = statistics.mean(values[name]) if values[name] else None
            summary.append(stats_row)
    outcomes = [dict(**dict(zip(BASE[:-1]+("group",), state)),
                     **{k: counts[state,k] for k in ("planned", "ok", "failed", "retried", "zero_delivery")})
                for state in sorted({k for k, _ in counts})]
    export(out/"outcomes.csv", outcomes)
    export(out/"summary.csv", summary)
    export(out/"sensitivity.csv", [dict(**describe(key), group=g, lanes=lane,
                                        n=len(seq), mean=statistics.mean(seq))
                                   for (key, g, lane), seq in sorted(lanes.items())])
    export(out/"metrics.csv", measures)
    export(out/"contrasts.csv", list(contrasts(groups)))
    export(out/"series.csv", [dict(**describe(key), group=g, second=sec, **stats(values))
                              for (key, g, sec), values in sorted(series.items())])
    envs = {}
    assert len({tuple(e["engines"]) for e in environments}) == 1
    assert len({e["profile"] for e in environments}) == 1
    for env in environments:
        label = env["commit"]
        meta = {k: v for k, v in env.items() if k not in ("lane", "started", "mem")}
        if label in envs:
            assert meta == envs[label]
        envs[label] = meta
    available = [int(e["mem"][2].split()[1]) for e in environments]
    sources = {tuple(r["udp_source"]) for r in successes.values() if "udp_source" in r}
    assert len(sources) <= 1
    for r in successes.values():
        version = "baseline" if r["group"] == "V" else "commit"
        assert any(e["lane"] == r["lane"] and e[version] == r["version"] and
                   e["profile"] == r["profile"] for e in environments)
    rows = list(successes.values()) + list(itertools.chain.from_iterable(failures.values()))
    first = min(r["started"] for r in rows)
    last = max(r["started"]+r["elapsed"] for r in rows)
    utc = lambda t: dt.datetime.fromtimestamp(t, dt.timezone.utc).isoformat(timespec="seconds")
    report = dict(planned=len(manifest), completed=len(successes), failed_attempts=sum(errors.values()),
                  zero_delivery=sum(r["zero_delivery"] for r in outcomes),
                  retries=sum(max(0, r["attempt"]-1) for r in successes.values()),
                  failures=[dict(stage=k[0], reason=k[1], count=n) for k, n in errors.items()],
                  start=utc(first), finish=utc(last), wall_s=round(last-first, 2),
                  trial_s=round(sum(r["elapsed"] for r in rows), 2), environment=envs,
                  min_available_kib=min(available), max_available_kib=max(available),
                  measured={k:dict(planned=sum(r["planned"] for r in outcomes if r["stage"] == k),
                                   complete=sum(r["ok"] for r in outcomes if r["stage"] == k))
                            for k in sorted(set(job["stage"] for job in manifest.values()))},
                  native_source=dict(zip(("udp_load.c", "udp_load.py"), next(iter(sources), ()))),
                  native_binary=sorted({r["udp_binary"] for r in successes.values() if "udp_binary" in r}))
    (out/"run.json").write_bytes((json.dumps(report, indent=2)+"\n").encode())
    print(report["completed"], "/", report["planned"], "valid,", report["failed_attempts"], "failed attempts")


def read_inputs(inputs):
    for folder in inputs:
        for file in sorted(folder.rglob("*")):
            if file.suffix in (".ok", ".err") or file.name == "env.json":
                yield file.name, json.loads(file.read_bytes())


def summarize(files, out, partial=False, recheck=False):
    environments, rows = [], []
    for name, data in files:
        (environments if name == "env.json" else rows).append(data)
    aggregate(rows, environments, out, partial, recheck)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("inputs", type=Path, nargs="+")
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--partial", action="store_true", help="temporary progress check only")
    parser.add_argument("--tuic-recheck", action="store_true", help="require the 30 supplementary trials too")
    args = parser.parse_args()
    summarize(read_inputs(args.inputs), args.out, args.partial, args.tuic_recheck)
