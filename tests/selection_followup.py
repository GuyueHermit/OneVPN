"""Audit the extended window, delay controls and HTTP/HTTPS probe comparisons."""
import argparse
from collections import Counter
import json
from pathlib import Path

import experiment as ex
import experiment_report as audit
import tolerance


def endpoints(row):
    """Look backwards using only completed responses available at each cutoff."""
    output = dict(engine=row["engine"], fault=row["fault"], id=row["id"], attempt=row["attempt"],
                  phase=row["phase"], result=row["outcome"], reason=row["reason"])
    restored, interval = row["restored_ms"], row["interval_s"]
    for n in (2, 4, 6):
        until = restored + n*interval*1000 + 6000
        audit.require(row["cutoff_ms"]+.1 >= until, "short window")
        received = [(end, route) for begin, end, route in row["requests"] if begin >= restored and end <= until]
        valid = sorted((end, route) for end, route in received if route)
        output[f"success_{n}"] = len(valid)
        output[f"failure_{n}"] = len(received)-len(valid)
        output[f"preferred_seen_{n}"] = any(route == "naive-https" for _, route in valid)
        output[f"last_route_{n}"] = valid[-1][1] if valid else None
        output[f"last_age_ms_{n}"] = round(until-valid[-1][0], 2) if valid else None
    return output


def longer(folder):
    groups, rows = [], []
    for engine in ex.ENGINES:
        for fault in ("disconnect", "steady"):
            kind, prefix = ("formal", "longer") if fault == "disconnect" else ("control", "steady")
            path = folder / kind / f"{prefix}-{engine[0]}f.jsonl.gz"
            all_attempts = list(audit.read_file(path, kind))
            ids = audit.first_attempts(all_attempts)
            expected = {ex.case(engine, "fallback", 100, .5, 20, fault, 30, n, 270)["id"] for n in range(ex.N)}
            audit.require({r["id"] for r in ids} == expected and len(ids) == ex.N, "missing or duplicate IDs")
            selected = {(r["id"], r["attempt"]) for r in ids}
            observed = [endpoints(r) for r in ex.records(path) if r["event"] == "result"
                        and (r["id"], r["attempt"]) in selected]
            audit.require(len(observed) == ex.N, "wrong number of attempts")
            group = dict(engine=engine, fault=fault, n=len(observed), attempts=len(all_attempts))
            group.update(preferred_seen_by_2=sum(v["preferred_seen_2"] for v in observed),
                         preferred_seen_by_6=sum(v["preferred_seen_6"] for v in observed))
            for n in (2, 4, 6):
                routes = Counter(v[f"last_route_{n}"] for v in observed)
                group[f"preferred_{n}"] = routes["naive-https"]
                group[f"missing_{n}"] = routes[None]
            group["other_2_preferred_6"] = sum(r["last_route_2"] not in (None, "naive-https")
                                                  and r["last_route_6"] == "naive-https" for r in observed)
            group["preferred_2_other_6"] = sum(r["last_route_2"] == "naive-https"
                                                  and r["last_route_6"] not in (None, "naive-https") for r in observed)
            groups.append(group)
            rows.extend(observed)
    return groups, rows


def timings(root):
    for engine in ex.ENGINES:
        for ms in (0, 15):
            for run in ("quick", "default"):
                path = root / (run + "-" + engine[0] + str(ms) + ".json")
                item = json.loads(path.read_bytes())
                rows = item.pop("samples")
                audit.require(item == dict(engine=engine, quick=run == "quick", tolerance=ms), "wrong arm")
                clock = -1
                for row in rows:
                    audit.require(set(row) == {"phase", "t", "delays", "selected", "route"}
                                  and row["route"] in set("ABCDE") and row["selected"] in set("ABCDE")
                                  and audit.number(row["t"]) and row["t"] >= clock
                                  and row["phase"] in range(len(tolerance.PHASES))
                                  and len(row["delays"]) == 5 and all(audit.number(d) and d > 0 for d in row["delays"]),
                                  "unknown response or time")
                    clock = row["t"]
                audit.require(clock >= (7 if run == "quick" else 120)*len(tolerance.PHASES), "short timing control")
                for part in tolerance.summarize(rows):
                    yield dict(engine=engine, interval_s=1 if item["quick"] else 60, tolerance_ms=ms, **part)


PLAIN_WORKER = "161a7d66f063293aca253db12355a15018e76aac51a29fea1ab405b6c4811049"
TLS_WORKER = "80d1978d30268904bc77e6fd0d765f8618761843fae33794e4b4aaf50ca84a77"


def health_cases(rows, engine, fault):
    wanted = {ex.case(engine, "fallback", *link, fault, 30, n, 270)["id"]
              for link in ((30, 0, 0), (100, 0.5, 20)) for n in range(ex.N)}
    first = audit.first_attempts(rows)
    audit.require({r["id"] for r in first} == wanted and len(first) == len(wanted),
                  "unexpected engine, fault, interval or missing health observations")
    audit.require(len({r["config"] for r in rows}) == 1, "mixed probe configurations")
    return rows[0]["config"]


def health(root):
    """The policy is fixed. Do not merge the additional observations with the original trial IDs."""
    environments = set()
    for scheme, worker in (("http", PLAIN_WORKER), ("https", TLS_WORKER)):
        configs = set()
        for engine in ex.ENGINES:
            for fault, kind in (("disconnect", "formal"), ("steady", "control")):
                path = root / scheme / kind / f"{fault}-{engine[0]}f.jsonl.gz"
                for r in ex.records(path):
                    if r["event"] == "environment":
                        audit.require(r["worker_sha256"] == worker, "mismatched probe type")
                        environments.add(ex.digest({k: v for k, v in r.items() if k not in ("worker_sha256", "config")}))
                        audit.require(len(environments) == 1, "unmatched HTTP and HTTPS environments")
                rows = list(audit.read_file(path, kind))
                configs.add(health_cases(rows, engine, fault))
                audit.require(len(configs) == 1, "probe environment changed")
                for group in audit.groups(kind, rows):
                    yield dict(probe=scheme, **group)


def report(root, out):
    totals, rows = longer(root/"window")
    timing_rows = list(timings(root/"tolerance"))
    checks = list(health(root))
    out.mkdir(parents=True, exist_ok=False)
    audit.table(out/"windows.csv", rows)
    audit.table(out/"window_totals.csv", totals)
    audit.table(out/"paths.csv", timing_rows)
    audit.table(out/"health.csv", checks)
    print(len(rows), "extended observations,", len(timing_rows), "delay phases,", len(checks), "probe groups")


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--input", type=Path, required=True)
    cli.add_argument("--output", type=Path, required=True)
    args = cli.parse_args()
    report(args.input, args.output)
