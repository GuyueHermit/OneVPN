"""Frozen, paired trial allocation. No network or sysctl access."""
import argparse
from collections import Counter
import csv
import random
import sys

from bench import SCENES

LINKS = {f"S{i+1}": row for i, row in enumerate(SCENES)}
LINKS.update({f"B{b}": (b, 150, 0) for b in (100, 300, 400, 750, 1000)})
LINKS.update({f"R{r}": (500, r, 0) for r in (20, 50, 100, 200, 250)})
LINKS["OPEN"] = (0, 0, 0)
PRIMARY = ("S3", "S7", "S8")
SEED = 211057
LANES = 5
WARM, STEADY = 5, 30


def matrix():
    rng = random.Random(SEED)
    jobs = []
    costs = [0]*LANES

    def block(stage, scenes, groups, modes, reps, *, proto="hy2", flows=1, size=0, offered=0, split=False):
        for scene in scenes:
            for mode in modes:
                start = min(range(LANES), key=costs.__getitem__)
                for trial in range(1, reps+1):
                    # All treatments in a block share the same CPU set, guest and replication.
                    lane = (start+trial-1) % LANES
                    schedule = list(groups)
                    rng.shuffle(schedule)
                    for group in schedule:
                        token = f"{stage}-{scene}-{proto}-{mode}-{flows}-{size}-{offered}-{trial:02}-{group}"
                        sec = 78 if mode[:2] in ("du", "ud") else 41
                        costs[lane] += sec
                        jobs.append(dict(id=token, stage=stage, lane=lane+1, scene=scene, proto=proto,
                                         mode=mode, group=group, trial=trial, flows=flows, split=int(split),
                                         size=size, offered=offered, estimate=sec))

    block("capacity", ("OPEN",), "A", ("d",), 5, proto="direct", flows=4)
    block("capacity", PRIMARY, "A", ("d",), 5, proto="direct", flows=16)
    block("main", PRIMARY, "ABCD", ("d", "u"), 10)
    block("order", PRIMARY, "AC", ("bi", "du0", "ud0"), 10)
    block("wait", PRIMARY, "AC", ("du1", "du5", "dur", "ud1", "ud5", "udr"), 10)
    block("other", ("S1", "S2", "S4", "S5", "S6"), "AC", ("d", "u"), 10)
    block("scan", [s for s in LINKS if s[0] in "BR"], "AC", ("d",), 5)
    block("version", PRIMARY, "AV", ("d", "u"), 5)
    for n in (4, 8, 16):
        block("multi", ("S7", "S8"), "AC", ("d",), 5, flows=n)
    block("separate", ("S7",), "AC", ("d",), 5, flows=4, split=True)
    block("mid", ("S7", "S8"), "ACMN", ("d",), 5)
    for proto in ("native", "ss", "hy2", "tuic", "wg"):
        for size, rates in ((1000, (1.6, 10, 50, 100, 160, 190)), (128, (10,)), (512, (10,)), (1200, (10,))):
            for rate in rates:
                block("udp", ("S3",), "AB", ("udp",), 3, proto=proto, size=size, offered=rate)
    # Randomize block order within stage without separating a pair.
    blocks = {}
    for job in jobs:
        blocks.setdefault(job["id"].rsplit("-", 1)[0], []).append(job)
    stages = list(dict.fromkeys(j["stage"] for j in jobs))
    order = sorted(blocks.values(), key=lambda b: (stages.index(b[0]["stage"]), rng.random()))
    return [job for batch in order for job in batch]


def tuic_recheck():
    """Supplement only. The original 1,540 jobs and their randomized order stay frozen."""
    rng = random.Random(SEED+1)
    jobs = []
    for trial in range(1, 11):
        tests = [("tuic-rewrite", 1000), ("tuic-rewrite", 1200), ("tuic-alias", 1200)]
        rng.shuffle(tests)
        for stage, size in tests:
            jobs.append(dict(id=f"{stage}-S3-tuic-udp-1-{size}-10-{trial:02}-A", stage=stage, lane=1,
                             scene="S3", proto="tuic", mode="udp", group="A", trial=trial,
                             flows=1, split=0, size=size, offered=10, estimate=41))
    return jobs


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--csv", action="store_true")
    parser.add_argument("--tuic-recheck", action="store_true", help="additional 30 trials only")
    args = parser.parse_args()
    jobs = tuic_recheck() if args.tuic_recheck else matrix()
    assert len(set(j["id"] for j in jobs)) == len(jobs)
    if args.csv:
        table = csv.DictWriter(sys.stdout, fieldnames=list(jobs[0]), lineterminator="\n")
        table.writeheader()
        table.writerows(jobs)
    else:
        print(len(jobs), Counter(j["stage"] for j in jobs))
        for lane in range(1, LANES+1):
            subset = [j for j in jobs if j["lane"] == lane]
            print(lane, len(subset), round(sum(j["estimate"] for j in subset)/3600, 2), "hours")
