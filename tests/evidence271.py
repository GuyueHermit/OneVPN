"""Rebuild the v2.7.1 measurements from a fixed list of public, typed JSONL streams.

Does not copy VM logs, profiles, uploads, certificates, diagnostic text or
arbitrary filenames. Reparse the archive's own canonical inputs before
acceptance. All interrupted, blocked and failed attempts remain available.
"""
import argparse
from collections import Counter
import gzip
import itertools
import json
import math
from pathlib import Path
import shutil
import statistics
import tempfile
import zipfile

import application_report as applications
import endurance_report as endurance
import experiment as ex
from experiment_report import require
import focused_report as selection
from lab_archive import members, pack, sha
from workers271 import WORKERS, RECOMMENDED_WORKERS

PAIRS = {
    "preliminary-1": (4500, "4a5eb28", "175f4941275cdc94bcc50596f21b17db03cef443b15f7cedec2da102e7b791c6"),
    "preliminary-2": (10000, "fb43a86", "f9f6782b4fd87aacfc2bcab6ec0a1dd0054d80c6df2f2b6cd85e3c8fe542ca08"),
    "preliminary-3": (72000, "ed5eb09", "2cc46b09a70efa853cac7d5da46f3a7642482a2222e777fef584661f3a4aff45"),
    "preliminary-4": (71100, "1a901b8", "aa321a638156ed4d4f81a8811eccdcb9d777ba1dd48a842bd64390fd9e02fd6b"),
    "preliminary-5": (68400, "ce57fd7", "7e5937025b6650b40a1dbe9b52bcef8cdeb6be99965c5c627dc8c53b6145f840"),
    "preliminary-6": (51300, "35eb406", "b78befa587b2273ff76b6dcb993195ea5b8e20691f14fd5848f1f43a8ba34d2f"),
    "preliminary-7": (48600, "b1d60c8", "49096f6144d780db8e478fd521d0ac77cc98bbe54cedfde0a797b6a7e3df4728"),
    "preliminary-8": (46800, "b97d460", "a3b47b8f0ad2757705114ceb4ab04a3373568c97133ab53ae2d53726b4d5761d"),
    "preliminary-9": (14400, "8a9fb78", "958e98bfff4e50d0aae0554e4f4a0221a10f9e7cb7c3b49a2b54efbf4ea0f5d1"),
    "preliminary-10": (14400, "3eefa73", "4b2a360eb70e873a5cc9233a440fe8299b3fe730627511203e508266acbbf374"),
    "preliminary-11": (14400, "33240af", "747b7ae403d6d8a8163570c06532afc10a4eb5aacd4e053719b9c698a7317b3c"),
    "endurance": (14400, "2835b45", "6b3704eb590ad99956f6f8d6b73d4bb79b1aa6fd975a9bc27ac83c2c142ece0a"),
}
MODES = ("missing", "warm", "downloading", "corrupt", "hot")
CORES = tuple(k.lower() for k in ex.ENGINES)
HEALTH = {"health": "preliminary-2", "health-rc5": "preliminary-5", "health-rc11": "preliminary-6",
          "health-rc12": "preliminary-7", "health-rc13": "preliminary-8",
          "health-rc15": "preliminary-9", "health-rc16": "preliminary-10",
          "health-rc17": "preliminary-11", "health-final": "endurance"}
CHECKS = ("cold", *HEALTH)


def streams():
    yield "selection", [f"{a}-{b}" for a, b in itertools.product(selection.KINDS, ex.ENGINES)]
    yield "applications", list(applications.FILES)
    yield "anytls-selection", [f"{a}-{b}" for a, b in itertools.product(selection.RECOMMENDED, ex.ENGINES)]
    yield "anytls-applications", list(applications.RECOMMENDED)
    for name in PAIRS:
        yield name, ["control", "maintenance", "events"]
    yield "checks", CHECKS


def canonical(path, target):
    """Only regular, newline-delimited data. No gzip filename or clock fields."""
    require(not path.is_symlink() and path.is_file(), "invalid input file")
    require(not target.exists() and not target.is_symlink(), "refuse to replace an existing stream")
    target.parent.mkdir(exist_ok=True, parents=True)
    with target.open("xb") as stream, gzip.GzipFile(filename="", mode="wb", mtime=0, fileobj=stream) as gz:
        for obj in ex.records(path):
            require(type(obj) is dict, "unexpected event")
            gz.write((json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False)+"\n").encode())


def collect(source, raw):
    for name, files in streams():
        for stem in files:
            plain = source/name/(stem+".jsonl")
            compressed = plain.with_suffix(".jsonl.gz")
            require(plain.is_file() ^ compressed.is_file(), "missing or ambiguous stream: "+name+"/"+stem)
            canonical(plain if plain.is_file() else compressed, raw/name/compressed.name)


def metric(v):
    return type(v) in (int, float) and math.isfinite(v) and v >= 0


def inspect_cold(row):
    require(row.keys() == {"core", "scenario", "active_ms", "rows", "first_direct_ms", "last_other_ms"}
            and row["core"] in CORES and row["scenario"] in MODES and metric(row["active_ms"]),
            "unknown rule fixture")
    steps = {"warm": ["cached"], "hot": ["cached", "old-ready", "file"]}.get(row["scenario"], ["during", "file"])
    samples = row["rows"]
    require([r["stage"] for r in samples] == ["first", *steps, "active", "active-20", "active-200"],
            "missing rule phase")
    for r in samples:
        require(r.keys() == {"stage", "path", "sent_ms", "done_ms"} and metric(r["sent_ms"]) and metric(r["done_ms"])
                and r["sent_ms"] <= r["done_ms"] and r["path"] in ("direct", "HTTP-502", "proxy"),
                "unexpected path measurement")
    require(row["first_direct_ms"] == min(r["done_ms"] for r in samples if r["path"] == "direct")
            and row["last_other_ms"] == max((r["done_ms"] for r in samples if r["path"] != "direct"), default=None),
            "rule timestamps disagree")


def inspect_health(row):
    require(row.keys() == {"devices", "mode", "p50", "p95", "maximum", "seconds", "connections"}
            and type(row["devices"]) is int and row["devices"] in (0, 1, 8, 32)
            and row["mode"] in ("update", "rollback"), "unknown health fixture")
    data = row["seconds"]
    require(type(data) is list and type(row["connections"]) is list
            and len(data) == len(row["connections"]) == 20 and all(metric(x) for x in data)
            and all(type(n) is int and n >= 10 + 3 * row["devices"] for n in row["connections"])
            and all(metric(row[key]) for key in ("p50", "p95", "maximum"))
            and row["p50"] == round(statistics.median(data), 3) and row["p95"] == ex.percentile(data, .95)
            and row["maximum"] == max(data), "health samples disagree")


def health_series(folder, stem, pair):
    rows = list(ex.records(folder/(stem+".jsonl.gz")))
    for row in rows:
        inspect_health(row)
    require(Counter((r["devices"], r["mode"]) for r in rows)
            == Counter(itertools.product((0, 1, 8, 32), ("update", "rollback"))), "incomplete health checks")
    _, revision, installer = PAIRS[pair]
    return dict(revision=revision, installer_sha256=installer, rows=[
        dict({k: row[k] for k in ("devices", "mode", "p50", "p95", "maximum")},
             syn_min=min(row["connections"]), syn_max=max(row["connections"]))
        for row in rows])


def checks(folder):
    cold = list(ex.records(folder/"cold.jsonl.gz"))
    for row in cold:
        inspect_cold(row)
    require(Counter((r["core"], r["scenario"]) for r in cold)
            == Counter({k: 20 for k in itertools.product(CORES, MODES)}), "incomplete rule checks")
    summary = {}
    for core in CORES:
        paths = [r for item in cold if item["core"] == core for r in item["rows"]]
        summary[core] = {stage: dict(Counter(r["path"] for r in paths if r["stage"] == stage))
                         for stage in sorted({r["stage"] for r in paths})}
    health = {key: health_series(folder, key, pair) for key, pair in HEALTH.items()}
    return dict(health=health, cold=summary)


def document(path, obj):
    path.write_bytes((json.dumps(obj, sort_keys=True, indent=2, allow_nan=False)+"\n").encode())


def report(raw, results):
    results.mkdir()
    for name, module in (("selection", selection), ("applications", applications)):
        selection.save(results/name, *module.assemble(raw/name, release=True))
        latest = "anytls-" + name
        selection.save(results/latest, *module.assemble(raw/latest, release=True, recommended=True))
    document(results/"anytls-workers.json", RECOMMENDED_WORKERS)
    for name, (seconds, revision, installer) in PAIRS.items():
        report, changes = endurance.assemble(raw/name, seconds)
        report.update(installer_sha256=installer, revision=revision)
        selection.save(results/name, report, changes)
    document(results/"checks.json", checks(raw/"checks"))


def build(source, target):
    if target.exists() or target.is_symlink():
        raise FileExistsError("use a new archive name")
    with tempfile.TemporaryDirectory(dir=target.parent) as tmp:
        root = Path(tmp)/"evidence"
        raw = root/"raw"
        collect(source, raw)
        report(raw, root/"results")
        document(root/"workers.json", WORKERS)
        sums = {name: sha(p.read_bytes()) for name, p in members(root)}
        (root/"SHA256SUMS").write_bytes("".join(d+"  "+n+"\n" for n, d in sums.items()).encode("ascii"))
        archive = Path(tmp)/"release.zip"
        with archive.open("xb") as stream:
            pack(root, stream)
        with zipfile.ZipFile(archive) as z:
            require(z.testzip() is None and len(z.namelist()) == len(sums)+1
                    and all(sha(z.read(n)) == d for n, d in sums.items()), "corrupt ZIP")
        with target.open("xb") as out, archive.open("rb") as src:
            shutil.copyfileobj(src, out)
    print(sha(target.read_bytes()), target.name)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    build(args.input, args.output)
