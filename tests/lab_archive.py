"""Recreate the optional lab evidence archive from explicitly typed inputs, offline."""
import argparse
import hashlib
from pathlib import Path
import json
import re
import shutil
import subprocess
import sys
import tempfile
import zipfile

import experiment as ex
import experiment_report as audit
import lab_charts
import selection_followup
import soak_report

# Each source directory contains observations only. Never archive a test working directory.
BUILD = re.compile(r"(?:samples|window|https?)/provenance/[a-z]{2,12}\.json")
HEALTH = re.compile(r"https?/(?:formal/disconnect|control/steady)-[MC]f\.jsonl\.gz")
SAMPLES = re.compile(r"samples/(?:formal|repeat|control|pilot)/[a-z0-9]+-[MC][fu]?\.jsonl\.gz")
EXTRA = re.compile(r"window/(?:formal/longer|control/steady)-[MC]f\.jsonl\.gz")
TIMING = re.compile(r"tolerance/(?:quick|default)-[MC](?:0|15)\.json")
SERVICES = ("service", "service-v2.6.7", "service-v2.7.0")
OBSERVATIONS = {f"{folder}/{name}" for folder in SERVICES for name in ("activity", "soak.jsonl")}
PINNED_WORKER = selection_followup.PLAIN_WORKER
EXTENDED = "6d51d9ad5cc1c93f6f5718c3e153bdd03b2266644026835347621bf57fc451e5"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def audit_build(data, worker):
    required = {"profiles.py", "tests/smoke.py", "tests/experiment_lab.py", "tests/experiment.py"}
    optional = {"readiness_switch_ns", "before_readiness_sha256"}
    audit.require(set(data) in (required, required | optional)
                  and (not optional.intersection(data) or type(data["readiness_switch_ns"]) is int)
                  and all(audit.HASH.fullmatch(v) for k, v in data.items() if k != "readiness_switch_ns")
                  and data["tests/experiment_lab.py"] == worker,
                  "unrecognized provenance")


def copy_inputs(source, root, prefix=""):
    audit.require(source.is_dir() and not source.is_symlink() and source.resolve() == source.absolute(),
                  "invalid input directory")
    for path in sorted(source.iterdir()):
        name = prefix + path.name
        audit.require(not path.is_symlink() and path.resolve() == path.absolute(), "linked input")
        if path.is_dir():
            audit.require(name in {"samples", "window", "http", "https", "tolerance", *SERVICES} or
                          re.fullmatch("(?:samples|window|https?)/(?:formal|control|pilot|repeat|provenance)", name),
                          "unexpected subdirectory")
            copy_inputs(path, root, name+"/")
            continue
        audit.require(path.is_file() and path.stat().st_nlink == 1, "not a standalone file")
        worker = {"window": EXTENDED, "https": selection_followup.TLS_WORKER}.get(name.split("/")[0], PINNED_WORKER)
        if BUILD.fullmatch(name):
            audit_build(json.loads(path.read_bytes()), worker)
        elif SAMPLES.fullmatch(name) or EXTRA.fullmatch(name) or HEALTH.fullmatch(name):
            # No gzip comments, paths, timestamps or trailing incomplete attempts.
            with path.open("rb") as f:
                audit.require(f.read(8) == b"\x1f\x8b\x08\x00\0\0\0\0", "unexpected gzip header")
            for record in ex.records(path):
                if record["event"] == "environment":
                    audit.require(record["worker_sha256"] == worker, "unexpected timed worker")
        else:
            audit.require(TIMING.fullmatch(name) or name in OBSERVATIONS,
                          "unexpected file")
        target = root / name
        target.parent.mkdir(exist_ok=True, parents=True)
        with target.open("xb") as output, path.open("rb") as data:
            shutil.copyfileobj(data, output)


def members(root):
    # Compare the actual ZIP member names, including '/' and case, on every platform.
    return sorted((p.relative_to(root).as_posix(), p) for p in root.rglob("*") if p.is_file())


def pack(root, stream):
    with zipfile.ZipFile(stream, "w") as archive:
        for name, path in members(root):
            entry = zipfile.ZipInfo(name, (2020, 1, 1, 0, 0, 0))
            entry.create_system = 3
            entry.external_attr = 0o100644 << 16
            mode = zipfile.ZIP_STORED if path.suffix == ".gz" else zipfile.ZIP_DEFLATED
            archive.writestr(entry, path.read_bytes(), compress_type=mode, compresslevel=9)


def build(source, target):
    if target.exists() or target.is_symlink():
        raise FileExistsError("choose a fresh archive name")
    with tempfile.TemporaryDirectory(dir=target.parent) as tmp:
        root = Path(tmp)/"lab"
        raw, results = root/"raw", root/"results"
        copy_inputs(source, raw)
        audit.report(raw/"samples", results/"selection")
        selection_followup.report(raw, results/"followup")
        for folder in SERVICES:
            soak_report.report(raw/folder, results/folder)
        lab_charts.charts(results/"selection/groups.csv", raw/"service", root/"figures")
        subprocess.run([sys.executable, "-B", Path(ex.__file__), "manifest",
                        "--output", root/"manifest.jsonl.gz"], check=True)
        sums = [sha(p.read_bytes())+"  "+name+"\n" for name, p in members(root)]
        (root/"SHA256SUMS").write_bytes("".join(sums).encode("ascii"))
        draft = Path(tmp)/"lab.zip"
        with draft.open("xb") as handle:
            pack(root, handle)
        with zipfile.ZipFile(draft) as z:
            audit.require(z.testzip() is None, "damaged archive")
        with target.open("xb") as handle, draft.open("rb") as src:
            shutil.copyfileobj(src, handle)
        print(sha(target.read_bytes()), target.name)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--input", type=Path, required=True, help="raw/ directory from the lab archive")
    cli.add_argument("--output", type=Path, required=True, help="a new ZIP file")
    opt = cli.parse_args()
    build(opt.input, opt.output)
