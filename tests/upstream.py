"""Manual upstream check. Metadata by default, real bytes only on explicit request."""
import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
from pathlib import Path
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import downloads as d
import profiles
from dependencies import RULES

PLATFORMS = ("windows", "android", "linux", "macos")


def inspect(repo):
    last = None
    for delay in (0, 2, 5):
        if delay:
            time.sleep(delay)
        try:
            return d.release_metadata(repo)
        except d.FETCH_ERRORS as exc:
            last = type(exc).__name__
            if getattr(exc, "code", 0) in (403, 404, 429):
                break
    return last


def rule_sources():
    for name in sorted(RULES):
        if name == "gfw.mrs":  # A routing test fixture, not used by production profiles.
            continue
        item = dict(rule=name, status="failed")
        try:
            with d.fetch(profiles.GEO_BASE + "/" + RULES[name]) as response:
                data = response.read((8 << 20) + 1)
            signature = b"payload:" if name.endswith(".yaml") else b"\x28\xb5\x2f\xfd"
            if len(data) > (8 << 20) or not data.startswith(signature):
                raise ValueError()
            item.update(status="passed", bytes=len(data), sha256=hashlib.sha256(data).hexdigest())
        except d.FETCH_ERRORS as exc:
            item.update(reason=type(exc).__name__)
        yield item


def packages(choices, folders, allow_download):
    repos = sorted(set(d.CLIENTS[key][0] for key in choices))
    with ThreadPoolExecutor(max_workers=3) as pool:
        metadata = dict(zip(repos, pool.map(inspect, repos)))
    for key in choices:
        repo, pattern, _ = d.CLIENTS[key]
        release = metadata[repo]
        result = dict(route=key, repo=repo, status="failed", body="not_run")
        if not isinstance(release, dict):
            yield dict(result, status="blocked", reason=release if isinstance(release, str) else "metadata")
            continue
        try:
            info = d.asset_info(key, release)
            version, digest, size = info
            name = pattern.format(version)
            result.update(version=version, bytes=size, sha256=digest)
            local = next((f / name for f in folders if (f / name).exists()), None)
            if local:
                if local.is_symlink() or not local.is_file() or local.stat().st_size != size:
                    raise ValueError()
                with local.open("rb") as stream:
                    d.check_stream(stream, key, info)
                result.update(body="local")
            elif allow_download:
                with d.fetch(d.asset_url(key, version)) as stream:
                    d.check_stream(stream, key, info)
                result.update(body="download")
            result.update(status="passed")
        except d.FETCH_ERRORS as exc:
            result.update(reason=type(exc).__name__)
        yield result


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    flags = cli.add_mutually_exclusive_group()
    flags.add_argument("--route", choices=sorted(d.CLIENTS), action="append")
    flags.add_argument("--platform", choices=PLATFORMS)
    cli.add_argument("--rules", action="store_true", help="read live MRS/YAML headers, sizes and hashes")
    cli.add_argument("--directory", type=Path, action="append", default=[], help="reuse regular files by exact name")
    cli.add_argument("--fetch", action="store_true", help="verify missing packages, restricted to one platform")
    cli.add_argument("--output", type=Path, help="sanitized result JSON")
    args = cli.parse_args()
    keys = sorted(set(args.route or [k for k in d.CLIENTS if not args.platform or k.startswith(args.platform + "-")]))
    if args.fetch and len({k.split("-", 1)[0] for k in keys}) != 1:
        cli.error("--fetch requires a single platform or routes on that platform")
    if any(path.is_symlink() or not path.is_dir() for path in args.directory):
        cli.error("invalid --directory")
    items = list(packages(keys, args.directory, args.fetch))
    rules = list(rule_sources()) if args.rules else []
    count = Counter(row["status"] for row in items + rules)
    summary = dict(routes=len(keys), sources=len(rules), total_bytes=sum(r.get("bytes", 0) for r in items),
                   verified_bodies=sum(r["body"] != "not_run" for r in items),
                   passed=count["passed"], failed=count["failed"], blocked=count["blocked"])
    if args.output:
        with args.output.open("x", encoding="utf-8", newline="\n") as out:
            json.dump(dict(summary=summary, packages=items, rules=rules), out, indent=2)
            out.write("\n")
    for row in items + rules:
        if row["status"] != "passed":
            print(row.get("route") or row["rule"], row["status"], row["reason"])
    print(json.dumps(summary))
    return 1 if count["failed"] else 2 if count["blocked"] else 0


if __name__ == "__main__":
    sys.exit(main())
