"""Prepare pinned Linux amd64 or arm64 integration binaries and routing snapshot. No sudo or system install."""
import argparse
import gzip
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import release

META = "c3dbd7350b5bb4ec507cd13aa0e1d6f0811014e4"
GEO = "041e1cb664ed8df4f91f9c329d07face2565a1ec"
RAW = "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat"
RULES = {"category-ads.yaml": "geosite/category-ads.yaml", "category-ads.mrs": "geosite/category-ads.mrs",
         "geo-geosite-cn.yaml": "geosite/cn.yaml", "geosite.mrs": "geosite/cn.mrs",
         "geoip.mrs": "geoip/cn.mrs", "gfw.mrs": "geosite/gfw.mrs"}
MIHOMO = {
    "amd64": ("https://github.com/MetaCubeX/mihomo/releases/download/v1.19.36/mihomo-linux-amd64-v1-v1.19.36.gz",
              "5777e4707c64d3b49767509e052783345353d676df04652c50ac4795526f2f0d"),
    "arm64": ("https://github.com/MetaCubeX/mihomo/releases/download/v1.19.36/mihomo-linux-arm64-v1.19.36.gz",
              "8ded8c0519e8c10cecdc0e41f1317e798c47947f7337c91a562600ab3ce60925"),
}
CONCORD = {
    "amd64": ("https://github.com/concord-net/FlClash/releases/download/v0.9.7/FlClash-0.9.7-linux-amd64.deb",
              "e4a6f40e77fd4d8653c98675012f2290602e8af73bde0f6e3750c62de740a999"),
    "arm64": ("https://github.com/concord-net/FlClash/releases/download/v0.9.7/FlClash-0.9.7-linux-arm64.deb",
              "36b2aae18cb75281251a520d6c528b2d6159a7044d1bb6153c8e5ba7a6130673"),
}


def fetch(folder, url, expected, offline, filename=None):
    name = filename or url.rsplit("/", 1)[1]
    target = folder / name
    if target.is_symlink() or target.exists() and release.digest(target) != expected:
        raise ValueError("unexpected local file " + name)
    if not target.exists():
        if offline:
            raise FileNotFoundError("missing offline dependency " + name)
        with tempfile.TemporaryDirectory(dir=folder) as td:
            part = Path(td) / "asset"
            subprocess.run(["curl", "-q", "-fsSL", "--proto", "=https", "--proto-redir", "=https",
                            "--retry", "3", "--max-time", "300", "-o", part, url], check=True)
            if release.digest(part) != expected:
                raise ValueError("checksum mismatch " + name)
            os.replace(part, target)
    return target


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("path", type=Path)
    cli.add_argument("--offline", action="store_true")
    mode = cli.add_mutually_exclusive_group()
    mode.add_argument("--rules-only", action="store_true")
    mode.add_argument("--browser-only", action="store_true")
    args = cli.parse_args()
    root = args.path.resolve()
    rules = root / "rules"
    rules.mkdir(parents=True, exist_ok=True)
    pins = Path(__file__).with_name("rules.sha256").read_text().splitlines()
    for row in ([] if args.browser_only else pins):
        digest, name = row.split()
        url = f"{RAW}/{GEO}/country.mmdb" if name == "country.mmdb" else f"{RAW}/{META}/geo/{RULES[name]}"
        fetch(rules, url, digest, args.offline, name)
    if args.rules_only:
        return
    arch = {"x86_64": "amd64", "aarch64": "arm64"}.get(os.uname().machine) if sys.platform == "linux" else None
    if arch not in MIHOMO:
        cli.error("binary fixture requires Linux amd64 or arm64")
    cache = root / "cache"
    cache.mkdir(exist_ok=True)
    for name in (("caddy",) if args.browser_only else ("sing-box", "caddy")):
        repo, version, pattern, hashes = release.PACKAGES[name]
        url = f"https://github.com/{repo}/releases/download/v{version}/" + pattern.format(v=version, arch=arch)
        archive = fetch(cache, url, hashes[arch], args.offline)
        with tempfile.TemporaryDirectory(dir=root) as td:
            tmp = Path(td) / name
            release.extract(archive, hashes[arch], name, tmp)
            os.replace(tmp, root / name)
    if args.browser_only:
        print("CADDY=" + str(root / "caddy"))
        return
    with tempfile.TemporaryDirectory(dir=root) as td:
        tmp = Path(td)
        with gzip.open(fetch(cache, *MIHOMO[arch], args.offline)) as src, (tmp / "mihomo").open("xb") as dst:
            shutil.copyfileobj(src, dst)
        subprocess.run(["dpkg-deb", "-x", fetch(cache, *CONCORD[arch], args.offline), tmp], check=True)
        for name, path in (("mihomo", tmp / "mihomo"), ("concord", tmp / "opt/FlClash/FlClashCore")):
            if path.is_symlink() or not path.is_file():
                raise ValueError("invalid binary")
            path.chmod(0o755)
            os.replace(path, root / name)
    for key, name in (("SB", "sing-box"), ("CADDY", "caddy"), ("MIHOMO", "mihomo"),
                      ("CONCORD", "concord"), ("RULES", "rules")):
        print(f"{key}={root / name}")


if __name__ == "__main__":
    main()
