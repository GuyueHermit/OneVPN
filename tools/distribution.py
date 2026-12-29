"""Build local release files, or refresh the checked-in bundle and the two digest pins."""
import argparse
import hashlib
import os
from pathlib import Path
import re
import subprocess
import sys
import zipfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import build
import onevpn


def sha(data):
    return hashlib.sha256(data).hexdigest()


def release_files(update=False):
    data = build.bundle().encode("utf-8")
    for name, pattern in (("install.sh", r"(?<=local wanted=')[0-9a-f]{64}(?=')"),
                          ("docs/advanced.md", r"[0-9a-f]{64}(?=  OneVPN.sh)")):
        path = ROOT / name
        body, n = re.subn(pattern, sha(data), path.read_text(encoding="utf-8"))
        if n != 1 or "/download/" + onevpn.VERSION + "/OneVPN.sh" not in body:
            raise ValueError("missing digest or version pin: " + name)
        if update:
            path.write_bytes(body.encode("utf-8"))
        elif body.encode("utf-8") != path.read_bytes():
            raise ValueError("stale digest: " + name)
    if update:
        (ROOT / "OneVPN.sh").write_bytes(data)
    if data != (ROOT / "OneVPN.sh").read_bytes():
        raise ValueError("stale OneVPN.sh")
    return {"install.sh": (ROOT / "install.sh").read_bytes(), "OneVPN.sh": data}


def package(folder):
    files = release_files()
    folder.mkdir(parents=True, exist_ok=True)
    for name, body in files.items():
        (folder / name).write_bytes(body)
        (folder / name).chmod(0o755)
    # Only committed sources. Exclude local evidence, generated secrets and ignored files.
    names = subprocess.check_output(["git", "ls-tree", "-r", "-z", "--name-only", "HEAD"], cwd=ROOT)
    with zipfile.ZipFile(folder / "OneVPN.zip", "w", zipfile.ZIP_DEFLATED, compresslevel=9) as z:
        for name in sorted(names.decode("utf-8").strip("\0").split("\0")):
            path = ROOT / name
            if path.is_symlink() or path.suffix.lower() in (".pem", ".key", ".crt", ".ovpn", ".log", ".pyc"):
                raise ValueError("unexpected release file: " + name)
            info = zipfile.ZipInfo("OneVPN-" + onevpn.VERSION[1:] + "/" + name, (2020, 1, 1, 0, 0, 0))
            info.create_system = 3
            info.external_attr = (0o100755 if name.endswith(".sh") else 0o100644) << 16
            z.writestr(info, path.read_bytes(), compress_type=zipfile.ZIP_DEFLATED, compresslevel=9)
    files["OneVPN.zip"] = (folder / "OneVPN.zip").read_bytes()
    sums = "".join(f"{sha(body)}  {name}\n" for name, body in files.items())
    (folder / "SHA256SUMS").write_bytes(sums.encode("ascii"))
    print(sums, end="")


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    op = cli.add_mutually_exclusive_group(required=True)
    op.add_argument("--refresh", action="store_true")
    op.add_argument("--output", type=Path)
    options = cli.parse_args()
    if options.refresh:
        release_files(True)
    else:
        if subprocess.check_output(["git", "status", "--porcelain", "--untracked-files=no"], cwd=ROOT):
            cli.error("commit or restore tracked edits first")
        package(options.output.resolve())
