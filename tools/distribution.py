"""Build local release files, or refresh the checked-in bundle and the two digest pins."""
import argparse
import hashlib
import io
import os
from pathlib import Path, PurePosixPath
import re
import subprocess
import sys
import tempfile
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


def git_files():
    # Check out the bytes of one commit. Never package a local CRLF conversion, smudge
    # filter output, generated credentials, untracked archives or ignored build products.
    tree = subprocess.check_output(["git", "ls-tree", "-r", "-z", "HEAD"], cwd=ROOT)
    entries = []
    for line in tree.rstrip(b"\0").split(b"\0"):
        meta, name = line.split(b"\t", 1)
        mode, kind, ident = meta.split()
        name = name.decode("utf-8")
        if mode not in (b"100644", b"100755") or kind != b"blob":
            raise ValueError("release requires regular files")
        entries.append((name, ident))
    entries.sort()
    objects = subprocess.check_output(["git", "cat-file", "--batch"], cwd=ROOT,
                                      input=b"".join(oid+b"\n" for _, oid in entries))
    with io.BytesIO(objects) as stream:
        for name, oid in entries:
            ident, kind, length = stream.readline().split()
            if ident != oid or kind != b"blob":
                raise ValueError("unexpected Git response")
            body = stream.read(int(length))
            if len(body) != int(length) or stream.read(1) != b"\n":
                raise ValueError("incomplete Git object")
            yield name, body
        if stream.read(1):
            raise ValueError("trailing Git output")


def archive(entries, scripts):
    included = set()
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w") as z:
        for name, body in entries:
            path = PurePosixPath(name)
            if (not path.parts or path.is_absolute() or str(path) != name or "\\" in name
                    or ":" in name or ".." in path.parts or name in included
                    or path.parts[0] == "dist" or path.name in ("server.json", "web.json", "state.json", "wg.conf")
                    or path.suffix.lower() in (".pem", ".key", ".crt", ".ovpn", ".log", ".pyc", ".zip", ".qcow2")):
                raise ValueError("unexpected release file: " + name)
            if name in scripts and scripts[name] != body:
                raise ValueError("working files do not match the commit: " + name)
            included.add(name)
            info = zipfile.ZipInfo("OneVPN-" + onevpn.VERSION[1:] + "/" + name, (2020, 1, 1, 0, 0, 0))
            info.create_system = 3
            info.external_attr = (0o100755 if name.endswith(".sh") else 0o100644) << 16
            z.writestr(info, body, compress_type=zipfile.ZIP_DEFLATED, compresslevel=9)
    if not scripts.keys() <= included:
        raise ValueError("missing launcher or installer")
    return data.getvalue()


def package(folder):
    files = release_files()
    files["OneVPN.zip"] = archive(git_files(), files)
    sums = "".join(f"{sha(body)}  {name}\n" for name, body in files.items())
    files["SHA256SUMS"] = sums.encode("ascii")
    folder.mkdir(parents=True, exist_ok=True)
    for name, body in files.items():
        target = folder / name
        if target.is_symlink() or target.exists() and (not target.is_file() or target.read_bytes() != body):
            raise ValueError("refusing to replace existing file: " + name)
    with tempfile.TemporaryDirectory(dir=folder) as tmp:
        for name, body in files.items():
            if (folder / name).exists():
                continue
            stage = Path(tmp, name)
            stage.write_bytes(body)
            stage.chmod(0o755 if name.endswith(".sh") else 0o644)
            os.link(stage, folder / name)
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
