"""Pinned upstream archives. Verify before reading or executing any member."""
import hashlib
import os
import platform
import shutil
import subprocess
import tarfile
import tempfile
from pathlib import Path


# SHA-256 as published in GitHub Releases, indexed by the architecture of the server.
PACKAGES = {
    "sing-box": (
        "SagerNet/sing-box", "1.14.10", "sing-box-{v}-linux-{arch}.tar.gz",
        {"amd64": "735c69efe07748af75f29ab5cb6c75b233980cc8591cb8439b037e2d1d1d00ef",
         "arm64": "93eb704158172adbc85b44670a3dc547db43efd4613a99400e84fdc079de7578"}),
    "caddy": (
        "caddyserver/caddy", "2.11.9", "caddy_{v}_linux_{arch}.tar.gz",
        {"amd64": "5b8cb7faf8726a2028ad96a66e54e6e81e8f361bc6175e5d22bbd997cc5177fb",
         "arm64": "5e377cff994fc9362a6fcf695c53f226cfca3a3ef85bd3a3687cf252d6310165"}),
    "lego": (
        "go-acme/lego", "5.10.3", "lego_v{v}_linux_{arch}.tar.gz",
        {"amd64": "7cc659e72831edb002a772269b8c23eddb258f620ab2b3406bda52ea3223aa24",
         "arm64": "0332bfe7917da3799c1d0e0cba9e4720bdcb757cd7bd2d25495580079be42999"}),
}


def digest(path):
    result = hashlib.sha256()
    with path.open("rb") as src:
        for part in iter(lambda: src.read(1024 * 1024), b""):
            result.update(part)
    return result.hexdigest()


def extract(archive, expected, name, dest):
    if digest(archive) != expected:
        raise RuntimeError(f"{name} 的 SHA-256 不匹配，已拒绝安装。")
    with tarfile.open(archive, "r:gz") as tar:
        matches = [x for x in tar if x.isfile() and Path(x.name).name == name]
        if len(matches) != 1:
            raise RuntimeError(f"{name} 发布包结构不符。")
        with tar.extractfile(matches[0]) as src, dest.open("xb") as dst:
            shutil.copyfileobj(src, dst)
    dest.chmod(0o755)


def architecture():
    arch = {"amd64": "amd64", "x86_64": "amd64", "aarch64": "arm64", "arm64": "arm64"}.get(
        platform.machine().lower())
    if not arch:
        raise ValueError("目前支持 x86_64 和 arm64 Linux。")
    return arch


def reusable(previous, recorded, pin):
    return (previous.is_file() and recorded.is_file() and not previous.is_symlink() and not recorded.is_symlink()
            and recorded.read_text() == pin + " " + digest(previous))


def preview(cache, reuse):
    """Hash only archives that installation would actually use. Never unpack or download."""
    arch = architecture()
    print("依赖架构  " + arch)
    missing = []
    size = 0
    for name, (_, version, pattern, sums) in PACKAGES.items():
        if reusable(reuse / name, reuse / (name + ".sha256"), sums[arch]):
            print("复用已核验程序  " + name)
            continue
        filename = pattern.format(v=version, arch=arch)
        if not cache:
            print("安装时下载并核验  " + filename)
            continue
        archive = Path(cache) / filename
        if not archive.is_file() or not os.access(archive, os.R_OK):
            missing.append(filename)
            continue
        if digest(archive) != sums[arch]:
            raise ValueError(filename + " 的 SHA-256 不匹配。")
        with tarfile.open(archive, "r:gz") as tar:
            members = [m for m in tar if m.isfile() and Path(m.name).name == name]
            if len(members) != 1:
                raise ValueError(filename + " 发布包结构不符。")
            size += members[0].size
        print("已核验离线包  " + filename)
    if missing:
        raise ValueError("离线目录缺少可读安装包 " + "、".join(missing))
    if cache:
        print(f"离线程序解压预计新增 {(size + (1 << 20) - 1) >> 20} MiB，另需配置与事务空间。")
    else:
        print("未下载的归档大小和解压空间将在安装时确定。")


def install_bins(folder, cache=None, reuse=None):
    arch = architecture()
    folder.mkdir(exist_ok=True)
    folder.chmod(0o755)
    for name, (repo, version, pattern, sums) in PACKAGES.items():
        filename = pattern.format(v=version, arch=arch)
        dest = folder / name
        stamp = folder / (name + ".sha256")
        previous = (reuse or folder) / name
        recorded = previous.with_name(stamp.name)
        if reusable(previous, recorded, sums[arch]):
            if previous != dest:
                os.link(previous, dest)
                os.link(recorded, stamp)
            continue
        print(f"准备 {name} {version} ({arch})", flush=True)
        with tempfile.TemporaryDirectory(dir=folder) as tmp:
            if cache:
                archive = Path(cache).resolve() / filename
            else:
                archive = Path(tmp) / filename
                url = f"https://github.com/{repo}/releases/download/v{version}/{filename}"
                subprocess.run(["curl", "-q", "--proto", "=https", "--proto-redir", "=https", "-fsSL",
                                "--connect-timeout", "15", "--max-time", "240", "--retry", "3",
                                "--output", str(archive), url], check=True)
            binary = Path(tmp) / name
            extract(archive, sums[arch], name, binary)
            os.replace(binary, dest)
            stamp.write_text(sums[arch] + " " + digest(dest))
