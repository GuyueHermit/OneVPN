"""Pinned upstream archives. Verify before reading or executing any member."""
import hashlib
import os
import platform
import shutil
import subprocess
import tarfile
import tempfile
import zipfile
from contextlib import contextmanager
from pathlib import Path


# SHA-256 as published in GitHub Releases, indexed by the architecture of the server.
PACKAGES = {
    "sing-box": (
        "SagerNet/sing-box", "1.14.13", "sing-box-{v}-linux-{arch}.tar.gz",
        {"amd64": "330664c1c5e10594ca2800a92365459afff3edaf1fae23d8231704f9c136bdb6",
         "arm64": "7575d2f2cbf7b94a69d3d2d14e7c999eb1f26ead5b8fed0679e3170a0fe70b6b"}),
    "caddy": (
        "caddyserver/caddy", "2.11.9", "caddy_{v}_linux_{arch}.tar.gz",
        {"amd64": "5b8cb7faf8726a2028ad96a66e54e6e81e8f361bc6175e5d22bbd997cc5177fb",
         "arm64": "5e377cff994fc9362a6fcf695c53f226cfca3a3ef85bd3a3687cf252d6310165"}),
    "lego": (
        "go-acme/lego", "5.10.3", "lego_v{v}_linux_{arch}.tar.gz",
        {"amd64": "7cc659e72831edb002a772269b8c23eddb258f620ab2b3406bda52ea3223aa24",
         "arm64": "0332bfe7917da3799c1d0e0cba9e4720bdcb757cd7bd2d25495580079be42999"}),
}

OPTIONAL = {
    "hysteria": (
        "HyNetworks/hysteria", "2.14.2", "hysteria-linux-{arch}",
        {"amd64": "32c9acba1ac1f4b86b1d9b89934a0748064226cab228f06e351db62561f4d359",
         "arm64": "32b3427eb3b809318d289e311fe19dc30c8864e7427451d4c8add4b10144d2a3"}),
    "xray": (
        "XTLS/Xray-core", "26.12.31", "Xray-linux-{xarch}.zip",
        {"amd64": "0bbcb82064445b3bac014f36769a5edb0450572648663980b37348c4ecd2b6dd",
         "arm64": "4ec39fc76592cc756f213157852600e2b973721367f84cae63015ddffa8b3b03"}),
}


def packages(nodes):
    result = PACKAGES.copy()
    for node, name in (("hy2", "hysteria"), ("xhttp", "xray")):
        if node in nodes:
            result[name] = OPTIONAL[name]
    return result


def asset(name, arch):
    repo, version, pattern, sums = (OPTIONAL if name in OPTIONAL else PACKAGES)[name]
    filename = pattern.format(v=version, arch=arch, xarch={"amd64": "64", "arm64": "arm64-v8a"}[arch])
    tag = ("app/" if name == "hysteria" else "") + "v" + version
    return filename, f"https://github.com/{repo}/releases/download/{tag}/{filename}", sums[arch]


def digest(path):
    result = hashlib.sha256()
    with path.open("rb") as src:
        for part in iter(lambda: src.read(1024 * 1024), b""):
            result.update(part)
    return result.hexdigest()


@contextmanager
def member(archive, name):
    # The caller has already verified the digest of the complete upstream artifact.
    if name == "hysteria":
        with archive.open("rb") as src:
            yield src, archive.stat().st_size
    elif name == "xray":
        with zipfile.ZipFile(archive) as package:
            matches = [m for m in package.infolist() if m.filename == name]
            if len(matches) != 1:
                raise ValueError("Xray 发布包结构不符。")
            with package.open(matches[0]) as src:
                yield src, matches[0].file_size
    else:
        with tarfile.open(archive, "r:gz") as tar:
            matches = [x for x in tar if x.isfile() and Path(x.name).name == name]
            if len(matches) != 1:
                raise RuntimeError(f"{name} 发布包结构不符。")
            with tar.extractfile(matches[0]) as src:
                yield src, matches[0].size


def extract(archive, expected, name, dest):
    if digest(archive) != expected:
        raise RuntimeError(f"{name} 的 SHA-256 不匹配，已拒绝安装。")
    with member(archive, name) as (src, _), dest.open("xb") as dst:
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


def preview(cache, reuse, nodes=()):
    """Hash only archives that installation would actually use. Never unpack or download."""
    arch = architecture()
    print("依赖架构  " + arch)
    missing = []
    size = 0
    for name in packages(nodes):
        filename, _, pin = asset(name, arch)
        if reusable(reuse / name, reuse / (name + ".sha256"), pin):
            print("复用已核验程序  " + name)
            continue
        if not cache:
            print("安装时下载并核验  " + filename)
            continue
        archive = Path(cache) / filename
        if not archive.is_file() or not os.access(archive, os.R_OK):
            missing.append(filename)
            continue
        if digest(archive) != pin:
            raise ValueError(filename + " 的 SHA-256 不匹配。")
        with member(archive, name) as (_, length):
            size += length
        print("已核验离线包  " + filename)
    if missing:
        raise ValueError("离线目录缺少可读安装包 " + "、".join(missing))
    if cache:
        print(f"离线程序解压预计新增 {(size + (1 << 20) - 1) >> 20} MiB，另需配置与事务空间。")
    else:
        print("未下载的归档大小和解压空间将在安装时确定。")


def install_bins(folder, cache=None, reuse=None, nodes=()):
    arch = architecture()
    folder.mkdir(exist_ok=True)
    folder.chmod(0o755)
    for name, (_, version, _, _) in packages(nodes).items():
        filename, url, pin = asset(name, arch)
        dest = folder / name
        stamp = folder / (name + ".sha256")
        previous = (reuse or folder) / name
        recorded = previous.with_name(stamp.name)
        if reusable(previous, recorded, pin):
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
                subprocess.run(["curl", "-q", "--proto", "=https", "--proto-redir", "=https", "-fsSL",
                                "--connect-timeout", "15", "--max-time", "240", "--retry", "3",
                                "--output", str(archive), url], check=True)
            binary = Path(tmp) / name
            extract(archive, pin, name, binary)
            os.replace(binary, dest)
            stamp.write_text(pin + " " + digest(dest))
