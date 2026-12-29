"""On-demand client mirror. Only Caddy can delegate requests to this Unix socket."""
import contextlib
import hashlib
import http.client
from http.server import BaseHTTPRequestHandler
import io
import json
import math
import os
from pathlib import Path
import re
import shutil
import socket
import socketserver
import stat
import struct
import tempfile
import threading
import time
import weakref
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

ONECLASH = "GuyueHermit/OneClash"
FL = "concord-net/FlClash"
VERGE = "clash-verge-rev/clash-verge-rev"
CMFA = "MetaCubeX/ClashMetaForAndroid"
KARING = "KaringX/karing"
MI = "KaringX/clashmi"
PARTY = "mihomo-party-org/clash-party"
APK = b"PK\x03\x04"
DMG = b"koly"  # UDIF signature at the start of the final 512-byte trailer.
# Stable relative paths, not user-provided URLs. Retain the original defaults.
CLIENTS = {
    "windows-oneclash-amd64": (ONECLASH, "OneClash-{}-win-x64-setup.exe", b"MZ"),
    "windows-oneclash-arm64": (ONECLASH, "OneClash-{}-win-arm64-setup.exe", b"MZ"),
    "android-oneclash-universal": (ONECLASH, "OneClash-{}-android-universal.apk", APK),
    "windows": (VERGE, "Clash.Verge_{}_x64-setup.exe", b"MZ"),
    "windows-arm64": (VERGE, "Clash.Verge_{}_arm64-setup.exe", b"MZ"),
    "android": (FL, "FlClash-{}-android-arm64.apk", APK),
    "android-fl-armv7": (FL, "FlClash-{}-android-armv7.apk", APK),
    "android-fl-amd64": (FL, "FlClash-{}-android-amd64.apk", APK),
    "android-meta-universal": (CMFA, "cmfa-{}-meta-universal-release.apk", APK),
}
# Both projects publish combined ARM packages. Neither includes x86.
for key, repo, stem in (("mi", MI, "clashmi"), ("karing", KARING, "karing")):
    CLIENTS["windows-" + key] = (repo, stem + "_{}_windows_x64.exe", b"MZ")
    CLIENTS["macos-" + key] = (repo, stem + "_{}_macos_universal.dmg", DMG)
    CLIENTS["android-" + key + "-arm"] = (repo, stem + "_{}_android_arm.apk", APK)
    for arch, abi in (("arm64", "arm64-v8a"), ("armv7", "armeabi-v7a")):
        CLIENTS["android-" + key + "-" + arch] = (repo, stem + "_{}_android_" + abi + ".apk", APK)
    for ext, magic in (("deb", b"!<arch>\n"), ("rpm", b"\xed\xab\xee\xdb"), ("AppImage", b"\x7fELF")):
        CLIENTS[f"linux-{key}-amd64-{ext.lower()}"] = (repo, stem + "_{}_linux_amd64." + ext, magic)
for arch, abi in (("arm64", "arm64-v8a"), ("armv7", "armeabi-v7a"), ("amd64", "x86_64")):
    CLIENTS["android-oneclash-" + arch] = (ONECLASH, "OneClash-{}-android-" + abi + ".apk", APK)
    CLIENTS["android-meta-" + arch] = (CMFA, "cmfa-{}-meta-" + abi + "-release.apk", APK)
for arch, cpu in (("amd64", "x64"), ("arm64", "aarch64")):
    apple = "x64" if arch == "amd64" else "arm64"
    rpm = "x86_64" if arch == "amd64" else "aarch64"
    CLIENTS[f"windows-party-{arch}"] = (PARTY, "clash-party-windows-{}-" + apple + "-setup.exe", b"MZ")
    CLIENTS[f"macos-party-{arch}"] = (PARTY, "clash-party-macos-{}-" + apple + ".pkg", b"xar!")
    CLIENTS[f"linux-party-{arch}-deb"] = (PARTY, "clash-party-linux-{}-" + arch + ".deb", b"!<arch>\n")
    CLIENTS[f"linux-party-{arch}-rpm"] = (PARTY, "clash-party-linux-{}-" + rpm + ".rpm", b"\xed\xab\xee\xdb")
    CLIENTS[f"linux-verge-{arch}-deb"] = (VERGE, "Clash.Verge_{}_" + arch + ".deb", b"!<arch>\n")
    CLIENTS[f"linux-verge-{arch}-rpm"] = (VERGE, "Clash.Verge-{}-1." + rpm + ".rpm", b"\xed\xab\xee\xdb")
    CLIENTS["windows-fl-" + arch] = (FL, "FlClash-{}-windows-" + arch + "-setup.exe", b"MZ")
    CLIENTS["macos-fl-" + arch] = (FL, "FlClash-{}-macos-" + arch + ".dmg", DMG)
    CLIENTS["macos-verge-" + arch] = (VERGE, "Clash.Verge_{}_" + cpu + ".dmg", DMG)
    for ext, magic in (("deb", b"!<arch>\n"), ("rpm", b"\xed\xab\xee\xdb"), ("AppImage", b"\x7fELF")):
        CLIENTS[f"linux-{arch}-{ext.lower()}"] = (
            FL, "FlClash-{}-linux-" + arch + "." + ext, magic)
# Only these six fixed OneClash assets can use the alternate download route.
OFFICIAL = {k + "-github": k for k, (repo, _, _) in CLIENTS.items() if repo == ONECLASH}
ROOT = Path("/var/cache/onevpn-download")
QUOTA = Path("/opt/onevpn/download-quota")
BUDGET = 1 << 30
INDEX = ".onevpn-cache-v1.json"
STAGING = INDEX + ".tmp."
PERSIST = False
USAGE = {}
INFLIGHT = {}
READERS = weakref.WeakSet()
REASONS = {"disk": "磁盘余量不足", "quota": "配额不足或缓存正在使用",
           "source": "上游不可用或未通过校验", "local": "缓存文件异常", "": "无"}
BLOCK = 256 * 1024
MAX_SIZE = 200 << 20
RESERVE = 128 << 20
HEADER = 256
TTL = 300
LOCKS = {k: threading.Lock() for k in CLIENTS}
CHECKS = {}
VERIFIED = {}
SPACE_LOCK = threading.RLock()
RESERVED = 0
RELEASE_LOCK = threading.Lock()
RELEASE_INFO = {}
FETCH_ERRORS = (OSError, ValueError, KeyError, AttributeError, TypeError, RecursionError, http.client.HTTPException)


class Redirects(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        url = urlsplit(newurl)
        if url.scheme != "https" or url.netloc not in (
                "github.com", "release-assets.githubusercontent.com", "objects.githubusercontent.com"):
            raise ValueError("unexpected redirect")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def fetch(url):
    # Never forward browser request headers, subscriber tokens or proxy credentials.
    return build_opener(ProxyHandler({}), Redirects()).open(
        Request(url, headers={"User-Agent": "OneVPN-client-cache"}), timeout=20)


def validate(info, key=None):
    # Only the official Clash Party desktop installers exceed 200 MiB.
    limit = (256 << 20) if key and CLIENTS[key][0] == PARTY else MAX_SIZE
    version, digest, size = info
    if (not isinstance(version, str) or not re.fullmatch(r"[0-9]{1,8}(?:\.[0-9]{1,8}){2,3}", version)
            or not isinstance(digest, str) or not re.fullmatch("[a-f0-9]{64}", digest)
            or type(size) is not int or not 4 <= size <= limit):
        raise ValueError("invalid package metadata")
    parts = tuple(map(int, version.split(".")))
    # The pre-1.2.5 cache used the same route for a portable application.
    # Never present that file as an offline installer during an upstream outage.
    if key in ("windows-oneclash-amd64", "windows-oneclash-arm64") and parts < (1, 2, 5):
        raise ValueError("obsolete OneClash distribution")
    return parts


def release_metadata(repo):
    with fetch(f"https://api.github.com/repos/{repo}/releases/latest") as response:
        return json.loads(response.read(2 << 20))


def asset_info(key, release):
    repo, template, _ = CLIENTS[key]
    tag = release["tag_name"]
    if release["draft"] or release["prerelease"] or not tag.startswith("v"):
        raise ValueError("not a stable release")
    version = tag[1:]
    if version.count(".") != (3 if repo in (KARING, MI) else 2):
        raise ValueError("unexpected version format")
    name = template.format(version)
    asset, = [a for a in release["assets"] if a["name"] == name]
    digest = asset["digest"]
    if not digest.startswith("sha256:") or asset["state"] != "uploaded":
        raise ValueError("missing SHA-256")
    info = (version, digest[7:], asset["size"])
    validate(info, key)
    return info


def latest(key):
    return asset_info(key, release_metadata(CLIENTS[key][0]))


def current(key):
    # A single release contains all six builds. Share validated metadata,
    # never package bytes or request headers, across device choices.
    if CLIENTS[key][0] != ONECLASH:
        return latest(key)
    with RELEASE_LOCK:
        now = time.monotonic()
        if now >= RELEASE_INFO.get("until", 0):
            try:
                release = release_metadata(ONECLASH)
            except FETCH_ERRORS:
                RELEASE_INFO.update(until=time.monotonic() + 15, assets={})
                raise
            assets = {}
            for candidate in OFFICIAL.values():
                try:
                    assets[candidate] = asset_info(candidate, release)
                except (ValueError, KeyError, AttributeError, TypeError):
                    continue
            RELEASE_INFO.update(until=time.monotonic() + (TTL if assets else 15), assets=assets)
        # Missing/invalid packages do not get a direct URL.
        return RELEASE_INFO["assets"][key]


def asset_url(key, version):
    repo, template, _ = CLIENTS[key]
    return f"https://github.com/{repo}/releases/download/v{version}/{template.format(version)}"


def official_url(route):
    key = OFFICIAL[route]
    try:
        version, _, _ = current(key)
    except FETCH_ERRORS:
        return f"https://github.com/{ONECLASH}/releases/latest"
    return asset_url(key, version)


def check_stream(source, key, info, dest=None, *, blocks=None):
    remaining = info[2]
    deadline = time.monotonic() + 180
    h = hashlib.sha256()
    magic = CLIENTS[key][2]
    prefix = trailer = b""
    while remaining:
        chunk = source.read(min(BLOCK, remaining))
        if not chunk or time.monotonic() > deadline:
            raise ValueError("incomplete transfer")
        if magic == DMG:
            trailer = (trailer + chunk[-512:])[-512:]
        elif len(prefix) < len(magic):
            prefix = (prefix + chunk[:len(magic)])[:len(magic)]
            if not magic.startswith(prefix):
                raise ValueError("unexpected package format")
        h.update(chunk)
        if blocks is not None:
            # Only used with a buffered, regular local file. Build this index
            # in the same pass that authenticates the complete release digest.
            if len(chunk) != min(BLOCK, remaining):
                raise ValueError("short cache block")
            blocks.append(hashlib.sha256(chunk).digest())
        if dest:
            dest.write(chunk)
        remaining -= len(chunk)
    if (magic == DMG and (len(trailer) != 512 or not trailer.startswith(DMG))) or (
            magic != DMG and prefix != magic):
        raise ValueError("unexpected package format")
    if source.read(1) or h.hexdigest() != info[1]:
        raise ValueError("package digest mismatch")


def signature(f):
    s = os.fstat(f.fileno())
    return s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns


def quota_text(mib):
    if type(mib) is not int or not 1 <= mib <= 65536:
        raise ValueError("下载配额应为 1 到 65536 MiB。")
    return f"# OneVPN download quota (MiB)\n{mib}\n"


def regular(path):
    try:
        s = path.lstat()
        return stat.S_ISREG(s.st_mode) and s.st_nlink == 1
    except FileNotFoundError:
        return False


def limit():
    if not QUOTA.is_symlink() and not QUOTA.exists():
        return BUDGET
    if regular(QUOTA) and QUOTA.stat().st_size <= 64:
        raw = QUOTA.read_text(encoding="ascii")
        if re.fullmatch(r"# OneVPN download quota \(MiB\)\n[1-9]\d{0,4}\n", raw):
            n = int(raw.splitlines()[-1])
            if quota_text(n) == raw:
                return n << 20
    raise ValueError("下载配额文件不属于 OneVPN 或已损坏，已停止写入。")


def directory():
    """Admin view of systemd DynamicUser's CacheDirectory, without following arbitrary links."""
    private = ROOT.parent / "private" / ROOT.name
    if ROOT.parent.is_symlink() or private.parent.is_symlink() or private.is_symlink():
        raise ValueError("下载缓存路径被重定向，已停止。")
    if ROOT.is_symlink():
        if os.readlink(ROOT) not in (str(private), "private/" + ROOT.name):
            raise ValueError("下载缓存链接与 systemd 目录不符。")
        return private
    if ROOT.exists() and private.exists():
        raise ValueError("存在两份缓存目录，请先核对归属。")
    return private if private.exists() else ROOT


@contextlib.contextmanager
def lease(root, exclusive=False):
    # All HTTP transfers hold a shared directory lock until sendfile closes the fd.
    # An administrator can never clean a partially sent version, even from another process.
    if exclusive and (INFLIGHT or any(not f.closed for f in READERS) or any(l.locked() for l in LOCKS.values())):
        raise BlockingIOError("下载正在进行，请稍后重试。")
    if os.name != "posix":
        yield
        return
    import fcntl
    fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
    try:
        try:
            fcntl.flock(fd, (fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH) | fcntl.LOCK_NB)
        except BlockingIOError:
            raise BlockingIOError("缓存正忙，请稍后重试。") from None
        yield
    finally:
        os.close(fd)


class Reader(io.BufferedReader):
    def __init__(self, path, guard):
        super().__init__(io.FileIO(path, "rb"))
        self.guard = guard
        with SPACE_LOCK:
            READERS.add(self)

    def close(self):
        with SPACE_LOCK:
            if not self.closed:
                try:
                    detached = os.fstat(self.fileno()).st_nlink == 0
                    super().close()
                    READERS.discard(self)
                    if detached:
                        save_index()
                finally:
                    self.guard.close()


def active():
    result = {}
    for reader in list(READERS):
        if not reader.closed:
            s = os.fstat(reader.fileno())
            result[s.st_dev, s.st_ino] = s.st_size if not s.st_nlink else 0
    return result


def metadata(path, key):
    """Read only the bounded header here. The download path still rechecks the entire body."""
    if not regular(path):
        return None
    try:
        with path.open("rb") as f:
            stamp = signature(f)
            info = tuple(json.loads(f.read(HEADER)))
            validate(info, key if CLIENTS[key][0] == PARTY else None)
            return info[0], stamp
    except (ValueError, TypeError, RecursionError, FileNotFoundError):
        return None


def index(root):
    return read_index(root / INDEX)


def read_index(path):
    if not regular(path) or path.stat().st_size > 32768:
        return {}
    try:
        data = json.loads(path.read_bytes())
        if (not isinstance(data, dict) or set(data) != {"format", "usage", "pending", "detached"}
                or data["format"] != "OneVPN-cache-1" or not isinstance(data["usage"], dict)):
            return {}
        for key, row in data["usage"].items():
            if key not in CLIENTS or set(row) != {"hits", "fallbacks", "failures", "reason", "used"}:
                return {}
            if row["reason"] not in REASONS or not all(type(row[k]) is int and 0 <= row[k] < 2**64
                                                      for k in row if k != "reason"):
                return {}
        if not all(type(v) is int and 0 <= v < 2**40 for v in [data["detached"], *data["pending"].values()]):
            return {}
        if not data["pending"].keys() <= CLIENTS.keys():
            return {}
        return data
    except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError):
        return {}


def save_index():
    if not PERSIST:
        return
    # Statistics are best effort and never determine authenticity.
    path = ROOT / INDEX
    try:
        if (path.is_symlink() or path.exists()) and not index(ROOT):
            return
        fd, name = tempfile.mkstemp(dir=ROOT, prefix=STAGING + "index.")
        tmp = Path(name)
        try:
            with os.fdopen(fd, "w", encoding="ascii") as f:
                json.dump(dict(format="OneVPN-cache-1", usage=USAGE, pending=INFLIGHT,
                               detached=sum(active().values())), f)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, path)
        finally:
            tmp.unlink(missing_ok=True)
    except OSError:
        pass


def note(key, hit, fallback, failed, reason=""):
    with SPACE_LOCK:
        row = USAGE.setdefault(key, dict(hits=0, fallbacks=0, failures=0, used=0, reason=""))
        row["hits"] += int(hit)
        row["fallbacks"] += int(fallback)
        row["failures"] += int(failed)
        if not failed:
            # Filesystems with coarse clocks and clock corrections must not reorder hits.
            row["used"] = max(time.time_ns(), max(r["used"] for r in USAGE.values()) + 1)
        if reason or not (failed or fallback):
            row["reason"] = reason
        save_index()


def inventory(root, external=False, locked=False):
    with SPACE_LOCK:
        live = active()
        saved = index(root) if external else {}
        usage = saved.get("usage", {}) if external else USAGE
        pending = dict(INFLIGHT)
        detached = sum(live.values())
        busy = bool(live or pending)
        if external and root.exists() and not locked:
            try:
                with lease(root, exclusive=True):
                    pass
            except BlockingIOError:
                busy = True
                pending = saved.get("pending", {})
                detached = saved.get("detached", 0)
        files = []
        if root.exists():
            for key in CLIENTS:
                for ext in (".part", ".pkg"):
                    path = root / (key + ext)
                    item = metadata(path, key)
                    if not item:
                        continue
                    version, stamp = item
                    files.append(dict(key=key, path=path, version=version, size=stamp[2], stamp=stamp,
                                      used=usage.get(key, {}).get("used", stamp[3]) if ext == ".pkg" else 0,
                                      busy=stamp[:2] in live or LOCKS[key].locked() or key in pending))
                    if ext == ".part" and key in pending:
                        pending[key] = max(0, pending[key] - stamp[2])
        used = sum(row["size"] for row in files) + sum(pending.values()) + detached
        return dict(used=used, reserved=sum(pending.values()), detached=detached, busy=busy,
                    files=sorted(files, key=lambda r: r["used"]), usage=usage)


def discard(row):
    key, path = row["key"], row["path"]
    if metadata(path, key) != (row["version"], row["stamp"]):
        raise OSError("缓存对象发生变化，已停止清理。")
    path.unlink()
    if path.suffix == ".pkg":
        VERIFIED.pop(key, None)
        CHECKS.pop(key, None)
    return row["size"]


def trim(root, keep, external=False):
    with SPACE_LOCK:
        contents = inventory(root, external=external, locked=True)
        saved = 0
        for row in contents["files"]:
            if contents["used"] - saved <= keep:
                break
            saved += discard(row)
        return saved


def clean(root):
    if not root.exists():
        return 0
    with lease(root, exclusive=True):
        return trim(root, 0)


def start_cache():
    with lease(ROOT, exclusive=True):
        USAGE.update(index(ROOT).get("usage", {}))
        try:
            budget = limit()
        except (OSError, ValueError):
            # Preserve existing files when the administrator's policy is unknown.
            # New writes still require a valid quota in reserve().
            return
        # A dated backup of the index also has an eight-character suffix.
        # Reclaim only our staging namespace with a complete, recognized header.
        for path in ROOT.glob(STAGING + "*"):
            match = re.fullmatch(r"([a-z0-9-]+)\.[a-z0-9_]{8}", path.name[len(STAGING):])
            if not match or not regular(path):
                continue
            key = match[1]
            if ((key == "index" and read_index(path)) or
                    (key in CLIENTS and path.stat().st_size == HEADER and metadata(path, key))):
                path.unlink()
        for row in inventory(ROOT)["files"]:
            if row["path"].suffix == ".part":
                discard(row)
        # Pre-quota installations and a crash between committing a lower
        # limit and eviction must converge even if all future requests hit.
        trim(ROOT, budget)
        save_index()


class NoSpace(OSError):
    pass


def reserve(key, charge):
    global RESERVED
    if shutil.disk_usage(ROOT).free < RESERVED + charge + RESERVE:
        raise NoSpace("disk")
    contents = inventory(ROOT)
    need = contents["used"] + charge - limit()
    victims = [r for r in contents["files"] if r["key"] != key and not r["busy"]]
    if need > sum(r["size"] for r in victims):
        raise NoSpace("quota")
    with contextlib.ExitStack() as locks:
        chosen = []
        for row in victims:
            if need <= 0:
                break
            lock = LOCKS[row["key"]]
            if not lock.acquire(False):
                continue
            locks.callback(lock.release)
            chosen.append(row)
            need -= row["size"]
        if need > 0:
            raise NoSpace("quota")
        for row in chosen:
            discard(row)
    RESERVED += charge
    INFLIGHT[key] = charge
    save_index()


def check_cached_blocks(f, info, blocks, requested, resume):
    # Even a same-size write can leave mtime and ctime unchanged in one
    # filesystem clock tick. A stat match alone never authorizes a response.
    _, digest, size = info
    start, end = 0, size - 1
    if requested and (resume is None or resume == '"' + digest + '"'):
        try:
            start, end = byte_range(requested, size)
        except ValueError:
            return  # The handler will return 416 without any package bytes.
    first, last = start // BLOCK, end // BLOCK
    f.seek(HEADER + first * BLOCK)
    for i in range(first, last + 1):
        chunk = f.read(min(BLOCK, size - i * BLOCK))
        if hashlib.sha256(chunk).digest() != blocks[i]:
            raise ValueError("cache block changed")


def cached(path, key, requested=None, resume=None):
    try:
        if not regular(path):
            return None
        with path.open("rb") as f:
            stamp = signature(f)
            info = tuple(json.loads(f.read(HEADER)))
            validate(info, key)
            previous = VERIFIED.get(key)
            if previous and previous[0] == stamp:
                if info != previous[1]:
                    raise ValueError("cache header changed")
                blocks = previous[2]
                check_cached_blocks(f, info, blocks, requested, resume)
            else:
                blocks = []
                check_stream(f, key, info, blocks=blocks)
            if signature(f) != stamp:
                raise ValueError("cache changed")
            VERIFIED[key] = (stamp, info, tuple(blocks))
            return info
    except (OSError, ValueError, TypeError, RecursionError):
        # After any observed damage, only full verification can restore trust.
        VERIFIED.pop(key, None)
        return None


def begin_part(path, info):
    # If killed while waiting for the network, leave a recognizable header,
    # never an unidentifiable empty .part that might also be the user's file.
    fd, name = tempfile.mkstemp(dir=path.parent, prefix=STAGING + path.stem + ".")
    staging = Path(name)
    try:
        with os.fdopen(fd, "wb") as out:
            out.write(json.dumps(info).encode().ljust(HEADER))
            out.flush()
            os.fsync(out.fileno())
        if path.exists() or path.is_symlink():
            raise FileExistsError("cache part changed")
        os.replace(staging, path)
    finally:
        staging.unlink(missing_ok=True)


def replace(path, key, info):
    validate(info, key)
    url = asset_url(key, info[0])
    # Metadata and bytes share a single atomic commit. Existing readers keep their old fd.
    tmp = path.with_suffix(".part")
    # Concurrent downloads of different architectures must not each claim
    # the same remaining free space. Count the active writes conservatively.
    global RESERVED
    charge = info[2] + HEADER
    with SPACE_LOCK:
        if path.is_symlink() or path.exists() and not metadata(path, key):
            raise OSError("unrecognized cache object")
        if tmp.is_symlink() or tmp.exists() and not metadata(tmp, key):
            raise OSError("unrecognized cache part")
        tmp.unlink(missing_ok=True)
        reserve(key, charge)
    created = False
    try:
        begin_part(tmp, info)
        created = True
        with tmp.open("ab") as out:
            with fetch(url) as response:
                check_stream(response, key, info, out)
            out.flush()
            os.fsync(out.fileno())
        with SPACE_LOCK:
            os.replace(tmp, path)
            created = False
            RESERVED -= INFLIGHT.pop(key)
            save_index()
        if os.name == "posix":
            fd = os.open(ROOT, os.O_RDONLY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
    finally:
        with SPACE_LOCK:
            if key in INFLIGHT:
                RESERVED -= INFLIGHT.pop(key)
                if created:
                    tmp.unlink(missing_ok=True)
                save_index()


def acquire(key, refresh=True, resume=None, requested=None):
    path = ROOT / (key + ".pkg")
    with LOCKS[key], contextlib.ExitStack() as guards:
        guards.enter_context(lease(ROOT))
        old = cached(path, key, requested, resume)
        previous = old
        reason = ""
        until, status = CHECKS.get(key, (0, "cached"))
        # Resume the exact verified object even when a long download crosses
        # a metadata refresh boundary. An unmatched If-Range still gets a full response.
        if old and resume == '"' + old[1] + '"':
            refresh = False
        if refresh and (time.monotonic() >= until or (old is None and status == "verified")):
            try:
                info = current(key)
                if old and validate(info, key) < validate(old, key):
                    raise ValueError("refusing downgrade")
                if old != info:
                    replace(path, key, info)
                status = "verified"
            except FETCH_ERRORS as exc:
                status = "fallback"
                reason = str(exc) if isinstance(exc, NoSpace) else "source"
            CHECKS[key] = (time.monotonic() + (TTL if status == "verified" else 30), status)
            old = cached(path, key, requested, resume)
        if not old:
            note(key, False, False, True, reason)
            raise OSError("no verified download")
        file = Reader(path, guards)
        if signature(file) != VERIFIED[key][0]:
            file.close()
            note(key, False, False, True, "local")
            raise OSError("cache changed")
        file.guard = guards.pop_all()
        note(key, previous == old, status == "fallback", False, reason)
        return file, old, status


def byte_range(value, size):
    match = re.fullmatch(r"bytes=(\d*)-(\d*)", value)
    if not match or not any(match.groups()):
        raise ValueError
    left, right = match.groups()
    start = int(left) if left else max(0, size - int(right))
    end = min(size - 1, int(right)) if left and right else size - 1
    if start > end:
        raise ValueError
    return start, end


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        key = self.path.removeprefix("/")
        if key not in CLIENTS and key not in OFFICIAL and key != "speed":
            return self.send_error(404)
        if "prefetch" in (self.headers.get("Sec-Purpose", "") + self.headers.get("Purpose", "")).lower():
            return self.send_error(403)
        if key in OFFICIAL:
            # Redirect only to a known public release. Never use browser-supplied
            # URLs or the browser_download_url field from the API.
            self.send_response(302)
            self.send_header("Location", official_url(key))
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Cache-Control", "private, no-store")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if key == "speed":
            # Explicit same-origin test, never a GitHub request or a background probe.
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Cache-Control", "private, no-store, no-transform")
            self.send_header("Content-Length", str(2 << 20))
            self.end_headers()
            if self.command == "GET":
                block = os.urandom(BLOCK)
                for _ in range((2 << 20) // BLOCK):
                    self.wfile.write(block)
            return
        try:
            resume = self.headers.get("If-Range") if self.headers.get("Range") else None
            file, (version, digest, size), status = acquire(key, self.command == "GET", resume,
                                                           self.headers.get("Range"))
        except OSError:
            reason = USAGE.get(key, {}).get("reason")
            detail = REASONS[reason] + "。" if reason in ("disk", "quota") else ""
            body = (detail + "暂时无法获取已校验的安装包。请返回上一页，打开「下载帮助」前往官方发布页，或稍后再试。").encode()
            self.send_response(503)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            remaining = math.ceil(CHECKS.get(key, (0, ""))[0] - time.monotonic())
            self.send_header("Retry-After", str(max(1, min(30, remaining))))
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if self.command == "GET":
                self.wfile.write(body)
            return
        with file:
            repo, template, _ = CLIENTS[key]
            etag = '"' + digest + '"'
            partial = self.headers.get("Range") if self.headers.get("If-Range", etag) == etag else None
            try:
                start, end = byte_range(partial, size) if partial else (0, size - 1)
            except ValueError:
                self.send_response(416)
                self.send_header("Content-Range", f"bytes */{size}")
                self.end_headers()
                return
            self.send_response(206 if partial else 200)
            if partial:
                self.send_header("Content-Range", f"bytes {start}-{end}/{size}")
            length = end - start + 1
            self.send_header("Content-Length", str(length))
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Disposition", f'attachment; filename="{template.format(version)}"')
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Cache-Control", "private, no-store")
            self.send_header("X-OneVPN-Cache", status)
            self.send_header("Accept-Ranges", "bytes")
            self.send_header("ETag", etag)
            self.send_header("Link", f'<https://github.com/{repo}/tree/v{version}>; rel="describedby"')
            self.end_headers()
            if self.command == "HEAD":
                return
            # socket.sendfile falls back to ordinary sends where needed.
            self.connection.sendfile(file, offset=HEADER + start, count=length)

    do_HEAD = do_GET


def web_user(uid, runtime=Path("/run/onevpn-web")):
    """Match the peer with systemd's private RuntimeDirectory, including minimal images without nss-systemd."""
    import pwd
    try:
        entry = runtime.lstat()
        if (uid == 0 or uid != entry.st_uid or not stat.S_ISDIR(entry.st_mode)
                or stat.S_IMODE(entry.st_mode) != 0o700):
            return False
        try:
            return uid == pwd.getpwnam("onevpn-web").pw_uid
        except KeyError:
            # /run is root-owned. systemd creates this directory before starting Caddy
            # and removes it before releasing the dynamic UID. Do not follow symlinks.
            return True
    except OSError:
        return False


class Server(socketserver.ThreadingMixIn, socketserver.BaseServer):
    slots = threading.BoundedSemaphore(6)

    def fileno(self):
        return self.socket.fileno()

    def get_request(self):
        conn, _ = self.socket.accept()
        conn.settimeout(45)
        return conn, ("localhost", 0)

    def close_request(self, conn):
        conn.close()

    def handle_timeout(self):
        self.idle = threading.active_count() == 1

    def verify_request(self, conn, address):
        _, uid, _ = struct.unpack("3i", conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
        return web_user(uid)

    def process_request(self, conn, address):
        if not self.slots.acquire(False):
            try:
                conn.sendall(b"HTTP/1.0 503 Busy\r\nRetry-After: 5\r\n\r\n")
            finally:
                self.shutdown_request(conn)
            return
        super().process_request(conn, address)

    def process_request_thread(self, conn, address):
        try:
            super().process_request_thread(conn, address)
        finally:
            self.slots.release()

    def handle_error(self, *args):
        pass


if __name__ == "__main__":
    if os.getenv("LISTEN_PID") != str(os.getpid()) or os.getenv("LISTEN_FDS") != "1":
        raise SystemExit("systemd socket required")
    PERSIST = True
    start_cache()
    with socket.socket(fileno=3) as listener:
        server = Server(listener.getsockname(), Handler)
        server.socket = listener
        server.timeout = TTL
        server.idle = False
        while not server.idle:
            server.handle_request()
