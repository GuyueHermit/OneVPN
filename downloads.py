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
from urllib.error import HTTPError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

# Fixed public rule resources only. Never pass subscription URLs or client headers upstream.
GEO_BASE = "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo"
RULES = {"onevpn-geosite-cn": "geosite/cn", "onevpn-geoip-cn": "geoip/cn",
         "onevpn-proxy-web": "geosite/gfw", "onevpn-ads": "geosite/category-ads"}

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
PERSIST = BATCH = DEFERRED = False
STATS = ".onevpn-http-v1.json"
COUNTERS = {"opens", "head", "full", "partial", "invalid", "unavailable", "preparing",
            "sent", "complete", "interrupted", "damaged", "rejected", "busy"}
TOTALS = {}
LEGACY = {"oversize": "quota", "busy": "quota", "pending": "source", "rate": "source", "missing": "source"}
WRITE_LOCK = threading.Lock()
PREPARING = set()
USAGE = {}
INFLIGHT = {}
READERS = weakref.WeakSet()
REASONS = {"disk": "磁盘余量不足", "quota": "配额不足或缓存正在使用",
           "source": "上游不可用或未通过校验", "local": "缓存文件异常", "": "无",
           "rate": "上游限流", "oversize": "单个安装包已超过总配额，配额不足",
           "pending": "正在准备安装包", "missing": "当前发行尚未提供这个构建", "busy": "下载服务繁忙"}
BLOCK = 256 * 1024
MAX_SIZE = 200 << 20
RESERVE = 128 << 20
HEADER = 256
TTL = 300
NEGATIVE = 30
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


class Unavailable(OSError):
    def __init__(self, reason, until=None):
        super().__init__(reason)
        self.reason = reason
        self.until = until if until is not None else time.monotonic() + NEGATIVE


def unavailable(error):
    if isinstance(error, Unavailable):
        return error
    if isinstance(error, HTTPError) and error.code in (403, 429):
        headers = error.headers or {}
        retry = headers.get("Retry-After", "")
        reset = headers.get("X-RateLimit-Reset", "")
        delay = int(retry) if re.fullmatch("[0-9]{1,8}", retry) else 60
        if re.fullmatch("[0-9]{1,12}", reset) and headers.get("X-RateLimit-Remaining") == "0":
            delay = max(delay, math.ceil(int(reset) - time.time()))
        return Unavailable("rate", time.monotonic() + max(1, delay))
    return Unavailable("source")


def current(key):
    # A missing build gets a short shared retry window. Successful builds
    # keep their source expiry even when another architecture is unavailable.
    if CLIENTS[key][0] != ONECLASH:
        return latest(key)
    with RELEASE_LOCK:
        now = time.monotonic()
        prior = RELEASE_INFO.get("assets", {})
        if key in prior and now < RELEASE_INFO["until"]:
            return prior[key]
        if now < RELEASE_INFO.get("retry", 0):
            raise Unavailable(RELEASE_INFO["reason"], RELEASE_INFO["retry"])
        try:
            release = release_metadata(ONECLASH)
        except FETCH_ERRORS as exc:
            failure = unavailable(exc)
            RELEASE_INFO.update(reason=failure.reason, retry=failure.until)
            raise failure from exc
        assets = {}
        for candidate in OFFICIAL.values():
            try:
                assets[candidate] = asset_info(candidate, release)
            except (ValueError, KeyError, AttributeError, TypeError):
                continue
        now = time.monotonic()
        if assets:
            RELEASE_INFO.update(until=now+TTL, assets=assets)
        RELEASE_INFO.update(reason="missing", retry=now+NEGATIVE)
        if key not in assets:
            raise Unavailable("missing", RELEASE_INFO["retry"])
        return assets[key]


def check_state(key):
    until, status, proof = CHECKS.get(key, (0, "cached", None))
    if CLIENTS[key][0] == ONECLASH and RELEASE_INFO.get("assets"):
        # An atomic dictionary snapshot is sufficient here. Do not block
        # If-Range readers on a potentially slow metadata request.
        known = RELEASE_INFO.get("assets", {}).get(key)
        if status == "verified":
            until = min(until, RELEASE_INFO.get("until", 0)) if proof == known else 0
        elif (status == "fallback" and known and proof is None
              and time.monotonic() < RELEASE_INFO.get("until", 0)):
            until = 0
    return until, status, proof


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


class Damaged(ValueError):
    """Positive proof of a bad payload, distinct from an unreadable file."""


def check_stream(source, key, info, dest=None, *, blocks=None):
    remaining = info[2]
    deadline = time.monotonic() + 180
    h = hashlib.sha256()
    magic = CLIENTS[key][2]
    prefix = trailer = b""
    while remaining:
        chunk = source.read(min(BLOCK, remaining))
        if time.monotonic() > deadline:
            raise TimeoutError("transfer timeout")
        if not chunk:
            raise Damaged("incomplete transfer")
        if magic == DMG:
            trailer = (trailer + chunk[-512:])[-512:]
        elif len(prefix) < len(magic):
            prefix = (prefix + chunk[:len(magic)])[:len(magic)]
            if not magic.startswith(prefix):
                raise Damaged("unexpected package format")
        h.update(chunk)
        if blocks is not None:
            # Only used with a buffered, regular local file. Build this index
            # in the same pass that authenticates the complete release digest.
            if len(chunk) != min(BLOCK, remaining):
                raise Damaged("short cache block")
            blocks.append(hashlib.sha256(chunk).digest())
        if dest:
            dest.write(chunk)
        remaining -= len(chunk)
    if (magic == DMG and (len(trailer) != 512 or not trailer.startswith(DMG))) or (
            magic != DMG and prefix != magic):
        raise Damaged("unexpected package format")
    if source.read(1) or h.hexdigest() != info[1]:
        raise Damaged("package digest mismatch")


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


def read_totals(path):
    if not regular(path) or path.stat().st_size > 4096:
        return {}
    try:
        data = json.loads(path.read_bytes())
        if (data.keys() == {"format", "counts"} and data["format"] == "OneVPN-http-1"
                and data["counts"].keys() <= COUNTERS
                and all(type(v) is int and 0 <= v < 2**64 for v in data["counts"].values())):
            return data
    except (OSError, ValueError, TypeError, AttributeError, RecursionError):
        pass
    return {}


def write_snapshot(target, key, data, reader):
    # Never replace unrecognized files. Losing recent counters on a crash is
    # acceptable. Authenticity and hard limits never depend on a snapshot.
    path = ROOT / target
    try:
        if (path.is_symlink() or path.exists()) and not reader(path):
            return
        fd, name = tempfile.mkstemp(dir=ROOT, prefix=STAGING + key + ".")
        tmp = Path(name)
        try:
            with os.fdopen(fd, "w", encoding="ascii") as f:
                json.dump(data, f, separators=(",", ":"))
            os.replace(tmp, path)
        finally:
            tmp.unlink(missing_ok=True)
    except OSError:
        pass


def flush_index():
    global DEFERRED
    with WRITE_LOCK:
        with SPACE_LOCK:
            DEFERRED = False
            # Keep the strict v2.7.0 LRU schema readable after a downgrade.
            usage = {k: dict(v, reason=LEGACY.get(v["reason"], v["reason"])) for k, v in USAGE.items()}
            state = dict(format="OneVPN-cache-1", usage=usage, pending=dict(INFLIGHT),
                         detached=sum(active().values()))
            counts = dict(TOTALS)
        write_snapshot(INDEX, "index", state, read_index)
        if counts:
            write_snapshot(STATS, "http", dict(format="OneVPN-http-1", counts=counts), read_totals)


def save_index():
    global DEFERRED
    if not PERSIST:
        return
    if not BATCH:
        return flush_index()
    # All mutations run under SPACE_LOCK. At most one more batch can queue
    # behind an in-progress write. No disk wait on request threads.
    if not DEFERRED:
        DEFERRED = True
        try:
            threading.Timer(.25, flush_index).start()
        except RuntimeError:
            DEFERRED = False


def count(**increments):
    with SPACE_LOCK:
        for key, amount in increments.items():
            TOTALS[key] = min(2**64-1, TOTALS.get(key, 0)+amount)
        save_index()


def note(key, hit, fallback, failed, reason=""):
    with SPACE_LOCK:
        row = USAGE.setdefault(key, dict(hits=0, fallbacks=0, failures=0, used=0, reason=""))
        row["hits"] += int(hit)
        row["fallbacks"] += int(fallback)
        row["failures"] += int(failed)
        if not failed:
            TOTALS["opens"] = TOTALS.get("opens", 0) + 1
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
                                      busy=(external and busy) or stamp[:2] in live or LOCKS[key].locked()
                                      or key in pending))
                    if ext == ".part" and key in pending:
                        pending[key] = max(0, pending[key] - stamp[2])
        used = sum(row["size"] for row in files) + sum(pending.values()) + detached
        return dict(used=used, reserved=sum(pending.values()), detached=detached, busy=busy,
                    files=sorted(files, key=lambda r: r["used"]), usage=usage,
                    totals=read_totals(root / STATS).get("counts", {}) if external else dict(TOTALS))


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
        TOTALS.update(read_totals(ROOT / STATS).get("counts", {}))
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
            if ((key == "index" and read_index(path)) or (key == "http" and read_totals(path)) or
                    (key in CLIENTS and path.stat().st_size == HEADER and metadata(path, key))):
                path.unlink()
        for row in inventory(ROOT)["files"]:
            if row["path"].suffix == ".part":
                discard(row)
        # Pre-quota installations and a crash between committing a lower
        # limit and eviction must converge even if all future requests hit.
        trim(ROOT, budget)
        save_index()


class NoSpace(Unavailable):
    pass


def reserve(key, charge):
    global RESERVED
    budget = limit()
    if charge > budget:
        raise NoSpace("oversize")
    if shutil.disk_usage(ROOT).free < RESERVED + charge + RESERVE:
        raise NoSpace("disk")
    contents = inventory(ROOT)
    need = contents["used"] + charge - budget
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
            raise Damaged("cache block changed")


def cached(path, key, requested=None, resume=None, *, damaged=None):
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
    except (OSError, ValueError, TypeError, RecursionError) as error:
        if isinstance(error, Damaged):
            count(damaged=1)
            if damaged is not None:
                damaged.append((stamp, info))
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


def retire_damaged(path, key, evidence, charge):
    # Only reclaim a recognisable, corrupt and idle object. Re-read it
    # before removal in case its bytes changed within a single stat tick.
    stamp, info = evidence
    if metadata(path, key) != (info[0], stamp):
        raise Unavailable("local")
    with SPACE_LOCK:
        if stamp[:2] in active():
            raise Unavailable("busy")
        if charge > limit():
            raise NoSpace("oversize")
    with path.open("rb") as f:
        if signature(f) != stamp or tuple(json.loads(f.read(HEADER))) != info:
            raise Unavailable("local")
        try:
            check_stream(f, key, info)
        except Damaged:
            if signature(f) != stamp:
                raise Unavailable("local")
        else:
            raise Unavailable("local")
    with SPACE_LOCK:
        if stamp[:2] in active():
            raise Unavailable("busy")
        discard(dict(key=key, path=path, version=info[0], stamp=stamp, size=stamp[2]))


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
        original = metadata(path, key)
        if path.is_symlink() or path.exists() and not original:
            raise Unavailable("local")
        if tmp.is_symlink() or tmp.exists() and not metadata(tmp, key):
            raise Unavailable("local")
        tmp.unlink(missing_ok=True)
        reserve(key, charge)
    created = False
    try:
        begin_part(tmp, info)
        created = True
        with tmp.open("ab") as out:
            with fetch(url) as response:
                try:
                    check_stream(response, key, info, out)
                except Damaged:
                    count(rejected=1)
                    raise
            out.flush()
            os.fsync(out.fileno())
        with SPACE_LOCK:
            if path.is_symlink() or metadata(path, key) != original or original is None and path.exists():
                raise Unavailable("local")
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
        until, status, proof = check_state(key)
        now = time.monotonic()
        reason = USAGE.get(key, {}).get("reason", "") if status == "fallback" else ""
        damaged = []
        # For normal GETs fetch expired metadata before the only cache pass.
        # An explicit If-Range must prefer its old, still-verified object.
        looked_up, failure, info = False, None, None
        if refresh and not resume and now >= until:
            looked_up = True
            try:
                info = current(key)
            except FETCH_ERRORS as error:
                failure = unavailable(error)
        old = cached(path, key, requested, resume, damaged=damaged)
        previous = old
        if old and resume == '"' + old[1] + '"':
            refresh = False
        if refresh and (looked_up or now >= until or (status == "verified" and old != proof)):
            replacing = False
            try:
                if failure:
                    raise failure
                if not looked_up:
                    info = current(key)
                if old and validate(info, key) < validate(old, key):
                    raise Unavailable("source")
                if old != info:
                    if damaged:
                        retire_damaged(path, key, damaged[0], info[2]+HEADER)
                    elif not old and (path.exists() or path.is_symlink()):
                        raise Unavailable("local")
                    replacing = True
                    replace(path, key, info)
                    old = cached(path, key, requested, resume)
                    if old != info:
                        raise Unavailable("local")
                elif not looked_up:
                    # A delayed mismatched resume queried the upstream after
                    # checking local bytes. Do not trust a stale stat alone.
                    old = cached(path, key, requested, resume)
                status, until, reason = "verified", time.monotonic() + TTL, ""
                if CLIENTS[key][0] == ONECLASH:
                    until = min(until, RELEASE_INFO.get("until", until))
            except FETCH_ERRORS as exc:
                issue = unavailable(exc)
                status, until, reason = "fallback", issue.until, issue.reason
                if replacing and old:
                    old = cached(path, key, requested, resume)
            CHECKS[key] = (until, status, info)
            proof = info
        if not old:
            reason = reason or ("local" if damaged else "pending")
            if refresh:
                note(key, False, False, True, reason)
            raise Unavailable(reason, until)
        if status == "verified" and (old != proof or check_state(key)[0] <= time.monotonic()):
            status = "cached"
        file = Reader(path, guards)
        if signature(file) != VERIFIED[key][0]:
            file.close()
            note(key, False, False, True, "local")
            raise Unavailable("local")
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


def prepare(key):
    """Opt-in cold GET. Polls never queue behind a network read or consume a second worker."""
    with SPACE_LOCK:
        if key in PREPARING or LOCKS[key].locked():
            raise Unavailable("pending", time.monotonic()+3)
        until, status, _ = check_state(key)
        if until > time.monotonic() and (status == "fallback" or regular(ROOT / (key + ".pkg"))):
            return
        if len(PREPARING) >= 2:
            raise Unavailable("busy", time.monotonic()+5)
        PREPARING.add(key)

    def warm():
        try:
            reader, _, _ = acquire(key, requested="bytes=0-0")
            reader.close()
        except OSError:
            pass  # acquire caches the specific error and retry window.
        finally:
            with SPACE_LOCK:
                PREPARING.discard(key)

    try:
        threading.Thread(target=warm).start()
    except RuntimeError:
        with SPACE_LOCK:
            PREPARING.discard(key)
        raise Unavailable("busy", time.monotonic()+5) from None
    raise Unavailable("pending", time.monotonic()+3)


def send_body(connection, file, start, length):
    # socket.sendfile advances file.tell() even after a partial write.
    # The immediate peer is Caddy. This cannot certify a browser save.
    offset = HEADER + start
    sent = 0
    try:
        file.seek(offset)
        sent = connection.sendfile(file, offset=offset, count=length)
    except OSError:
        sent = max(0, min(length, file.tell()-offset))
        raise
    finally:
        count(sent=sent, complete=int(sent == length), interrupted=int(sent != length))


# Only the download worker can fetch data, never a privileged CLI command.
# Keep at most one copy per resource and wire format. Idle workers exit and
# leave no new files, subscriptions or database to manage on the server.
RULE_LOCKS = {(key, plain): threading.Lock() for key in RULES for plain in (False, True)}
RULE_CACHE = {}
RULE_RETRY = {}
RULE_HOST = urlsplit(GEO_BASE).hostname
CLIENT_SLOTS = threading.BoundedSemaphore(6)
RULE_SLOTS = threading.BoundedSemaphore(8)


def fetch_rules(source, plain):
    """GET a fixed resource, without redirects, environment proxies or browser headers."""
    if source not in RULES.values():
        raise ValueError("unlisted rule source")
    path = urlsplit(GEO_BASE).path + "/" + source + (".list" if plain else ".mrs")
    limit = (4 if plain else 2) << 20
    deadline = time.monotonic() + 15
    with contextlib.closing(http.client.HTTPSConnection(RULE_HOST, timeout=8)) as conn:
        conn.request("GET", path, headers={"User-Agent": "OneVPN-rules"})
        with conn.getresponse() as reply:
            if reply.status != 200 or reply.getheader("Content-Encoding", "identity") != "identity":
                raise ValueError("rule source unavailable")
            size = reply.length
            if size is not None and not 0 < size <= limit:
                raise ValueError("bad rule size")
            data = bytearray()
            while len(data) <= limit:
                left = deadline - time.monotonic()
                if left <= 0:
                    raise TimeoutError("rule download deadline")
                if conn.sock is not None:
                    conn.sock.settimeout(min(8, left))
                part = reply.read1(min(65536, limit + 1 - len(data)))
                if not part:
                    break
                data.extend(part)
            if len(data) > limit or (size is not None and size != len(data)):
                raise ValueError("incomplete or oversized rules")
            return bytes(data)


def encode_rules(source, data, plain):
    if not plain:
        # Sanity check the Zstandard envelope. The client checks MRS before
        # switching its live rules. Never replace a usable list with HTML.
        if len(data) < 512 or not data.startswith(b"\x28\xb5\x2f\xfd"):
            raise ValueError("bad rules")
        return data
    # Text RULE-SET readers expect explicit rule types, unlike Mihomo's
    # optimized domain and CIDR providers. Never pass arbitrary rule text on.
    import ipaddress
    networks = source.startswith("geoip/")
    domain = re.compile(rb"[a-zA-Z0-9_-]{1,63}(?:\.[a-zA-Z0-9_-]{1,63})*")
    output = io.BytesIO()
    count = 0
    for item in io.BytesIO(data):
        value = item.rstrip(b"\r\n")
        if networks:
            if b"/" not in value or not re.fullmatch(rb"[0-9a-fA-F:./]{3,55}", value):
                raise ValueError("invalid network")
            ipaddress.ip_network(value.decode("ascii"))
            kind = b"IP-CIDR,"  # The text reader uses IP-CIDR for both address families.
        else:
            kind = b"DOMAIN-SUFFIX," if value.startswith(b"+.") else b"DOMAIN,"
            value = value.removeprefix(b"+.")
            if len(value) > 253 or not domain.fullmatch(value):
                raise ValueError("invalid domain")
        output.write(kind + value + b"\n")
        count += 1
        if output.tell() > 8 << 20:
            raise ValueError("rules too large")
    if count < 100:
        raise ValueError("rules incomplete")
    return output.getvalue()


def rule_response(key, plain):
    slot = key, plain
    with RULE_LOCKS[slot]:
        time_now = time.monotonic()
        saved = RULE_CACHE.get(slot)
        if saved and time_now - saved[0] < 3600:
            return saved[1:]
        if time_now >= RULE_RETRY.get(slot, 0):
            source = RULES[key]
            try:
                data = encode_rules(source, fetch_rules(source, plain), plain)
            except FETCH_ERRORS:
                RULE_RETRY[slot] = time.monotonic() + NEGATIVE
            else:
                saved = time.monotonic(), data, '"' + hashlib.sha256(data).hexdigest() + '"'
                RULE_CACHE[slot] = saved
                return saved[1:]
        if saved and time_now - saved[0] <= 86400:
            return saved[1:]
        raise OSError("no rules available")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def rules(self, key):
        # All clients import the exact same YAML. Only rule data uses content
        # negotiation. No credential, proxy selection or policy is rewritten.
        plain = "shadowrocket" in self.headers.get("User-Agent", "").lower()
        try:
            body, etag = rule_response(key, plain)
        except OSError:
            self.send_response(503)
            self.send_header("Retry-After", str(NEGATIVE))
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        same = self.headers.get("If-None-Match") == etag
        self.send_response(304 if same else 200)
        self.send_header("Vary", "User-Agent")
        self.send_header("Cache-Control", "private, no-cache" if plain else "private, no-cache, no-transform")
        self.send_header("ETag", etag)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Type", "text/plain; charset=utf-8" if plain else "application/octet-stream")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command == "GET" and not same:
            self.wfile.write(body)

    def do_GET(self):
        key = self.path.removeprefix("/")
        rules = key in RULES
        if not rules and key not in CLIENTS and key not in OFFICIAL and key != "speed":
            return self.send_error(404)
        if "prefetch" in (self.headers.get("Sec-Purpose", "") + self.headers.get("Purpose", "")).lower():
            return self.send_error(403)
        # Leave room for a full set of rules even if six packages are in
        # flight. Never hold the package quota or metadata locks during a GET.
        pool = RULE_SLOTS if rules else CLIENT_SLOTS
        if not pool.acquire(False):
            if not rules:
                count(busy=1)
            self.send_response(503)
            self.send_header("Retry-After", "5")
            self.send_header("X-OneVPN-Reason", "busy")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        try:
            if rules:
                return Handler.rules(self, key)
            return Handler.download(self, key)
        finally:
            pool.release()

    def download(self, key):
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
        if self.command == "HEAD":
            count(head=1)
        try:
            resume = self.headers.get("If-Range") if self.headers.get("Range") else None
            if (self.command == "GET" and not resume and self.headers.get("Range")
                    and self.headers.get("X-OneVPN-Prepare") == "1"):
                prepare(key)
            file, (version, digest, size), status = acquire(key, self.command == "GET", resume,
                                                           self.headers.get("Range"))
        except OSError as error:
            reason = error.reason if isinstance(error, Unavailable) else "busy" if isinstance(error, BlockingIOError) else "local"
            if reason == "pending" and self.command == "GET":
                count(preparing=1)
            else:
                count(unavailable=1)
            detail = REASONS.get(reason, "无法核实安装包") + "。"
            body = (detail + "暂时无法获取已校验的安装包。请返回上一页，打开「下载帮助」前往官方发布页，或稍后再试。").encode()
            self.send_response(503)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-OneVPN-Reason", reason)
            if reason not in ("disk", "oversize", "local"):
                remaining = math.ceil(getattr(error, "until", 0) - time.monotonic())
                self.send_header("Retry-After", str(max(1, remaining) if reason == "rate" else max(1, min(30, remaining))))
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
                count(invalid=1)
                self.send_response(416)
                self.send_header("Content-Range", f"bytes */{size}")
                self.end_headers()
                return
            if self.command == "GET":
                count(**{"partial" if partial else "full": 1})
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
            self.send_header("X-OneVPN-Version", version)
            self.send_header("Accept-Ranges", "bytes")
            self.send_header("ETag", etag)
            self.send_header("Link", f'<https://github.com/{repo}/tree/v{version}>; rel="describedby"')
            self.end_headers()
            if self.command == "HEAD":
                return
            send_body(self.connection, file, start, length)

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
    # Cap even incomplete requests from the local socket, below TasksMax.
    slots = threading.BoundedSemaphore(14)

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
            count(busy=1)
            try:
                # Do not close a Unix stream over unread headers. Caddy can
                # otherwise see ECONNRESET and replace our 503 with a 502.
                # Only the verified local peer can reach this bounded drain.
                end = time.monotonic() + .2
                head = bytearray()
                while b"\r\n\r\n" not in head and len(head) < 65536:
                    conn.settimeout(max(.001, end - time.monotonic()))
                    part = conn.recv(8192)
                    if not part or time.monotonic() >= end:
                        break
                    head.extend(part)
                conn.sendall(b"HTTP/1.0 503 Busy\r\nRetry-After: 5\r\nX-OneVPN-Reason: busy\r\n"
                             b"Cache-Control: no-store\r\nContent-Length: 0\r\n\r\n")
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
    BATCH = True
    with socket.socket(fileno=3) as listener:
        server = Server(listener.getsockname(), Handler)
        server.socket = listener
        server.timeout = TTL
        server.idle = False
        while not server.idle:
            server.handle_request()
