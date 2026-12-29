"""On-demand client mirror. Only Caddy can delegate requests to this Unix socket."""
import hashlib
import http.client
from http.server import BaseHTTPRequestHandler
import json
import math
import os
from pathlib import Path
import re
import shutil
import socket
import socketserver
import struct
import threading
import time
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
BLOCK = 256 * 1024
MAX_SIZE = 200 << 20
RESERVE = 128 << 20
HEADER = 256
TTL = 300
LOCKS = {k: threading.Lock() for k in CLIENTS}
CHECKS = {}
VERIFIED = {}
SPACE_LOCK = threading.Lock()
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


def check_stream(source, key, info, dest=None):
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


def cached(path, key):
    try:
        with path.open("rb") as f:
            stamp = signature(f)
            if VERIFIED.get(key, (None,))[0] == stamp:
                return VERIFIED[key][1]
            info = tuple(json.loads(f.read(HEADER)))
            validate(info, key)
            check_stream(f, key, info)
            if signature(f) != stamp:
                return None
            VERIFIED[key] = (stamp, info)
            return info
    except (OSError, ValueError, TypeError, RecursionError):
        return None


def replace(path, key, info):
    url = asset_url(key, info[0])
    # Metadata and bytes share a single atomic commit. Existing readers keep their old fd.
    tmp = path.with_suffix(".part")
    # Concurrent downloads of different architectures must not each claim
    # the same remaining free space. Count the active writes conservatively.
    global RESERVED
    charge = info[2] + HEADER
    with SPACE_LOCK:
        if shutil.disk_usage(ROOT).free < RESERVED + charge + RESERVE:
            raise OSError("low disk space")
        RESERVED += charge
    try:
        with tmp.open("xb") as out:
            out.write(json.dumps(info).encode().ljust(HEADER))
            with fetch(url) as response:
                check_stream(response, key, info, out)
            out.flush()
            os.fsync(out.fileno())
        os.replace(tmp, path)
        if os.name == "posix":
            fd = os.open(ROOT, os.O_RDONLY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
    finally:
        with SPACE_LOCK:
            RESERVED -= charge
        tmp.unlink(missing_ok=True)


def acquire(key, refresh=True, resume=None):
    path = ROOT / (key + ".pkg")
    with LOCKS[key]:
        old = cached(path, key)
        until, status = CHECKS.get(key, (0, "cached"))
        # Resume the exact verified object even when a long download crosses
        # a metadata refresh boundary. An unmatched If-Range still gets a full response.
        if old and resume == '"' + old[1] + '"':
            refresh = False
        if refresh and (time.monotonic() >= until or (old is None and status == "verified")):
            try:
                path.with_suffix(".part").unlink(missing_ok=True)
                info = current(key)
                if old and validate(info, key) < validate(old, key):
                    raise ValueError("refusing downgrade")
                if old != info:
                    replace(path, key, info)
                status = "verified"
            except FETCH_ERRORS:
                status = "fallback"
            CHECKS[key] = (time.monotonic() + (TTL if status == "verified" else 30), status)
            old = cached(path, key)
        if not old:
            raise OSError("no verified download")
        file = path.open("rb")
        if signature(file) != VERIFIED[key][0]:
            file.close()
            raise OSError("cache changed")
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
            file, (version, digest, size), status = acquire(key, self.command == "GET", resume)
        except OSError:
            body = "暂时无法获取已校验的安装包。请返回上一页，打开「下载帮助」前往官方发布页，或稍后再试。".encode()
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
        import pwd
        _, uid, _ = struct.unpack("3i", conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
        try:
            return uid == pwd.getpwnam("onevpn-web").pw_uid
        except KeyError:
            return False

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
    for platform in CLIENTS:
        (ROOT / (platform + ".part")).unlink(missing_ok=True)
    with socket.socket(fileno=3) as listener:
        server = Server(listener.getsockname(), Handler)
        server.socket = listener
        server.timeout = TTL
        server.idle = False
        while not server.idle:
            server.handle_request()
