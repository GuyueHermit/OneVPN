"""Exercise the real portal and byte stream locally. Run with Playwright.

    python3 tests/portal_transfer.py chromium firefox webkit

The HTTP fixture only serves synthetic bytes on loopback. No subscription,
GitHub request, installed client or external download is needed.
"""
import hashlib
from email.utils import formatdate
import io
from pathlib import Path
import tempfile
from unittest.mock import patch
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import re
import sys
import threading
import time

from portal_browser import SYSTEMS, downloads, portal, profiles, sync_playwright

PREFIX = "/s/browser-test/"
MIB = 1024 * 1024
DATA = b"MZ" + (bytes(range(251)) * 26000)[:6 * MIB + 15]
VERSION = "1.3.6"
TAG = '"' + hashlib.sha256(DATA).hexdigest() + '"'
HTML = profiles.import_route(dict(host="onevpn.test", ports=profiles.PORTS, naive=True,
                                  naive_port=22343, nodes=profiles.RECOMMENDED),
                             "browser-test")["handle"][0]


class Fixture(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def handle(self):
        try:
            super().handle()
        except (ConnectionResetError, BrokenPipeError, ConnectionAbortedError):
            pass  # cancelled download or browser closing an idle socket

    def log_message(self, *args):
        pass

    def send(self, code, body, headers=None, truncate=False, stall=False):
        self.send_response(code)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        for key, value in (headers or {}).items():
            if key.lower() not in ("cache-control", "content-length"):
                self.send_header(key, value)
        self.end_headers()
        try:
            if stall:
                self.wfile.write(body[:65536])
                self.wfile.flush()
                time.sleep(4)
                self.wfile.write(body[65536:])
            elif truncate:
                self.wfile.write(body[:65536])
                self.wfile.flush()
                time.sleep(.12)
                self.close_connection = True
            else:
                self.wfile.write(body)
        except OSError:
            self.close_connection = True

    def do_GET(self):
        key = self.path[len(PREFIX):]
        if self.path == "/favicon.ico":
            return self.send(204, b"")
        if self.path.startswith("/assets/"):
            name = self.path.removeprefix("/assets/")
            if name in portal.ASSETS and not self.headers.get("Referer"):
                return self.send(200, portal.ASSETS[name], {"Content-Type": portal.MIME[name.split(".")[-1]],
                                                           "Referrer-Policy": "no-referrer"})
        if self.path.startswith(PREFIX):
            if key == "clash.yaml":
                return self.send(200, HTML["body"].encode(), {k: v[0] for k, v in HTML["headers"].items()})
            if key == "import.css":
                return self.send(200, b"." + self.server.device.encode() + b"{order:-1}", {"Content-Type": "text/css"})
            if key in downloads.OFFICIAL.values():
                return self.package(key)
        self.server.errors.append("unexpected path " + self.path)
        self.send(404, b"")

    def package(self, key):
        mode = self.server.mode
        part = re.fullmatch(r"bytes=(\d+)-(\d+)", self.headers.get("Range", ""))
        if not part or self.headers.get("Referer"):
            self.server.errors.append("missing Range or leaked referrer")
            return self.send(400, b"")
        start, last = map(int, part.groups())
        end = min(last + 1, len(DATA))
        self.server.ranges.append((start, end, key))
        if self.headers.get("X-OneVPN-Prepare") != ("1" if not start and not self.headers.get("If-Range") else None):
            self.server.errors.append("invalid preparation path")
        if mode in ("disk", "quota-size", "local", "rate"):
            reason = "oversize" if mode == "quota-size" else mode
            return self.send(503, b"", {"X-OneVPN-Reason": reason, "Retry-After": "300"})
        if mode == "pending" and not start:
            self.server.stamps.append(time.monotonic())
            if len(self.server.stamps) < 5:
                return self.send(503, b"", {"X-OneVPN-Reason": "pending", "Retry-After": "1"})
        if mode in ("busy", "date", "invalid", "past", "cancel", "exhaust", "real", "mid"):
            stamps = self.server.stamps
            stamps.append((start, time.monotonic()))
            if mode == "real":
                self.path = "/" + key
                return downloads.Handler.do_GET(self)
            if mode == "exhaust" or (mode == "mid" and len(stamps) == 2) or (mode != "mid" and len(stamps) == 1):
                retry = {"busy": "5", "date": formatdate(time.time() + 3, usegmt=True),
                         "invalid": "not a date", "past": "Fri, 01 Jan 1999 00:00:00 GMT",
                         "cancel": "999999", "mid": "2"}.get(mode, "0")
                return self.send(429 if mode in ("busy", "date") else 503, b"", {"Retry-After": retry})
        if self.headers.get("If-Range") != (TAG if start else None):
            self.server.errors.append("missing or stale If-Range")
        if mode == "pause" and start:
            return self.send(503, b"")
        if mode in ("hold", "slow") and not start:
            time.sleep(.55 if mode == "hold" else .38)
        if mode == "stall" and start == MIB:
            time.sleep(1)
        if mode == "change" and start:
            return self.send(200, b"replaced")
        body = DATA[start:end]
        name = downloads.CLIENTS[key][1].format(VERSION)
        size = len(DATA)
        if mode == "bad-name":
            name = "another-file.exe"
        if mode == "oversize":
            size = 145 * MIB
        if mode == "corrupt" and end == size:
            body = body[:-1] + bytes([body[-1] ^ 1])
        headers = {
            "Content-Type": "application/octet-stream",
            "Content-Range": f"bytes {start}-{end - 1}/{size}",
            "Content-Disposition": f'attachment; filename="{name}"',
            "ETag": TAG,
            "X-OneVPN-Version": VERSION if mode != "wrong-version" else "9.9.9",
            "X-OneVPN-Cache": mode if mode in ("fallback", "cached") and not start else "verified",
        }
        if mode == "new-tag" and start:
            headers["ETag"] = '"' + "0" * 64 + '"'
        if mode == "bad-range":
            headers["Content-Range"] = f"bytes {start + 1}-{end}/{size}"
        self.send(206, body, headers, truncate=(mode == "pause" and not start),
                  stall=(mode == "stall" and not start))


def verify(browser, server, device="win", low_memory=False):
    server.device = device
    server.errors, server.ranges = [], []
    system, width = SYSTEMS[device]
    origin = "http://127.0.0.1:" + str(server.server_port)
    ctx = browser.new_context(viewport={"width": width, "height": 880},
                              user_agent=f"Mozilla/5.0 ({system}) Chrome/131.0 Safari/537.36",
                              color_scheme="dark" if device == "android" else "light",
                              accept_downloads=True)
    try:
        ctx.add_init_script("Object.defineProperty(navigator,'deviceMemory',{value:%s})" %
                            (2 if low_memory else 8))
        page = ctx.new_page()
        page.set_default_timeout(10000)
        page.on("pageerror", lambda e: server.errors.append(str(e)))
        saved = []
        page.on("download", lambda item: saved.append(item))
        page.goto(origin + PREFIX + "clash.yaml")
        article = page.locator(".panel:visible article:visible")
        assert article.locator(".official").is_hidden()
        article.locator(".alternative summary").click()
        assert article.locator(".official").is_visible()
        method = article.locator(".method")
        key = article.locator(".get").get_attribute("href")
        assert not server.ranges and not server.errors, server.errors
        if low_memory:
            assert method.is_hidden() and key in downloads.OFFICIAL.values()
            return
        assert method.is_visible(), page.evaluate("[isSecureContext, !!crypto.subtle, !!window.ReadableStream]")
        primary = method.inner_text() == "普通下载"
        assert primary == (device == "win")
        start = article.locator(".get") if primary else method
        status = page.locator("#file-status")
        close = page.locator("#cancel-file")
        url = page.url

        def complete(button, timeout=10000):
            n = len(saved)
            with page.expect_download(timeout=timeout) as event:
                button.click()
            item = event.value
            assert item.suggested_filename == downloads.CLIENTS[key][1].format(VERSION)
            assert item.path().read_bytes() == DATA
            item.delete()
            assert "100%" in status.inner_text() and len(saved) == n + 1
            assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
            assert page.url == url and not server.errors, server.errors

        server.mode = "slow"
        complete(start)
        assert all(row[2] == key for row in server.ranges)
        assert sum(b - a for a, b, _ in server.ranges) == len(DATA)
        assert len(server.ranges) >= 2
        consumed = len(server.ranges)
        complete(page.locator("#save-file"))
        assert len(server.ranges) == consumed
        saved.clear()
        close.click()
        if device == "android":
            server.mode, server.stamps = "cancel", []
            start.click()
            status.filter(has_text="等待重试").wait_for()
            article.locator(".arch").select_option("arm64")
            assert page.locator("#transfer").is_hidden() and len(server.stamps) == 1
            key = article.locator(".get").get_attribute("href")
            assert key.endswith("-arm64")
            server.mode = "ok"
            complete(start)
            return
        server.mode, server.stamps = "cancel", []
        start.click()
        status.filter(has_text="等待重试").wait_for()
        assert "60 秒" in page.locator("#file-stats").inner_text()
        close.click()
        assert page.locator("#transfer").is_hidden() and len(server.stamps) == 1 and not saved
        for mode, minimum in (("busy", 5), ("date", 2), ("past", .5), ("invalid", .5), ("mid", 2)):
            server.mode, server.stamps = mode, []
            complete(start, 18000)
            pairs = server.stamps
            index = 1 if mode == "mid" else 0
            assert pairs[index][0] == pairs[index + 1][0]
            assert pairs[index + 1][1] - pairs[index][1] >= minimum - .05, (mode, pairs)
            close.click()
        server.mode, server.stamps = "exhaust", []
        start.click()
        page.locator("#continue-file").wait_for()
        assert len(server.stamps) == 4 and page.locator("#save-file").is_hidden()
        server.mode = "ok"
        complete(page.locator("#continue-file"))
        close.click()
        # Real acquire + Handler across the full 30 s cold-cache cooldown, only the upstream is synthetic.
        server.mode, server.stamps = "real", []
        with tempfile.TemporaryDirectory() as folder, patch.object(downloads, "ROOT", Path(folder)), \
                patch.object(downloads, "QUOTA", Path(folder) / "quota"), \
                patch.object(downloads, "CHECKS", {}), patch.object(downloads, "VERIFIED", {}), \
                patch.object(downloads, "current", side_effect=[OSError(), (VERSION, TAG.strip('"'), len(DATA))]) as get, \
                patch.object(downloads, "fetch", side_effect=lambda _: io.BytesIO(DATA)):
            complete(start, 50000)
            assert get.call_count == 2 and [s for s, _ in server.stamps[:2]] == [0, 0]
            assert len(server.stamps) >= 4
            assert server.stamps[1][1] - server.stamps[0][1] >= 2.95
            assert server.stamps[2][1] - server.stamps[0][1] >= 29.95
            close.click()
        server.mode, server.stamps = "pending", []
        complete(start)
        assert len(server.stamps) == 5 and server.stamps[-1]-server.stamps[0] >= 3.95
        assert "已核实最新" in page.locator("#file-origin").inner_text()
        close.click()
        for mode, phrase in (("fallback", "回退"), ("cached", "未核实")):
            server.mode = mode
            complete(start)
            origin_label = page.locator("#file-origin").inner_text()
            assert phrase in origin_label and "已核实最新" not in origin_label and VERSION in origin_label
            close.click()
        for mode, phrase in (("disk", "磁盘"), ("quota-size", "配额"), ("local", "缓存异常"), ("rate", "限流")):
            server.mode, server.ranges = mode, []
            start.click()
            status.filter(has_text=phrase).wait_for()
            assert len(server.ranges) == 1 and page.locator("#continue-file").is_hidden()
            release = page.locator("#file-release:visible")
            assert release.get_attribute("href") == "https://github.com/GuyueHermit/OneClash/releases/latest"
            assert release.get_attribute("referrerpolicy") == "no-referrer"
            close.click()
        saved.clear()
        server.mode = "hold"
        start.click()
        close.click()
        page.wait_for_timeout(650)
        assert page.locator("#transfer").is_hidden() and not saved
        server.mode = "pause"
        server.ranges.clear()
        start.click()
        page.locator("#continue-file").wait_for()
        assert "中断" in status.inner_text() and not saved
        assert any(row[0] == 65536 for row in server.ranges), server.ranges
        server.mode = "ok"
        complete(page.locator("#continue-file"))
        assert sum(start == 0 for start, _, _ in server.ranges) == 1
        close.click()
        # The first response stays open after 64 KiB. A second worker
        # finishes its own ranges and takes only the unread tail.
        server.mode = "stall"
        server.ranges.clear()
        complete(start)
        assert (65536, MIB, key) in server.ranges, server.ranges
        close.click()
        for mode in ("bad-name", "bad-range", "change", "new-tag", "wrong-version", "corrupt", "oversize"):
            server.mode = mode
            start.click()
            status.filter(has_text="普通下载" if mode == "oversize" else "校验失败").wait_for()
            if mode == "oversize":
                assert page.locator("#file-direct:visible").get_attribute("href") == key
            assert page.locator("#save-file").is_hidden() and len(saved) == 2, mode
            assert page.locator("#continue-file").is_hidden() and not server.errors, server.errors
            close.click()
    finally:
        ctx.close()


if __name__ == "__main__":
    with ThreadingHTTPServer(("127.0.0.1", 0), Fixture) as http, sync_playwright() as pw:
        threading.Thread(target=http.serve_forever, daemon=True).start()
        try:
            for engine in sys.argv[1:] or ["chromium"]:
                browser = getattr(pw, engine).launch()
                try:
                    verify(browser, http)
                    verify(browser, http, "android")
                    verify(browser, http, low_memory=True)
                    print("PASS", engine, "file, retry, resume, cancel, integrity, Android, low-memory fallback")
                finally:
                    browser.close()
        finally:
            http.shutdown()
