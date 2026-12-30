"""Optional ~7 minute wall-clock check, with real browser timers, HTTP and shared cache.

Two tabs in each browser request the same build. A single upstream reads a
synthetic object gradually over 95/105/175 seconds. Half the tabs cancel.
For the installed systemd socket and TLS layer, run portal_vm.py --slow.
"""
from contextlib import ExitStack
import io
import math
from pathlib import Path
import sys
import tempfile
import threading
import time
from unittest.mock import patch

import portal_transfer as pt
from portal_transfer import downloads as d


class Loopback(pt.ThreadingHTTPServer):
    request_queue_size = 64

    def handle_error(self, request, client_address):
        self.errors.append(type(sys.exc_info()[1]).__name__)


def observe(server, browsers, seconds):
    server.device, server.mode = "win", "real"
    server.ranges, server.stamps, server.errors = [], [], []
    origin = "http://127.0.0.1:" + str(server.server_port)
    started = []
    chunks = math.ceil(len(pt.DATA) / d.BLOCK)

    class Body(io.BytesIO):
        def read(self, count):
            if self.tell() < len(pt.DATA):
                target = started[0] + seconds * (self.tell() // d.BLOCK + 1) / chunks
                time.sleep(max(0, target - time.monotonic()))
            return super().read(count)

    def fetch(_url):
        started.append(time.monotonic())
        return Body(pt.DATA)

    assert not d.PREPARING
    info = (pt.VERSION, pt.TAG.strip('"'), len(pt.DATA))
    with ExitStack() as stack:
        root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        for name, value in dict(ROOT=root, QUOTA=root/"quota", USAGE={}, CHECKS={}, VERIFIED={},
                                RELEASE_INFO={}).items():
            stack.enter_context(patch.object(d, name, value))
        stack.enter_context(patch.object(d, "current", return_value=info))
        stack.enter_context(patch.object(d, "fetch", side_effect=fetch))
        active, cancelled, times = [], [], {}
        for browser in browsers:
            for group in (active, cancelled):
                context = browser.new_context(accept_downloads=True, viewport={"width": 1024, "height": 900},
                    user_agent="Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0 Safari/537.36")
                stack.callback(context.close)
                context.add_init_script("Object.defineProperty(navigator,'deviceMemory',{value:8})")
                page = context.new_page()
                page.set_default_timeout(10000)
                page.on("pageerror", lambda e: server.errors.append(type(e).__name__))
                files = []
                page.on("download", files.append)
                if group is active:
                    page.on("download", lambda item, name=browser.browser_type.name:
                            times.setdefault(name, round(time.monotonic() - started[0], 2)))
                page.goto(origin + pt.PREFIX + "clash.yaml")
                group.append((browser.browser_type.name, page, files))

        def start(page):
            page.locator("#win article:visible a.get").click()
            page.locator("#file-status").filter(has_text="服务器正在获取").wait_for()
            assert page.locator("#file-release:visible").count() == 1

        def consume(page, files):
            assert len(files) == 1
            item = files[0]
            key = page.locator("#win article:visible a.get").get_attribute("href")
            assert item.suggested_filename == d.CLIENTS[key][1].format(pt.VERSION)
            assert item.path().read_bytes() == pt.DATA
            item.delete()
            page.locator("#file-status").filter(has_text="100%").wait_for()
            assert "已核实最新" in page.locator("#file-origin").inner_text()
            page.locator("#cancel-file").click()

        try:
            for _, page, _ in active + cancelled:
                start(page)
            assert len(started) == len(d.PREPARING) == 1
            active[0][1].wait_for_timeout(3600)
            for _, page, files in cancelled:
                page.bring_to_front()
                page.locator("#cancel-file").click()
                assert not files and page.locator("#transfer").is_hidden()

            deadline = started[0] + seconds + 30
            while not all(files for _, _, files in active):
                assert time.monotonic() < deadline, ("browser timeout", seconds, server.errors[:1])
                active[0][1].wait_for_timeout(100)
            elapsed = time.monotonic() - started[0]
            assert elapsed >= seconds and not d.PREPARING
            assert len(times) == len(active) and min(times.values()) >= seconds
            for engine, page, files in active:
                consume(page, files)
                assert not server.errors, (engine, server.errors[:1])
            for engine, page, files in cancelled:
                assert not files and page.locator("#transfer").is_hidden()
                # Restore the previously cancelled tab. The complete object
                # must still be usable without a second upstream request.
                with page.expect_download(timeout=15000):
                    page.locator("#win article:visible a.get").click()
                consume(page, files)
            assert len(started) == 1 and not list(root.glob("*.part")) and not server.errors
            print(f"PASS {seconds}s shared by {len(active)*2} tabs, downloads (seconds) {times},"
                  f" {len(cancelled)} cancellations and cache reuses, 1 upstream fetch", flush=True)
        finally:
            # Do not remove the scratch directory while the worker is writing.
            deadline = time.monotonic() + seconds + 30
            while d.PREPARING and time.monotonic() < deadline:
                time.sleep(.05)
            assert not d.PREPARING


if __name__ == "__main__":
    with Loopback(("127.0.0.1", 0), pt.Fixture) as http, pt.sync_playwright() as pw, ExitStack() as stack:
        threading.Thread(target=http.serve_forever, daemon=True).start()
        stack.callback(http.shutdown)
        clients = []
        for engine in dict.fromkeys(sys.argv[1:] or ("chromium", "firefox", "webkit")):
            if engine not in ("chromium", "firefox", "webkit"):
                raise SystemExit("expected a Playwright browser name")
            client = getattr(pw, engine).launch()
            stack.callback(client.close)
            clients.append(client)
        for delay in (95, 105, 175):
            observe(http, clients, delay)
