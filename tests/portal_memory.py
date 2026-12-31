"""Optional browser-process memory observations for synthetic OneClash transfers.

Install psutil in the isolated Playwright environment to record summed browser
process RSS. Shared pages can count more than once. No binary leaves loopback.
"""
import hashlib
import json
import sys
import threading
from contextlib import contextmanager
from http.server import ThreadingHTTPServer

import psutil

import portal_transfer as pt


@contextmanager
def memory(samples):
    root = psutil.Process()
    stop = threading.Event()

    def rss():
        total = 0
        for process in root.children(recursive=True):
            try:
                total += process.memory_info().rss
            except psutil.Error:
                pass
        return round(total / pt.MIB, 1)

    def poll():
        while not stop.wait(.08):
            samples["peak"] = max(samples["peak"], rss())

    samples["peak"] = samples["initial"] = rss()
    thread = threading.Thread(target=poll)
    thread.start()
    try:
        yield rss
    finally:
        stop.set()
        thread.join(4)
        samples["after"] = rss()
        # A short-lived allocation can land between polls. Include every
        # explicit reading, including the one taken after the sampler stops.
        samples["peak"] = max(samples.get(k, 0) for k in ("peak", "initial", "cancel", "saved", "after"))


def scenario(browser, http, size):
    http.device, http.errors, http.ranges = "win", [], []
    http.mode = "ok"
    pt.DATA = b"MZ" + b"d" * (size-2)
    sha = hashlib.sha256(pt.DATA).hexdigest()
    pt.TAG = '"' + sha + '"'
    ctx = browser.new_context(viewport={"width": 1024, "height": 900},
        user_agent="Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0 Safari/537.36",
        accept_downloads=True)
    try:
        ctx.add_init_script("""Object.defineProperty(navigator, 'deviceMemory', {value:8});
        window.live = new Set();
        const create=URL.createObjectURL.bind(URL), revoke=URL.revokeObjectURL.bind(URL);
        URL.createObjectURL = b => {const u=create(b); live.add(u); return u;};
        URL.revokeObjectURL = u => {live.delete(u); revoke(u);};
        const schedule = window.setTimeout.bind(window);
        window.setTimeout = (fn,ms,...args) => schedule(fn,window.shortExpiry && ms===120000?1500:ms,...args);
        const digest=crypto.subtle.digest.bind(crypto.subtle);
        crypto.subtle.digest = (...args) => {
            if (window.failDigest) throw new RangeError('test');
            return digest(...args);
        };
        const array=window.Uint8Array;
        window.Uint8Array = new Proxy(array, {construct:(obj,args)=>{
            if(window.failAlloc && args[0]>1000000) throw new RangeError('test');
            return new obj(...args);
        }});
        """)
        page = ctx.new_page()
        page.set_default_timeout(20000)
        page.on("pageerror", lambda exc: http.errors.append(str(exc)))
        saved = []
        page.on("download", saved.append)
        page.goto("http://127.0.0.1:" + str(http.server_port) + pt.PREFIX + "clash.yaml")
        start = page.locator("#win article:visible a.get")
        key = start.get_attribute("href")
        cancel = page.locator("#cancel-file")
        direct = page.locator("#file-direct:visible")
        samples = dict(browser=browser.browser_type.name, bytes=size)
        with memory(samples) as rss:
            if size > 144*pt.MIB:
                start.click()
                assert direct.get_attribute("href") == key and not saved
                cancel.click()
                assert not page.evaluate("live.size")
            else:
                if size == 32 * pt.MIB:
                    for flag in ("failAlloc", "failDigest"):
                        page.evaluate("key=>window[key]=true", flag)
                        start.click()
                        assert direct.get_attribute("href") == key and not saved, flag
                        cancel.click()
                        page.evaluate("key=>window[key]=false", flag)
                http.mode = "stall"
                start.click()
                page.locator("#file-origin").filter(has_text="v"+pt.VERSION).wait_for()
                if size > 140 * pt.MIB:
                    page.evaluate("window.dispatchEvent(new Event('pagehide'))")
                else:
                    cancel.click()
                page.wait_for_timeout(300)
                assert not saved and not page.evaluate("live.size") and cancel.is_hidden()
                samples["cancel"] = rss()
                http.mode = "ok"
                page.evaluate("window.shortExpiry=false")
                for button in (start, page.locator("#save-file")):
                    with page.expect_download(timeout=60000) as event:
                        button.click()
                    download = event.value
                    checksum = hashlib.sha256()
                    with download.path().open("rb") as stream:
                        for chunk in iter(lambda: stream.read(pt.MIB), b""):
                            checksum.update(chunk)
                    assert checksum.hexdigest() == sha and page.evaluate("live.size") == 1
                    download.delete()
                assert len(saved) == 2
                samples["saved"] = rss()
                cancel.click()
                assert not page.evaluate("live.size")
                if size == 32*pt.MIB:
                    page.evaluate("window.shortExpiry=true")
                    with page.expect_download(timeout=30000) as event:
                        start.click()
                    event.value.delete()
                    cancel.wait_for(state="hidden")
                    assert not page.evaluate("live.size")
                page.wait_for_timeout(500)
            assert not http.errors, http.errors[:3]
        print(json.dumps(samples), flush=True)
    finally:
        ctx.close()


if __name__ == "__main__":
    with ThreadingHTTPServer(("127.0.0.1", 0), pt.Fixture) as server, pt.sync_playwright() as pw:
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            for engine in sys.argv[1:] or ["chromium", "firefox", "webkit"]:
                client = getattr(pw, engine).launch()
                try:
                    for size in (32*pt.MIB, 90*pt.MIB, 144*pt.MIB-8192, 145*pt.MIB):
                        scenario(client, server, size)
                finally:
                    client.close()
        finally:
            server.shutdown()
