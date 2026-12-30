"""Three bounded, offline cold fills through Caddy. Called only by portal_vm's guarded QEMU fixture."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
import http.client
import time

import downloads as d


DELAYS = dict(zip(d.OFFICIAL.values(), (95, 105, 175)))


def payload(responses, version):
    urls = {d.asset_url(k, version): (k, delay) for k, delay in DELAYS.items()}
    return """import io, runpy, urllib.request, time
responses, urls = %r, %r
class Body(io.BytesIO):
    def read(self, size=-1):
        if self.tell() == 0:
            time.sleep(self.delay)
        return super().read(size)

class Fake:
    def open(self, request, timeout):
        assert set(dict(request.header_items())) == {'User-agent'}
        url = request.full_url
        if url not in urls:
            return io.BytesIO(responses[url])
        key, delay = urls[url]
        with open('/var/cache/onevpn-download/lab-hits', 'a') as f:
            print(key, file=f)
        body = Body(responses[url])
        body.delay = delay
        return body

urllib.request.build_opener = lambda *args: Fake()
runpy.run_path('/opt/onevpn/downloads.py', run_name='__main__')
""" % (responses, urls)


def check(cfg, tokens, data):
    def get(key, i, probe=True):
        headers = {"Range": "bytes=0-99", "X-OneVPN-Prepare": "1"} if probe else {}
        with closing(http.client.HTTPSConnection(cfg["host"], cfg["ports"]["web"], timeout=6)) as c:
            c.request("GET", f"/s/{tokens[i]}/{key}", headers=headers)
            with c.getresponse() as r:
                return r.status, r.headers, r.read()

    def observe(key, i):
        start = time.monotonic()
        polls = 0
        while True:
            code, headers, body = get(key, i)
            elapsed = time.monotonic()-start
            if code == 206:
                assert body == data(key)[:100] and headers["X-OneVPN-Cache"] == "verified"
                assert DELAYS[key] <= elapsed <= DELAYS[key]+15
                print("PASS", DELAYS[key], "s", i, "polls", polls, "elapsed", round(elapsed, 2), flush=True)
                return
            assert code == 503 and headers["X-OneVPN-Reason"] == "pending"
            assert headers["Retry-After"] == "3" and elapsed <= DELAYS[key]+10
            polls += 1
            if i and polls == 3:
                return  # User closed this page. The other subscriber can still complete.
            time.sleep(3)

    keys = list(DELAYS)
    with ThreadPoolExecutor(4) as pool:
        first = [pool.submit(observe, k, i) for k in keys[:2] for i in (0, 1)]
        time.sleep(2)
        for _ in range(3):
            code, headers, _ = get(keys[-1], 1)
            assert code == 503 and headers["X-OneVPN-Reason"] == "busy"
            assert get("speed", 1, False)[0] == 200
        for task in first:
            task.result()
        for task in [pool.submit(observe, keys[-1], i) for i in (0, 1)]:
            task.result()
    for key in keys:
        assert get(key, 1, False)[2] == data(key)
        assert get(key, 1)[0] == 206
    assert sorted((d.directory() / "lab-hits").read_text().splitlines()) == sorted(keys)
    assert not list(d.directory().glob("*.part"))
    print("PASS 3 cold fills, 6 clients, 3 cancelled, 3 upstream pulls, no abandoned temporary file")
