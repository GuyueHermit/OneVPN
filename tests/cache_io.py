"""Linux loopback benchmark. Run with the old or new downloads.py on PYTHONPATH."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
import hashlib
import http.client
from http.server import ThreadingHTTPServer
import json
import math
import os
from pathlib import Path
import tempfile
import threading
import time
from unittest.mock import patch

import downloads as d


def io():
    return {k.rstrip(":"): int(v) for k, v in (line.split() for line in Path("/proc/self/io").read_text().splitlines())}


def observe(root, delay_ms):
    data = b"MZ" + b"a" * ((16 << 20)-2)
    info = ("1.2.9", hashlib.sha256(data).hexdigest(), len(data))
    file = root / "windows.pkg"
    with file.open("xb") as stream:
        stream.write(json.dumps(info).encode().ljust(d.HEADER)+data)
        stream.flush()
        os.fsync(stream.fileno())
        os.posix_fadvise(stream.fileno(), 0, 0, os.POSIX_FADV_DONTNEED)
    d.ROOT, d.QUOTA = root, root / "quota"
    d.PERSIST = True
    for mem in (d.USAGE, d.CHECKS, d.VERIFIED, getattr(d, "TOTALS", {})):
        mem.clear()
    d.BATCH = False
    d.start_cache()
    d.BATCH = True
    stop = threading.Event()
    waits = []
    counts = dict(fsync=0, replace=0)

    def latency(func):
        def wrapped(*args):
            counts[func.__name__] += 1
            if delay_ms:
                time.sleep(delay_ms/1000)
            return func(*args)
        return wrapped

    def observe_lock():
        while not stop.wait(.001):
            start = time.monotonic()
            with d.SPACE_LOCK:
                waits.append((time.monotonic()-start)*1000)

    lock_observer = threading.Thread(target=observe_lock)
    lock_observer.start()
    def p95(samples):
        return round(sorted(samples)[math.ceil(len(samples)*.95)-1], 3) if samples else None

    with ThreadingHTTPServer(("127.0.0.1", 0), d.Handler) as server, patch.object(
            d, "current", return_value=info), patch.object(d.os, "fsync", latency(os.fsync)), patch.object(
                d.os, "replace", latency(os.replace)):
        threading.Thread(target=server.serve_forever, daemon=True).start()
        def request(i):
            begin = time.monotonic()
            start = i * d.BLOCK
            headers = {"Range": f"bytes={start}-{start+d.BLOCK-1}"} if i >= 0 else {}
            with closing(http.client.HTTPConnection(*server.server_address, timeout=30)) as conn:
                conn.request("GET", "/windows", headers=headers)
                with conn.getresponse() as response:
                    assert response.status == (206 if headers else 200)
                    first = response.read(1)
                    ms = (time.monotonic()-begin)*1000
                    body = first + response.read()
                    assert body == (data[start:start+d.BLOCK] if headers else data)
                    return ms

        try:
            for name, batch, workers in (("restart", [-1], 1), ("warm", [-1]*10, 1),
                                         ("segments", range(64), 6)):
                waits.clear()
                start = io()
                counts.update(fsync=0, replace=0)
                with ThreadPoolExecutor(workers) as pool:
                    elapsed = list(pool.map(request, batch))
                for _ in range(500):
                    if not hasattr(d, "WRITE_LOCK") or (not d.DEFERRED and not d.WRITE_LOCK.locked()):
                        break
                    time.sleep(.01)
                finish = io()
                print(json.dumps(dict(stage=name, delay_ms=delay_ms, n=len(batch), first_ms=p95(elapsed),
                                      lock_ms=p95(waits), max_lock_ms=round(max(waits or [0]), 3), **counts,
                                      **{k: finish[k]-start[k] for k in ("read_bytes", "write_bytes", "rchar")})),
                      flush=True)
        finally:
            stop.set()
            lock_observer.join()
            server.shutdown()


if __name__ == "__main__":
    for delay in (0, 12):
        with tempfile.TemporaryDirectory() as tmp:
            observe(Path(tmp), delay)
