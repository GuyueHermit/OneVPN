"""O03. Full 1 GiB cache under systemd. Invoked inside portal_vm's guest guard only."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, closing
import hashlib
import http.client
import json
import os
import shutil
import subprocess
import time

import downloads as d
import services as svc


KEYS = [key for key in d.CLIENTS if d.CLIENTS[key][2] == b"MZ"]
CHARGE = 128 << 20
SIZE = CHARGE - d.HEADER


def digest(key, size=SIZE):
    block = (b"MZ" + key.encode()).ljust(256, b".")*1024
    h = hashlib.sha256()
    while size > 0:
        h.update(block[:size])
        size -= len(block)
    return h.hexdigest()


def payload():
    from portal_vm import fixture_version
    assert len(KEYS) >= 10 and d.limit() == 8*CHARGE
    assert shutil.disk_usage("/var/cache").free > 2*d.BUDGET
    metadata, blobs = {}, {}
    for key in KEYS:
        repo, fmt, _ = d.CLIENTS[key]
        version = fixture_version(repo)
        url = f"https://api.github.com/repos/{repo}/releases/latest"
        doc = metadata.setdefault(url, dict(tag_name="v"+version, draft=False, prerelease=False, assets=[]))
        doc["assets"].append(dict(state="uploaded", name=fmt.format(version), size=SIZE,
                                  digest="sha256:"+digest(key)))
        blobs[d.asset_url(key, version)] = key
    # Generate bytes in small blocks. No installer or account data in the fixture.
    return """import io, runpy, urllib.request
responses, blobs, size = %r, %r, %d
class Stream:
    def __init__(self, key):
        self.block = (b'MZ' + key.encode()).ljust(256, b'.')*1024
        self.remaining = size
    def __enter__(self): return self
    def __exit__(self, *args): pass
    def read(self, count):
        n = min(count, self.remaining, len(self.block))
        self.remaining -= n
        return self.block[:n]
class Fake:
    def open(self, request, timeout):
        assert set(dict(request.header_items())) == {'User-agent'}
        url = request.full_url
        return io.BytesIO(responses[url]) if url in responses else Stream(blobs[url])
urllib.request.build_opener = lambda *args: Fake()
runpy.run_path('/opt/onevpn/downloads.py', run_name='__main__')
""" % ({k: json.dumps(v).encode() for k, v in metadata.items()}, blobs, SIZE)


def snapshot(expected):
    root = d.directory()
    view = d.inventory(root, external=True)
    sizes = [p.stat().st_size for p in root.glob("*.pkg")]
    assert view["used"] == sum(sizes) == expected*CHARGE
    assert len(sizes) == expected and not list(root.glob("*.part"))
    return view


def check(cfg, tokens, ctl):
    def cli(*args, busy=False):
        proc = subprocess.run([svc.CLI, "cache", *args], capture_output=True, text=True, timeout=20)
        assert bool(proc.returncode) == busy
        return proc.stdout + proc.stderr

    def connect(i, length, stack, code=206):
        client = stack.enter_context(closing(http.client.HTTPSConnection(cfg["host"], cfg["ports"]["web"], timeout=40)))
        token = tokens[i % len(tokens)]
        client.request("GET", f"/s/{token}/{KEYS[i]}", headers={"Range": f"bytes=0-{length-1}"})
        reply = stack.enter_context(client.getresponse())
        assert reply.status == code, (i, code, reply.status)
        if code == 206:
            assert int(reply.getheader("Content-Length")) == length
            assert reply.getheader("Content-Range") == f"bytes 0-{length-1}/{SIZE}"
        return reply

    def consume(i, reply, length):
        h, count = hashlib.sha256(), 0
        while True:
            block = reply.read(256 << 10)
            if not block:
                break
            h.update(block)
            count += len(block)
        assert count == length and h.hexdigest() == digest(KEYS[i], length)

    def get(i, length=65536):
        with ExitStack() as stack:
            consume(i, connect(i, length, stack), length)

    with ThreadPoolExecutor(4) as pool:
        list(pool.map(get, (0, 0, 1, 2)))
    def wait_stats(expected, predicate):
        deadline = time.monotonic()+5
        while True:
            state = snapshot(expected)
            if predicate(state):
                return state
            assert time.monotonic() < deadline, state["totals"]
            time.sleep(.05)

    wait_stats(3, lambda s: s["usage"].get(KEYS[0], {}).get("hits") == 1)
    for i in range(3, 8):
        get(i)
    full = wait_stats(8, lambda s: s["totals"].get("complete") == 9)
    print("PASS concurrent architectures, single-flight and exact", full["used"], "byte budget", flush=True)
    ctl("stop", svc.DOWNLOAD_SERVICE)
    # A pre-quota cache may already be too large. Trigger a warm hit only.
    legacy = d.directory() / (KEYS[9] + ".pkg")
    body = b"MZlegacy"
    info = ("2.0.0", hashlib.sha256(body).hexdigest(), len(body))
    with legacy.open("xb") as f:
        f.write(json.dumps(info).encode().ljust(d.HEADER) + body)
    legacy.chmod(0o644)
    os.utime(legacy, (1, 1))
    assert d.inventory(d.directory(), external=True)["used"] > d.limit()
    get(0)
    assert not legacy.exists() and snapshot(8)["used"] == d.limit()
    print("PASS over-budget legacy cache trimmed on first warm request", flush=True)
    names = lambda: {f["key"] for f in snapshot(8)["files"]}
    expected = set(KEYS[:8]) - {min(KEYS[1:8], key=lambda k: full["usage"][k]["used"])}
    get(8, SIZE)
    assert names() == expected | {KEYS[8]}
    print("PASS restart, LRU and HTTPS digest for", SIZE, "bytes", flush=True)
    held = sorted(KEYS.index(k) for k in names())[:6]
    length = 32 << 20
    with ExitStack() as stack:
        # Each paused response backs up through Caddy to one download-service slot.
        replies = [connect(i, length, stack) for i in held]
        for _ in range(12):
            busy = connect(9, 100, stack, code=503)
            assert busy.getheader("Retry-After") == "5" and busy.getheader("X-OneVPN-Reason") == "busy"
            assert not busy.read()
        status = cli("clean", busy=True)
        assert "忙" in status or "正在" in status
        assert snapshot(8)["busy"]
        plan = cli("clean", "--plan")
        assert "拟清理" not in plan and "暂不可清" in plan and "预览可释放 0 字节" in plan
        with ThreadPoolExecutor(6) as pool:
            list(pool.map(lambda pair: consume(*pair, length), zip(held, replies)))
    deadline = time.monotonic()+10
    while snapshot(8)["busy"] and time.monotonic() < deadline:
        time.sleep(.05)
    assert not snapshot(8)["busy"]
    print("PASS six slow readers, retry after 5 s, cleanup refused and 192 MiB verified", flush=True)
    initial = d.QUOTA.stat().st_mtime_ns if d.QUOTA.exists() else None
    assert str(6*CHARGE) in cli("quota", "256", "--plan")
    assert d.limit() == d.BUDGET and initial == (d.QUOTA.stat().st_mtime_ns if d.QUOTA.exists() else None)
    before = wait_stats(8, lambda s: s["totals"].get("complete") == 17)
    assert str(6*CHARGE) in cli("quota", "256")
    assert d.limit() == 2*CHARGE
    assert [f["key"] for f in snapshot(2)["files"]] == [f["key"] for f in before["files"][-2:]]
    cli("quota", "64")
    with ExitStack() as stack:
        too_big = connect(9, 100, stack, code=503)
        assert "配额不足" in too_big.read().decode()
    assert too_big.getheader("X-OneVPN-Reason") == "oversize" and not too_big.getheader("Retry-After")
    wait_stats(0, lambda s: s["usage"].get(KEYS[9], {}).get("reason") == "quota")
    assert "已清理 0 字节" in cli("clean")
    cli("quota", "1024")
    assert d.limit() == d.BUDGET
    print("PASS quota reduction preview, successful eviction, sub-package quota and reset")
