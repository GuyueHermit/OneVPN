"""Private workload for longbench. Only the isolated veth pair may run this process."""
from concurrent.futures import ThreadPoolExecutor
import contextlib
import json
import os
from pathlib import Path
import re
import socket
import statistics
import subprocess as sp
import sys
import threading
import time

from bench import BLOCK, DST, IP, PORT, SERVER, clock, pctl
from matrix import WARM, STEADY


def metrics(samples):
    return dict(n=len(samples), p50=pctl(samples, .5), p95=pctl(samples, .95),
                p99=pctl(samples, .99), maximum=max(samples, default=None))


def receive(conn):
    buf = bytearray(len(BLOCK))
    bins = [0]*(WARM+STEADY)
    n = conn.recv_into(buf)
    if not n:
        raise EOFError("no first byte")
    start = clock()
    bins[0] = n
    while True:
        n = conn.recv_into(buf)
        elapsed = clock()-start
        if not n:
            raise EOFError("early end of stream")
        if elapsed >= len(bins):
            break
        bins[int(elapsed)] += n
    return dict(start=start, end=start+elapsed, seconds=elapsed, bins=bins)


def send(conn):
    with contextlib.suppress(OSError):
        while True:
            conn.sendall(BLOCK)


def serve(conn):
    with conn, contextlib.suppress(OSError, EOFError):
        conn.settimeout(10)
        command = conn.recv(1)
        if command == b"D":
            send(conn)
        elif command == b"U":
            # Sender and receiver are in the same VM with a shared monotonic clock.
            result = receive(conn)
            Path("upload.tmp").write_text(json.dumps(result))
            os.replace("upload.tmp", "upload.done")
        elif command == b"E":
            while data := conn.recv(32):
                conn.sendall(data)


def origin():
    with socket.create_server(("0.0.0.0", PORT), backlog=64) as s:
        while True:
            threading.Thread(target=serve, args=(s.accept()[0],), daemon=True).start()


@contextlib.contextmanager
def connect(port):
    with socket.create_connection((IP, port) if port else (SERVER, PORT), timeout=12) as tcp:
        tcp.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        if port:
            target = f"{DST}:{PORT}"
            tcp.sendall(f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n".encode())
            reply = b""
            while b"\r\n\r\n" not in reply:
                chunk = tcp.recv(4096)
                if not chunk or len(reply) > 8192:
                    raise ValueError("CONNECT failed")
                reply += chunk
            if b" 200 " not in reply:
                raise ValueError("CONNECT rejected")
        yield tcp


def stream(kind, port):
    with connect(port) as tcp:
        tcp.sendall(kind.upper().encode())
        if kind == "d":
            return receive(tcp)
        sender = threading.Thread(target=send, args=(tcp,), daemon=True)
        sender.start()
        deadline = clock()+WARM+STEADY+15
        try:
            while not Path("upload.done").exists():
                if clock() > deadline or not sender.is_alive():
                    # The peer publishes the result before closing its end.
                    if not Path("upload.done").exists():
                        raise TimeoutError("upload did not complete")
                    break
                time.sleep(.005)
            return json.loads(Path("upload.done").read_text())
        finally:
            with contextlib.suppress(OSError):
                tcp.shutdown(socket.SHUT_RDWR)
            sender.join(1)


def icmp(proc, out):
    for line in proc.stdout:
        hit = re.search(r"time[=<]([\d.]+)", line)
        if hit:
            ms = float(hit[1])
            out.append((clock()-ms/1000, ms))


def requests(port, out):
    # Start on a separate application stream after the measured flow opens.
    time.sleep(1.5)
    try:
        with connect(port) as tcp:
            tcp.sendall(b"E")
            while True:
                t = clock()
                tcp.sendall(b"?")
                if tcp.recv(1) != b"?":
                    return
                out.append((t, round((clock()-t)*1000, 3)))
                time.sleep(.06)
    except OSError:
        pass


def recovery(samples, idle, since):
    deadline = since+5
    while clock() < deadline:
        recent = [(t, v) for t, v in samples[-8:] if t >= since]
        if len(recent) >= 3 and max(v for _, v in recent[-3:]) <= idle*1.1+2:
            return round(clock()-since, 4)
        time.sleep(.01)
    return None


def aggregate(streams):
    series = [round(sum(row)*8e-6, 5) for row in zip(*(s["bins"] for s in streams))]
    times = [s["seconds"] for s in streams]
    return dict(series=series, warm_mbps=statistics.mean(series[:WARM]),
                full_mbps=statistics.mean(series), mbps=statistics.mean(series[WARM:]),
                durations=times, tail_mbps=statistics.mean(series[-10:]),
                spread=max(s["start"] for s in streams)-min(s["start"] for s in streams))


def measure(job, idle):
    echo, ping = [], []
    mixed = 0 if job["proto"] in ("direct", "native") else 30001
    if job["mode"] == "udp":
        from udp_load import transmit
        return transmit(job, mixed)
    proc = sp.Popen(["ping", "-n", "-i", "0.08", SERVER], stdout=sp.PIPE, text=True)
    threading.Thread(target=icmp, args=(proc, ping), daemon=True).start()
    threading.Thread(target=requests, args=(mixed, echo), daemon=True).start()
    result = []
    mode = job["mode"]
    last = None
    try:
        for kinds in (["du"] if mode == "bi" else list(mode[:2])):
            start = clock()
            with ThreadPoolExecutor(max_workers=18) as pool:
                tasks = {k: [pool.submit(stream, k, mixed+i if job["split"] else mixed)
                             for i in range(job["flows"])] for k in kinds}
                flows = {k: [t.result() for t in group] for k, group in tasks.items()}
            group = [s for streams in flows.values() for s in streams]
            first = min(s["start"] for s in group)
            end = max(s["end"] for s in group)
            phase = dict(start=start, first=first, end=end, gap=start-last if last else None,
                         flows={k: aggregate(streams) for k, streams in flows.items()})
            last = end
            result.append(phase)
            if len(mode) == 3 and len(result) == 1:
                if mode[2] == "r":
                    phase["recovered"] = recovery(ping, idle, end)
                else:
                    time.sleep(int(mode[2]))
            else:
                phase["recovered"] = recovery(ping, idle, end)
        for phase in result:
            begin, end = phase["first"]+WARM, phase["end"]
            for key, samples in (("ping", ping), ("echo", echo)):
                phase[key] = metrics([v for t, v in samples if begin <= t < end])
            phase["queue_p95"] = phase["ping"]["p95"]-idle if phase["ping"]["n"] else None
            if phase["gap"] is not None:
                phase["gap_rtt"] = metrics([v for t, v in ping if begin-WARM-.5 <= t < begin-WARM+.5])
        return dict(phases=result)
    finally:
        proc.terminate()
        proc.wait(3)


if __name__ == "__main__":
    assert {n for _, n in socket.if_nameindex()} in ({"lo", "ov-a"}, {"lo", "ov-b"})
    if sys.argv[1] == "origin":
        origin()
    else:
        print(json.dumps(measure(json.loads(sys.argv[1]), float(sys.argv[2]))))
