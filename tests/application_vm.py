"""T04. Real application recovery, only in a disposable, isolated onevpn-lab guest.

The optional WebSocket client/server uses wsproto 1.2.0 and h11 0.16.0.
No playback, public servers, time acceleration or replay of writes.
"""
import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import contextlib
import hashlib
import http.client as http
import json
import os
from pathlib import Path
import socket
import sys
import tempfile
import threading
import time

from wsproto import ConnectionType, WSConnection
from wsproto.events import AcceptConnection, Request, TextMessage, CloseConnection
from wsproto.utilities import RemoteProtocolError

import experiment as ex
import experiment_lab as lab

KINDS = ("file", "poll", "socket", "audio", "commit")
FAULTS = ("disconnect", "all", "probe")
BLOCK = 32768
PAYLOAD = bytes(range(256)) * 8192
TAG = '"' + hashlib.sha256(PAYLOAD).hexdigest() + '"'
FRAME = bytes(4000)   # 250 ms of silence at 8 kHz, mono signed 16-bit PCM.
NETWORK = (OSError, http.HTTPException, RemoteProtocolError)
clock = time.monotonic


class State:
    def __init__(self):
        self.ready = {k: threading.Event() for k in KINDS}
        self.release = threading.Event()
        self.writes = []
        self.errors = []
        self.stamp = None

    def hold(self, kind):
        self.ready[kind].set()
        if not self.release.wait(35):
            raise TimeoutError


class Application(lab.Origin):
    """Each proxy has its own origin listener but the same file, events and ledger."""
    def reply(self, status, data, headers=None):
        self.send_response(status)
        self.send_header("X-Route", self.server.route)
        self.send_header("Content-Length", str(len(data)))
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path.endswith("/generate_204"):
            return super().do_GET()
        if self.path in ("/id", "/new"):
            return self.reply(204, b"")
        state = self.server.state
        if self.path == "/socket":
            return self.upgrade(state)
        if self.path == "/ledger":
            return self.reply(200, str(len(state.writes)).encode())
        if self.path == "/poll":
            state.hold("poll")
            time.sleep(.25)
            return self.reply(200, b"changed")
        if self.path == "/file":
            value = self.headers.get("Range")
            start = int(value[6:-1]) if value else 0
            assert 0 <= start < len(PAYLOAD)
            self.send_response(206 if start else 200)
            self.send_header("X-Route", self.server.route)
            self.send_header("Accept-Ranges", "bytes")
            self.send_header("ETag", TAG)
            self.send_header("Content-Length", str(len(PAYLOAD)-start))
            if start:
                assert self.headers["If-Range"] == TAG
                self.send_header("Content-Range", f"bytes {start}-{len(PAYLOAD)-1}/{len(PAYLOAD)}")
            self.end_headers()
            if not start:
                self.wfile.write(PAYLOAD[:BLOCK])
                start = BLOCK
                state.hold("file")
            for pos in range(start, len(PAYLOAD), BLOCK):
                self.wfile.write(PAYLOAD[pos:pos+BLOCK])
                time.sleep(.015)
            return
        if self.path == "/audio":
            self.send_response(200)
            self.send_header("X-Route", self.server.route)
            self.send_header("Content-Type", "audio/L16;rate=8000;channels=1")
            self.send_header("Content-Length", str(len(FRAME)*12))
            self.end_headers()
            self.wfile.write(FRAME)
            state.hold("audio")
            for _ in range(11):
                time.sleep(.25)
                self.wfile.write(FRAME)
            return
        self.reply(404, b"")

    def do_POST(self):
        assert self.path == "/commit" and self.headers["Content-Length"] == "4"
        assert self.rfile.read(4) == b"once"
        self.server.state.writes.append(clock())
        self.server.state.hold("commit")
        self.reply(201, b"saved")

    def upgrade(self, state):
        self.close_connection = True
        ws = WSConnection(ConnectionType.SERVER)
        headers = [(k.encode(), v.encode()) for k, v in self.headers.items()]
        ws.initiate_upgrade_connection(headers, self.path)
        assert isinstance(next(ws.events()), Request)
        self.connection.sendall(ws.send(AcceptConnection()))
        self.connection.settimeout(40)
        while data := self.connection.recv(2048):
            ws.receive_data(data)
            for event in ws.events():
                if isinstance(event, TextMessage):
                    assert event.message_finished
                    self.connection.sendall(ws.send(TextMessage(data=event.data)))
                    if event.data == "before":
                        state.ready["socket"].set()
                if isinstance(event, CloseConnection):
                    return


def receive(ws, connection):
    while packet := connection.sock.recv(4096):
        ws.receive_data(packet)
        for event in ws.events():
            return event
    raise ConnectionAbortedError


def ping(ws, connection, label):
    connection.sock.sendall(ws.send(TextMessage(data=label)))
    event = receive(ws, connection)
    assert isinstance(event, TextMessage) and event.data == label and event.message_finished


def checked(response, size):
    data = response.read(size)
    if len(data) != size:
        raise ConnectionAbortedError
    return data


class Session:
    def __init__(self, fixture, state, kind):
        self.fixture, self.state, self.kind = fixture, state, kind
        self.saved = bytearray()
        self.call = self.ws = self.conn = None
        self.first = self.third = self.original = self.confirmed = None
        self.reconnects = self.errors = self.streak = self.ranges = 0

    def connect(self, initial):
        self.conn = c = http.HTTPConnection(lab.IP, self.fixture.mixed, timeout=4)
        c.set_tunnel(*self.fixture.destination)
        c.request("GET", "/id")
        response = c.getresponse()
        response.read()
        route = response.getheader("X-Route")
        if response.status != 204 or route not in self.fixture.servers:
            raise ConnectionAbortedError
        if initial:
            self.route, self.sock = route, c.sock
        if self.kind == "socket":
            self.ws = WSConnection(ConnectionType.CLIENT)
            host, port = self.fixture.destination
            c.sock.sendall(self.ws.send(Request(host=f"{host}:{port}", target="/socket")))
            assert isinstance(receive(self.ws, c), AcceptConnection)
            if initial:
                ping(self.ws, c, "before")
        elif self.kind in ("file", "audio"):
            headers = {}
            offset = len(self.saved)
            if offset:
                self.ranges += 1
                headers = {"Range": f"bytes={offset}-", "If-Range": TAG}
            c.request("GET", "/"+self.kind, headers=headers)
            self.call = response = c.getresponse()
            assert response.status == (206 if offset else 200)
            if self.kind == "file":
                assert response.getheader("ETag") == TAG
                if offset:
                    assert response.getheader("Content-Range") == f"bytes {offset}-{len(PAYLOAD)-1}/{len(PAYLOAD)}"
                if initial:
                    self.saved.extend(checked(response, BLOCK))
            elif initial:
                assert checked(response, len(FRAME)) == FRAME
        elif self.kind == "poll":
            c.request("GET", "/poll")
        elif self.kind == "commit" and initial:
            c.request("POST", "/commit", body=b"once")
        assert c.sock is not None
        if initial:
            assert c.sock is self.sock

    def close(self):
        if self.call:
            self.call.close()
        self.call = None
        if self.conn:
            self.conn.close()
        self.conn = None

    def step(self):
        c = self.conn
        if self.kind == "socket":
            ping(self.ws, c, str(self.streak))
            time.sleep(.2)
        elif self.kind == "file":
            self.saved.extend(checked(self.call, BLOCK))
        elif self.kind == "audio":
            assert checked(self.call, len(FRAME)) == FRAME
        elif self.kind == "poll":
            reply = c.getresponse()
            assert reply.status == 200 and reply.read() == b"changed"
            if self.streak < 2:
                c.request("GET", "/poll")
        else:
            # The POST was sent exactly once before the fault. On a missing
            # response an application can read its own receipt, never retry the POST.
            if self.confirmed is None:
                reply = c.getresponse()
                assert reply.status == 201 and reply.read() == b"saved"
                self.confirmed = True
            else:
                c.request("GET", "/ledger")
                reply = c.getresponse()
                assert reply.status == 200 and reply.read() == b"1"

    def monitor(self):
        start = self.state.stamp
        deadline = start + 4*self.fixture.interval + 10
        while clock() < deadline:
            try:
                if self.conn is None:
                    self.reconnects += 1
                    self.connect(False)
                self.step()
                end = clock()
                if self.original is None:
                    self.original = self.conn.sock is self.sock
                self.first = self.first or end
                self.streak += 1
                if self.streak >= 3:
                    self.third = self.third or end
                done = len(self.saved) == len(PAYLOAD) if self.kind == "file" else self.streak >= 3
                if done:
                    break
            except NETWORK:
                if self.original is None:
                    self.original = False
                if self.kind == "commit" and self.confirmed is None:
                    self.confirmed = False
                self.errors += 1
                self.streak = 0
                self.close()
                time.sleep(.5)
        result = {"route": self.route, "original": self.original, "reconnects": self.reconnects,
                  "errors": self.errors, "first_ms": delta(self.first, start),
                  "third_ms": delta(self.third, start), "completed": self.third is not None}
        if self.kind == "file":
            result.update(resume=self.ranges, bytes=len(self.saved), digest=self.saved == PAYLOAD)
            result["completed"] = result["digest"]
            if len(self.saved) == len(PAYLOAD):
                assert self.saved == PAYLOAD
        if self.kind == "commit":
            result.update(ack=self.confirmed)
        return result


def delta(stamp, start):
    return round(1000*(stamp-start), 2) if stamp is not None else None


def first_three(samples, start, end):
    eligible = [(t, name) for sent, t, name in samples if sent >= start and t <= end]
    first, third, streak = None, None, 0
    for t, route in eligible:
        if route:
            first = first or t
            streak += 1
            if streak >= 3:
                third = third or t
        else:
            streak = 0
    return {"attempts": len(eligible), "ok": sum(bool(name) for _, name in eligible),
            "first_ms": delta(first, start), "third_ms": delta(third, start)}


def exercise(fixture, stack):
    state = State()
    for server in fixture.servers.values():
        server.state = state
        server.RequestHandlerClass = Application

        def on_error(*_):
            error = sys.exc_info()[1]
            if not isinstance(error, NETWORK):
                state.errors.append(type(error).__name__)
        server.handle_error = on_error
    start, interval = clock(), fixture.interval
    deadline = start+interval+15
    def readiness():
        with fixture.lock:
            return lab.warm_counts(list(fixture.probes), fixture.samples, start, deadline, clock())
    fixture.observe(deadline, lambda: ex.warmup(readiness()) == "full")
    warm = readiness()
    if ex.warmup(warm) != "full":
        return dict(status="blocked", stage="warmup", **warm)
    # Stratify the opening time. Record the actual phase separately: the five
    # handshakes and the injection also cost time on the shaped path.
    target = fixture.probes[0][0] + fixture.item["phase"] * interval
    while target < clock() + .1:
        target += interval
    fixture.observe(target)
    sessions = {k: Session(fixture, state, k) for k in KINDS}
    for session in sessions.values():
        stack.callback(session.close)
    pool = stack.enter_context(ThreadPoolExecutor(len(KINDS)))
    stack.callback(state.release.set)
    initial = [pool.submit(s.connect, True) for s in sessions.values()]
    for task in initial:
        task.result(timeout=10)
    assert all(signal.wait(3) for signal in state.ready.values())
    assert len(state.writes) == 1
    victim = Counter(s.route for s in sessions.values()).most_common(1)[0][0]
    mode = fixture.item["fault"]
    targets = set(fixture.servers) if mode == "all" else {victim} if mode == "disconnect" else set()
    if mode == "probe":
        for server in fixture.servers.values():
            server.broken = True
    else:
        fixture.link.impair(targets, mode)
    state.stamp = clock()
    previous = [t for t, name, _ in fixture.probes if t <= state.stamp and name == victim]
    state.release.set()
    tasks = {k: pool.submit(session.monitor) for k, session in sessions.items()}
    fixture.observe(state.stamp+2*interval+8)
    restoring = clock()
    if mode == "probe":
        for server in fixture.servers.values():
            server.broken = False
    else:
        fixture.link.restore(targets, mode)
    restored = clock()
    fixture.observe(restored+2*interval+6)
    end = clock()
    results = {k: t.result(timeout=8) for k, t in tasks.items()}
    assert not state.errors, state.errors
    assert len(state.writes) == 1 and state.writes[0] < state.stamp
    with fixture.lock:
        samples = list(fixture.samples)
    during = first_three(samples, state.stamp, restoring)
    after = first_three(samples, restored, end)
    if mode == "all":
        assert during["ok"] == 0
    if mode == "probe":
        assert any(code == 503 for _, _, code, _ in fixture.receipts)
    complete = all(r["completed"] for r in results.values()) and after["third_ms"] is not None
    return dict(status="ok" if complete else "failed", victims=sorted(targets), paths=results,
                phase_since_probe_ms=delta(state.stamp, previous[-1]) if previous else None,
                injected_ms=delta(restoring, state.stamp), restore_ms=delta(restored, state.stamp),
                cutoff_ms=delta(end, state.stamp), during=during, after=after,
                duplicate_writes=len(state.writes)-1, manual_interventions=0,
                probes_503=sum(code == 503 for _, _, code, _ in fixture.receipts),
                **warm, **fixture.calibration)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--disposable-qemu", required=True, action="store_true")
    parser.add_argument("--engine", choices=ex.ENGINES, required=True)
    parser.add_argument("--policy", choices=ex.POLICIES, required=True)
    parser.add_argument("--fault", choices=FAULTS, required=True)
    parser.add_argument("--repeat", type=int, required=True)
    args = parser.parse_args()
    ex.guard()
    if (not __debug__ or {n for _, n in socket.if_nameindex()} != {"lo"} or
            os.path.samefile("/proc/self/ns/net", "/proc/1/ns/net")):
        parser.error("requires unshare --net in an isolated guest")
    lab.command("ip", "link", "set", "lo", "up")
    interval = ex.settings()[args.policy]["interval"]
    item = ex.case(args.engine, args.policy, 100, 0, 0, args.fault, interval, args.repeat, 274)
    with tempfile.TemporaryDirectory() as tmp, contextlib.ExitStack() as cleanup:
        try:
            fixture = lab.Lab(Path(tmp), cleanup, item)
            result = exercise(fixture, cleanup)
        except Exception as exc:
            frames = []
            tb = exc.__traceback__
            while tb:
                if Path(tb.tb_frame.f_code.co_filename).name == "application_vm.py":
                    frames.append(tb.tb_lineno)
                tb = tb.tb_next
            result = dict(status="blocked", stage=lab.STAGE, reason=ex.blocked(lab.STAGE, exc)["reason"],
                          frames=frames)
    print(json.dumps(dict(**item, **result), separators=(",", ":")), flush=True)
    return 2 if result["status"] == "blocked" else 0 if result["status"] == "ok" else 1


if __name__ == "__main__":
    sys.exit(main())
