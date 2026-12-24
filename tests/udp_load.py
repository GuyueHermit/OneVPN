"""Run a bounded native sender and a separate sink in the server namespace."""
import contextlib
import json
from pathlib import Path
import socket
import struct
import subprocess as sp
import threading
import time

from bench import IP, PORT, SERVER, clock
from traffic import icmp, metrics
from matrix import WARM, STEADY

LOAD = Path(__file__).resolve().with_name("udp_load")


def read_exact(tcp, size):
    data = tcp.recv(size, socket.MSG_WAITALL)
    if len(data) != size:
        raise EOFError("SOCKS response")
    return data


def transmit(job, mixed):
    size = job["size"]
    with contextlib.ExitStack() as stack:
        udp = stack.enter_context(socket.socket(type=socket.SOCK_DGRAM))
        udp.bind((IP if mixed else "198.18.0.1", 0))
        if mixed:
            tcp = stack.enter_context(socket.create_connection((IP, mixed), timeout=5))
            tcp.sendall(b"\x05\x01\x00")
            assert read_exact(tcp, 2) == b"\x05\x00"
            tcp.sendall(b"\x05\x03\x00\x01" + socket.inet_aton(IP) + struct.pack("!H", udp.getsockname()[1]))
            reply = read_exact(tcp, 10)
            assert reply[:4] == b"\x05\x00\x00\x01"
            udp.connect((IP, struct.unpack("!H", reply[8:])[0]))
        else:
            udp.connect((SERVER, PORT))
        ping = []
        proc = sp.Popen(["ping", "-n", "-i", "0.08", SERVER], stdout=sp.PIPE, text=True)
        threading.Thread(target=icmp, args=(proc, ping), daemon=True).start()
        try:
            tx = json.loads(sp.check_output([LOAD, "send", str(size), str(udp.fileno()), str(job["offered"])],
                                            pass_fds=(udp.fileno(),), timeout=45))
            time.sleep(2)
            Path("udp.stop").touch()
            deadline = clock()+3
            while not Path("rx.done").exists():
                if clock() > deadline:
                    raise TimeoutError("no UDP receiver report")
                time.sleep(.02)
            rx = json.loads(Path("rx.done").read_text())
        finally:
            proc.terminate()
            proc.wait(3)
    duration = tx["end"]-tx["first"]-WARM
    n, sent = rx["received"], tx["sent"]
    assert duration >= STEADY-.001 and 0 <= n <= sent and sent
    if not n:
        for key in ("p50", "p95", "p99", "max", "jitter"):
            rx[key] = None
    rx.update(**tx, actual=sent*size*8e-6/duration, mbps=n*size*8e-6/duration,
              send_pps=sent/duration, receive_pps=n/duration, loss=100*(sent-n)/sent,
              disorder=100*rx["reordered"]/n if n else None)
    return dict(phases=[dict(first=tx["first"], end=tx["end"], flows={"udp": rx},
                             ping=metrics([v for t, v in ping if tx["first"]+WARM <= t < tx["end"]]))])
