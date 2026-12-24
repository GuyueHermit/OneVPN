"""Isolated loopback queue capacity demonstration. Run in a new netns inside the lab VM."""
import json
import os
import socket

from bench import counters, IP


def run():
    if {name for _, name in socket.if_nameindex()} != {"lo"}:
        raise RuntimeError("requires a loopback-only network namespace")
    for trial in range(1, 4):
        for requested in (212992, 8 << 20):
            with socket.socket(type=socket.SOCK_DGRAM) as receiver, socket.socket(type=socket.SOCK_DGRAM) as sender:
                receiver.bind((IP, 0))
                receiver.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, requested)
                actual = receiver.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF)
                if actual < 2 * requested:
                    raise RuntimeError("run after applying the optional limit in the disposable VM")
                before = counters(os.getpid())[0]
                for _ in range(1024):
                    sender.sendto(bytes(1000), receiver.getsockname())
                receiver.setblocking(False)
                received = 0
                while True:
                    try:
                        receiver.recv(2048)
                    except BlockingIOError:
                        break
                    received += 1
                dropped = counters(os.getpid())[0] - before
                assert dropped + received == 1024
                print(json.dumps(dict(trial=trial, requested=requested, rb=actual, received=received,
                                      RcvbufErrors=dropped)))


if __name__ == "__main__":
    run()
