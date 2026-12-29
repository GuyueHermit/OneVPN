"""A local URL-test discriminator. Observations only, excluded from O05 recovery quantiles."""
import argparse
import contextlib
import copy
import http.client
import http.server
import json
import os
from pathlib import Path
import secrets
import subprocess
import tempfile
import threading
import time

import experiment
import selection

# Delays apply per proxy hop. The engine may measure one or both handshake legs.
PHASES = ((70, 160), (70, 66), (70, 24), (20, 24), (14, 70))
IP = "127.0.0.1"


def query(port, path, secret=None):
    conn = http.client.HTTPConnection(IP, port, timeout=2)
    try:
        if secret is not None:
            conn.request("GET", path, headers={"Authorization": "Bearer " + secret})
            response = conn.getresponse()
            assert response.status == 200
            return json.loads(response.read(1 << 20))["proxies"]
        conn.request("GET", path)
        response = conn.getresponse()
        response.read(1024)
        if response.status == 204:
            return response.getheader("X-Test-Proxy")
        return None
    except (OSError, http.client.HTTPException):
        return None
    finally:
        conn.close()


def exercise(opts, data):
    engine = [os.environ[opts.engine]] + (["run"] if opts.engine == "CONCORD" else [])
    group = copy.deepcopy(experiment.settings()["url-test"])
    period = 1 if opts.quick else group["interval"]
    group.update(interval=period, url="http://192.0.2.1/generate_204")
    if opts.zero:
        group["tolerance"] = 0
    names = group["proxies"]
    with tempfile.TemporaryDirectory() as tmp, contextlib.ExitStack() as stack:
        servers, nodes = [], []
        labels = dict(zip(names, "ABCDE"))
        for name, delay in zip(names, (*PHASES[0], 215, 235, 255)):
            srv = http.server.ThreadingHTTPServer((IP, 0), selection.Handler)
            srv.label, srv.delay, srv.contacted = labels[name], delay/1000, threading.Event()
            threading.Thread(target=srv.serve_forever, args=(.05,), daemon=True).start()
            stack.callback(srv.server_close)
            stack.callback(srv.shutdown)
            servers.append(srv)
            nodes.append(dict(name=name, type="http", server=IP, port=srv.server_port))
        api = mixed = selection.free_port()
        while api == mixed:
            mixed = selection.free_port()
        secret = secrets.token_hex(24)
        cfg = {"mixed-port": mixed, "external-controller": IP + ":" + str(api), "secret": secret,
               "proxies": nodes, "proxy-groups": [group], "rules": ["MATCH," + group["name"]]}
        path = Path(tmp, "config.yaml")
        path.write_text(selection.profiles.yaml_text(cfg), encoding="utf-8")
        with subprocess.Popen([*engine, "-d", tmp, "-f", path], cwd=tmp, stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL) as child:
            try:
                start = time.monotonic()
                for phase, (a, b) in enumerate(PHASES):
                    servers[0].delay, servers[1].delay = a/1000, b/1000
                    end = time.monotonic() + (8 if opts.quick else 2*period+8)
                    while time.monotonic() < end:
                        if child.poll() is not None:
                            raise RuntimeError("client exited")
                        route = query(mixed, "http://192.0.2.1/check")
                        items = query(api, "/proxies", secret)
                        if items:
                            delays = []
                            for k in names:
                                history = items[k]["history"] or []
                                delays.append(int(history[-1]["delay"]) if history else None)
                            if route in labels.values() and all(delays):
                                current = labels[items[group["name"]]["now"]]
                                data.append(dict(phase=phase, t=round(time.monotonic()-start, 2),
                                                 delays=delays, selected=current, route=route))
                        time.sleep(.25 if opts.quick else 1)
            finally:
                child.terminate()
                try:
                    child.wait(timeout=8)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait()


def summarize(rows):
    report = []
    for phase, (a, b) in enumerate(PHASES):
        valid = [r for r in rows if r["phase"] == phase]
        tail = valid[-5:]
        if len(tail) != 5:
            raise ValueError("insufficient successful observations")
        differences = [r["delays"][0]-r["delays"][1] for r in tail]
        report.append(dict(phase=phase, injected_ms=[a, b], min_a_minus_b_ms=min(differences),
                           max_a_minus_b_ms=max(differences),
                           selected="".join(r["selected"] for r in tail), routes="".join(r["route"] for r in tail)))
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--engine", choices=experiment.ENGINES, required=True)
    parser.add_argument("--quick", action="store_true")
    parser.add_argument("--zero", action="store_true")
    parser.add_argument("--output", type=Path, required=True)
    opt = parser.parse_args()
    with opt.output.open("x", encoding="utf-8", newline="\n") as output:
        values = []
        try:
            exercise(opt, values)
        finally:
            json.dump(dict(engine=opt.engine, quick=opt.quick, tolerance=0 if opt.zero else 15, samples=values),
                      output, separators=(",", ":"))
            output.write("\n")
    for row in summarize(values):
        print(json.dumps(row), flush=True)
