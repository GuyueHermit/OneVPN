"""Local-only time series from a disposable install. Never serialize profiles or logs."""
import argparse
import contextlib
import http.client
import http.server
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess as sp
import tempfile
import threading
import time

import yaml

from deployment_vm import app, check, require_lab, svc
from network_vm import Echo, fetch
import renewal


def proc(unit):
    try:
        pid = int(sp.check_output(["systemctl", "show", "-p", "MainPID", "--value", unit], timeout=4))
        folder = Path("/proc", str(pid))
        stat = (folder / "stat").read_text().rsplit(")", 1)[1].split()
        return dict(pid=pid, cpu_s=round(sum(map(int, stat[11:13])) / os.sysconf("SC_CLK_TCK"), 2),
                    rss_KiB=int(stat[21]) * os.sysconf("SC_PAGE_SIZE") // 1024,
                    fd=len(list((folder / "fd").iterdir())))
    except (ValueError, OSError, sp.SubprocessError):
        return None


def sample(since):
    try:
        cfg, credentials = app.read_state()
        record = renewal.read(svc.DATA, cfg)
        outcome = dict(state=record.get("state", "none"), last=record.get("last"), success=record.get("success"),
                       failures=record.get("failures", 0), freshness=renewal.freshness(svc.DATA, cfg, record))
        valid = bool(yaml.safe_load(fetch(credentials["token"], "clash.yaml"))["proxies"])
    except Exception:
        outcome, valid = None, False
    try:
        args = ["journalctl", "-q", "--no-pager", "-p", "err", "--since", "@" + str(since), "-u", "onevpn*"]
        errors = len(sp.check_output(args, stderr=sp.DEVNULL, timeout=4).splitlines())
    except (OSError, sp.SubprocessError):
        errors = None
    return dict(at=int(time.time()), core=proc(svc.CORE), web=proc(svc.WEB), errors_total=errors,
                free_MiB=shutil.disk_usage(svc.DATA).free // (1024 ** 2), subscription=valid, renewal=outcome)


def observe(args):
    check()
    cfg, creds = app.read_state()
    assert cfg["egress"] == "ipv4" and cfg.get("cert") == "/root/lab.crt"
    entries = yaml.safe_load(fetch(creds["token"], "clash.yaml"))["proxies"]
    node = next(n for n in entries if n["type"] == "hysteria2")
    node.update(server="127.0.0.1", sni="onevpn.test", name="soak")
    for key in ("ports", "hop-interval"):
        node.pop(key, None)
    target = "192.0.2.18"
    with contextlib.ExitStack() as stack:
        out = stack.enter_context(args.output.open("x", encoding="ascii"))
        tmp = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        server = stack.enter_context(http.server.ThreadingHTTPServer((target, 0), Echo))
        threading.Thread(target=server.serve_forever, daemon=True).start()
        stack.callback(server.shutdown)
        mixed = 18667
        settings = dict(proxies=[node], listeners=[dict(name="local", listen="127.0.0.1", type="mixed",
                                                        port=mixed, proxy="soak")], rules=["MATCH,REJECT"])
        (tmp / "config.yaml").write_text(yaml.safe_dump(settings))
        client = sp.Popen(["mihomo", "-d", tmp], stdout=sp.DEVNULL, stderr=sp.DEVNULL)
        stack.callback(client.wait, timeout=6)
        stack.callback(client.terminate)
        for _ in range(100):
            assert client.poll() is None
            try:
                socket.create_connection(("127.0.0.1", mixed), timeout=.2).close()
                break
            except OSError:
                time.sleep(.1)
        tunnel = http.client.HTTPConnection("127.0.0.1", mixed, timeout=6)
        stack.callback(tunnel.close)
        tunnel.set_tunnel(target, server.server_port)
        since, start = int(time.time()), time.monotonic()
        due, success, failed, reconnects, previous = start, 0, 0, 0, None
        while True:
            try:
                tunnel.request("GET", "/")
                result = tunnel.getresponse()
                assert result.status == 200 and result.read() == b"ok" and tunnel.sock is not None
                reconnects += int(previous is not None and previous is not tunnel.sock)
                previous = tunnel.sock
                success += 1
            except (AssertionError, OSError, http.client.HTTPException):
                tunnel.close()
                failed += 1
            now = time.monotonic()
            done = now - start >= args.duration or args.stop and args.stop.exists()
            if now >= due or done:
                row = sample(since)
                event = args.marker.read_text().strip() if args.marker and args.marker.exists() else "steady"
                assert event in ("steady", "upgrade", "policy", "device", "rollback", "cache", "recovery")
                row.update(elapsed_s=int(now - start), ok=success, failed=failed, reconnects=reconnects,
                           operation=event, complete=bool(done))
                print(json.dumps(row, separators=(",", ":")), file=out, flush=True)
                if not success:
                    raise RuntimeError("initial local HY2 connection failed")
                due += 60
            if done:
                break
            time.sleep(3)
    check()
    print("PASS observation completed", success, failed, reconnects)


if __name__ == "__main__":
    require_lab()
    parser = argparse.ArgumentParser()
    parser.add_argument("--disposable-qemu", action="store_true", required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--marker", type=Path)
    parser.add_argument("--stop", type=Path)
    parser.add_argument("--duration", type=int, default=86400)
    observe(parser.parse_args())
