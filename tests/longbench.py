"""Run one lane of tests/matrix.py, exclusively inside a disposable QEMU guest."""
import argparse
import contextlib
import hashlib
import json
import math
import os
from pathlib import Path
import platform
import re
import ssl
import statistics
import subprocess as sp
import sys
import tempfile
import time

import bench
from bench import IP, DST, PORT, SERVER, clock, run
from instruments import Monitor
from matrix import LINKS, WARM, STEADY, LANES, matrix, tuic_recheck

HERE = Path(__file__).resolve().parent
SB = Path("/usr/local/bin/sing-box")
MI = Path("/usr/local/bin/mihomo")
DROP = ["setpriv", "--reuid=65534", "--regid=65534", "--clear-groups", "--bounding-set=-all"]
KEYS = [Path("/proc/sys/net/core")/(k+"mem_max") for k in "rw"]
OLD = "853eb097a778649f98f21bda9b1d9f9b49df5d3b"


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def configure(tmp, src, job):
    import yaml
    sys.path.insert(0, str(src))
    import profiles as p
    import smoke
    smoke.test_certificates(tmp, "localhost")
    cert = (tmp/"cert.pem").read_text()
    names = ["hy2", "tuic", "ss", "wg"]
    settings = dict(nodes=names, ports=dict(p.PORTS, hy2=30443), host="localhost")
    cred = p.credentials("localhost", str(SB), nodes=names)
    config, nodes = p.server_and_clients(settings, cred, cert, (tmp/"key.pem").read_text())
    exports = p.subscriptions(nodes)
    base = yaml.safe_load(exports["clash.yaml"])["proxies"]
    scale = {"max-stream-receive-window": 32 << 20, "max-connection-receive-window": 80 << 20}
    assert base == list(nodes.values()) and base[0]["type"] == "hysteria2"
    bdp = [dict(base[0], **scale), *base[1:]]
    group = job["group"]
    name = job["proto"]
    node = (bdp if group in "CD" else base)[names.index(name)]
    if group in "MN":
        n = 16 if group == "M" else 24
        node.update({"max-stream-receive-window": n << 20, "max-connection-receive-window": (n*5//2) << 20})
    assert "initial-stream-receive-window" not in node and "initial-connection-receive-window" not in node
    node["server"] = SERVER
    if name in ("hy2", "tuic"):
        node["fingerprint"] = hashlib.sha256(ssl.PEM_cert_to_DER_cert(cert)).hexdigest()
    route = dict(ip_cidr=[DST+"/32"], port=[PORT], action="route", outbound="direct")
    if job.get("stage") != "tuic-alias":
        route["override_address"] = IP
    config["route"]["rules"].insert(0, route)
    listeners, proxies = [], []
    for i in range(job["flows"] if job["split"] else 1):
        proxy = dict(node, name=f"bench-{i}")
        proxies.append(proxy)
        listeners.append(dict(type="mixed", listen=IP, name=f"in-{i}", port=30001+i, proxy=proxy["name"]))
    client = {"proxies": proxies, "listeners": listeners, "rules": ["MATCH,REJECT"],
              "tls": {"custom-certifactes": [(tmp/"root.pem").read_text()]}, "log-level": "error"}
    (tmp/"server.json").write_text(json.dumps(config))
    (tmp/"client.yaml").write_text(p.yaml_text(client))
    return {k: node[k] for k in scale if k in node}


def shape(pair, scene):
    rate, rtt, loss = LINKS[scene]
    # Resolve neighbours before delay is enabled, otherwise ARP consumes an extra RTT.
    run(*pair[0], "ping", "-c", "1", "-w", "2", SERVER)
    limit = max(256, math.ceil(rate*(rtt/2+max(30, rtt))*125/1150))
    details = []
    for cmd, name in zip(pair, ("ov-a", "ov-b")):
        run(*cmd, "ethtool", "-K", name, "tso", "off", "gso", "off", "gro", "off", "tx-udp-segmentation", "off")
        flags = run(*cmd, "ethtool", "-k", name)
        assert "generic-segmentation-offload: off" in flags and "tx-udp-segmentation: off" in flags
        if rate:
            run(*cmd, "tc", "qdisc", "replace", "dev", name, "root", "netem", "limit", limit,
                "delay", f"{rtt/2}ms", "loss", "random", f"{loss}%", "rate", f"{rate}mbit")
        desc = run(*cmd, "tc", "qdisc", "show", "dev", name)
        if rate and ("netem" not in desc or f"limit {limit}" not in desc or "rate" not in desc):
            raise RuntimeError("unexpected shaper")
        details.append(desc)
    reply = run(*pair[0], "ping", "-c", "8", "-i", "0.06", "-w", "4", SERVER)
    times = list(map(float, re.findall(r"time[=<]([\d.]+)", reply)))
    idle = statistics.median(times)
    if len(times) < 3 or not .85*rtt <= idle <= 1.15*rtt+5:
        raise ValueError(f"idle RTT {idle} for {rtt} ms")
    return dict(idle=idle, qdisc=details, idle_samples=len(times), link=LINKS[scene])


def experiment(job, baseline, row):
    os.umask(0o077)
    group = job["group"]
    src = baseline if group == "V" else HERE.parent
    cap = 8 << 20 if group in "BD" else 212992
    row.update(cap=cap, profile=digest(src/"profiles.py"), started=time.time())
    with contextlib.ExitStack() as stack:
        pair = bench.create_pair(stack)
        row.update(shape(pair, job["scene"]))
        if job.get("stage") == "tuic-alias":
            # Keep the SOCKS target unchanged, but terminate it locally without a route rewrite.
            run(*pair[1], "ip", "addr", "add", DST+"/32", "dev", "lo")
            assert run(*pair[1], "ip", "route", "get", DST).startswith("local "+DST+" dev lo")
        if job["mode"] == "udp":
            # sing-box brings WireGuard down when the default interface is missing.
            # The only peer is the client netns, which has no gateway or uplink.
            run(*pair[1], "ip", "route", "add", "default", "dev", "ov-b")
            assert not run(*pair[0], "ip", "route", "show", "default")
        for path in KEYS:
            path.write_text(str(cap)+"\n")
            assert int(path.read_text()) == cap
        tmp = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        pids = {}
        if job["proto"] not in ("direct", "native"):
            row["options"] = configure(tmp, src, job)
            for file in [*tmp.iterdir(), tmp]:
                os.chown(file, 65534, 65534)
            cmd = ([SB, "run", "-c", "server.json"] if group == "V" else
                   [sys.executable, "-IB", src / "core.py", "run", "server.json", SB.parent])
            sb = bench.launch(stack, pair[1]+DROP+cmd, tmp)
            mi = bench.launch(stack, pair[0]+DROP+[MI, "-d", tmp, "-f", "client.yaml"], tmp)
            pids.update(sb=sb.pid, mi=mi.pid)
        if job["mode"] == "udp":
            row["udp_binary"] = digest(HERE/"udp_load")
            row["udp_source"] = [digest(HERE/k) for k in ("udp_load.c", "udp_load.py")]
            bench.launch(stack, pair[1]+[HERE/"udp_load", "recv", str(job["size"])], tmp)
        else:
            bench.launch(stack, pair[1]+[sys.executable, "-B", HERE/"traffic.py", "origin"], tmp)
        time.sleep(.55)
        if pids:
            if sb.poll() is not None or mi.poll() is not None:
                raise RuntimeError("engine startup failed")
            if job["proto"] == "wg" and not run(*pair[1], "ss", "-Huan", "sport", "=", ":51820"):
                raise RuntimeError("WireGuard listener unavailable")
            sock = run(*pair[1], "ss", "-Huanm", "sport", "=", ":30443")
            found = re.search(r"rb(\d+),t\d+,tb(\d+)", sock)
            row["rb_tb"] = list(map(int, found.groups())) if found else None
            if row["rb_tb"] != [2*cap]*2:
                raise ValueError("socket allocation mismatch")
        if job.get("check"):
            return
        with Monitor(pair, pids) as mon:
            cmd = pair[0]+[sys.executable, "-B", HERE/"traffic.py", json.dumps(job), str(row["idle"])]
            report = json.loads(sp.check_output(cmd, cwd=tmp, text=True, stderr=sp.PIPE, timeout=126))
        if mon.thread.is_alive():
            raise RuntimeError("monitor still running")
        row.update(mon.finish(report))
        row["elapsed"] = time.time()-row["started"]
        if not row["sockets"] or any(p["end"]-p["first"] < WARM+STEADY for p in row["phases"]):
            raise RuntimeError("incomplete measurement")
        if pids and (sb.poll() is not None or mi.poll() is not None):
            raise RuntimeError("engine stopped")


def persist(file, data):
    tmp = file.with_suffix(".tmp")
    with tmp.open("w") as stream:
        json.dump(data, stream, allow_nan=False, separators=(",", ":"))
        stream.flush()
        os.fsync(stream.fileno())
    tmp.replace(file)
    fd = os.open(file.parent, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def metadata(args):
    return dict(commit=args.commit, baseline=OLD, warm=WARM, steady=STEADY, lane=args.lane,
                kernel=platform.release(), debian=Path("/etc/debian_version").read_text().strip(),
                cpu=re.search(r"model name\s+: (.+)", Path("/proc/cpuinfo").read_text())[1],
                cores=os.cpu_count(), mem=Path("/proc/meminfo").read_text().splitlines()[:3],
                tcp=Path("/proc/sys/net/ipv4/tcp_congestion_control").read_text().strip(),
                cap=[int(k.read_text()) for k in KEYS], mtu=1500, tc=run("tc", "-V"),
                sing_box=run(SB, "version").splitlines()[0], mihomo=run(MI, "-v").splitlines()[0],
                engines=[digest(p) for p in (MI, SB)], harness={p.name: digest(p) for p in
                [HERE/k for k in ("longbench.py", "matrix.py", "traffic.py", "instruments.py", "bench.py")]},
                profile=digest(HERE.parent/"profiles.py"), started=time.time())


def run_lane(args):
    import fcntl
    os.umask(0o077)
    with open("/run/onevpn-experiment.lock", "a") as guard, contextlib.ExitStack() as stack:
        fcntl.flock(guard, fcntl.LOCK_EX | fcntl.LOCK_NB)
        root = args.out.resolve()
        root.mkdir(exist_ok=True)
        env = root/"env.json"
        if env.exists():
            prev = json.loads(env.read_text())
            now = metadata(args)
            for key in ("commit", "lane", "engines", "harness", "profile", "kernel"):
                if prev[key] != now[key]:
                    raise ValueError("resume mismatch "+key)
        else:
            assert all(int(k.read_text()) == 212992 for k in KEYS)
            persist(env, metadata(args))
        for k in KEYS:
            assert int(k.read_text()) in (212992, 8 << 20)
            stack.callback(k.write_text, "212992\n")
        if args.check:
            for j in ("S3", "S7", "S8", "S5", "OPEN"):
                row = {}
                experiment(dict(scene=j, proto="hy2", mode="d", group="C", flows=1, split=0, check=True),
                           args.baseline, row)
                print(j, row)
            return
        jobs = tuic_recheck() if args.tuic_recheck else [
            j for j in matrix() if j["lane"] == args.lane and j["stage"] in args.stages]
        consecutive = 0
        for job in jobs:
            if (root/"PAUSE").exists():
                break
            token = job["id"]
            done = root/(token+".ok")
            if done.exists():
                assert json.loads(done.read_text())["id"] == token
                continue
            for attempt in range(1, 4):
                failure = root/f"{token}.{attempt}.err"
                if failure.exists():
                    continue
                row = dict(job, attempt=attempt, version=OLD if job["group"] == "V" else args.commit)
                start = clock()
                try:
                    experiment(job, args.baseline.resolve(), row)
                except Exception as exc:
                    # Never persist generated node settings, command lines or engine logs.
                    msg = exc.stderr if isinstance(exc, sp.CalledProcessError) else str(exc)
                    row.update(error=type(exc).__name__, detail=str(msg).strip().split("\n")[-1][:160],
                               elapsed=clock()-start)
                    persist(failure, row)
                    print(token, attempt, "FAILED", row["detail"], flush=True)
                    consecutive += 1
                    if consecutive >= 3:
                        raise RuntimeError("three consecutive failures, inspect guest") from None
                    time.sleep(2)
                else:
                    persist(done, row)
                    consecutive = 0
                    print(token, attempt, "OK", round(clock()-start, 2), flush=True)
                    break


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--disposable-qemu", action="store_true")
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--tuic-recheck", action="store_true", help="additional 30 trials only, on lane 1")
    ap.add_argument("--commit", required=True)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--baseline", type=Path, default=HERE.parents[2]/"old")
    ap.add_argument("--lane", type=int, choices=range(1, LANES+1), required=True)
    ap.add_argument("--stages", nargs="+", default=list(dict.fromkeys(j["stage"] for j in matrix())))
    args = ap.parse_args()
    if args.tuic_recheck and args.lane != 1:
        ap.error("use --lane 1 for the sequential TUIC recheck")
    if not args.disposable_qemu or os.geteuid() or "QEMU" not in Path("/sys/class/dmi/id/sys_vendor").read_text():
        sys.exit("requires --disposable-qemu in a dedicated QEMU guest as root")
    run_lane(args)
