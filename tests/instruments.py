"""Sampling in a disposable VM. PID counters are per process, never for the launcher."""
import os
from pathlib import Path
import re
import statistics
import threading

from bench import clock, run


def snapshot(pids):
    c = list(map(int, Path("/proc/stat").read_text().splitlines()[0].split()[1:9]))
    result = dict(t=clock(), total=sum(c), idle=c[3]+c[4], steal=c[7])
    for k in ("cpu", "memory"):
        result[k] = int(Path("/proc/pressure", k).read_text().splitlines()[0].split("total=")[1])
    for name, pid in pids.items():
        root = Path("/proc")/str(pid)
        ticks = sum(map(int, (root/"stat").read_text().split()[13:15]))
        fields = {k: int(v)/1024 for k, v in re.findall(r"^(VmRSS|VmHWM):\s+(\d+)", (root/"status").read_text(), re.M)}
        try:
            pss = int(re.search(r"^Pss:\s+(\d+)", (root/"smaps_rollup").read_text(), re.M)[1])/1024
        except (OSError, TypeError):
            pss = None
        result[name] = (ticks, fields["VmRSS"], fields["VmHWM"], pss)
    return result


def summarize(rows, pids, start, end):
    samples = [s for s in rows if start <= s["t"] <= end]
    if len(samples) < 2:
        raise ValueError("missing CPU samples")
    first, last = samples[0], samples[-1]
    seconds = last["t"]-first["t"]
    diff = {k: last[k]-first[k] for k in ("idle", "total", "steal", "cpu", "memory")}
    stats = dict(samples=len(samples), span=seconds, busy=100*(1-(diff["idle"]+diff["steal"])/diff["total"]),
                 steal=100*diff["steal"]/diff["total"], cpu_psi=diff["cpu"]/seconds/1e4,
                 memory_psi=diff["memory"]/seconds/1e4)
    hz = os.sysconf("SC_CLK_TCK")
    for k in pids:
        rates = [100*(b[k][0]-a[k][0])/hz/(b["t"]-a["t"]) for a, b in zip(samples, samples[1:])]
        pss = [s[k][3] for s in samples if s[k][3] is not None]
        stats[k] = dict(cpu=100*(last[k][0]-first[k][0])/hz/seconds, peak_cpu=max(rates),
                        rss=statistics.mean(s[k][1] for s in samples), peak_rss=max(s[k][1] for s in samples),
                        hwm=last[k][2], pss=statistics.mean(pss) if pss else None)
    return stats


def sockets(pair):
    out = []
    for ns, dev in zip(pair, ("ov-a", "ov-b")):
        udp = run(*ns, "ss", "-Huanm")
        qdisc = run(*ns, "tc", "-s", "qdisc", "show", "dev", dev)
        tcp = run(*ns, "ss", "-Htn", "state", "established")
        out.append(dict(udp=udp[:2000], qdisc=qdisc, established=len(tcp.splitlines())))
    return out


class Monitor:
    def __init__(self, pair, pids):
        self.pids, self.pair = pids, pair
        self.rows, self.socks = [], []
        self.stop = threading.Event()
        self.thread = threading.Thread(target=self.poll, daemon=True)

    def errors(self):
        values = []
        for ns in self.pair:
            rows = [s.split() for s in run(*ns, "cat", "/proc/net/snmp").splitlines() if s.startswith("Udp:")]
            table = dict(zip(*rows))
            values.extend(int(table[k]) for k in ("RcvbufErrors", "SndbufErrors"))
        return values

    def poll(self):
        while True:
            self.rows.append(snapshot(self.pids))
            if len(self.rows) % 10 == 7:
                self.socks.append((clock(), sockets(self.pair)))
            if self.stop.wait(.95):
                break

    def __enter__(self):
        self.before = self.errors()
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.stop.set()
        self.thread.join(6)

    def finish(self, report):
        report["errors"] = [y-x for x, y in zip(self.before, self.errors())]
        report["sockets"] = self.socks
        for phase in report["phases"]:
            phase["resources"] = summarize(self.rows, self.pids, phase["first"]+5, phase["end"])
        return report
