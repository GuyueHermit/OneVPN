"""Rebuild the two static figures from measured CSV and anonymous soak records."""
import argparse
import csv
import math
from pathlib import Path
from xml.sax.saxutils import escape

import soak_report as soak

INK, SOFT, GRID = "#112c43", "#405970", "#dfe7ee"
BLUE, RUST, GREEN = "#1462ae", "#af4e19", "#00776c"
INTERVALS = (10, 15, 20, 30, 45, 60)


class Figure:
    width = 1168

    def __init__(self, title, subtitle, height):
        self.body = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{self.width}" height="{height}" '
                     f'viewBox="0 0 {self.width} {height}" role="img" aria-labelledby="title description">',
                     f'<title id="title">{escape(title)}</title><desc id="description">{escape(subtitle)}</desc>',
                     '<style>text{font-family:Arial,"PingFang SC","Microsoft YaHei","Noto Sans CJK SC",'
                     'sans-serif;font-variant-numeric:tabular-nums}</style>']
        self.rect(0, 0, self.width, height, "#ffffff")
        self.rect(32, 28, 5, 64, GREEN)
        self.label(54, 51, title, 28, bold=True)
        self.label(54, 87, subtitle, 17, SOFT)

    def label(self, x, y, content, size=16, color=INK, align="start", bold=False):
        self.body.append(f'<text x="{x:g}" y="{y:g}" fill="{color}" text-anchor="{align}" '
                         f'font-size="{size}" font-weight="{700 if bold else 400}">{escape(str(content))}</text>')

    def rect(self, x, y, w, h, color, radius=0):
        self.body.append(f'<rect x="{x:.2f}" y="{y:.2f}" width="{w:.2f}" height="{h:.2f}" '
                         f'fill="{color}" rx="{radius}"/>')

    def line(self, a, b, c, d, color=GRID, width=1):
        self.body.append(f'<path d="M{a:.2f},{b:.2f} L{c:.2f},{d:.2f}" stroke="{color}" stroke-width="{width}"/>')

    def save(self, path):
        with path.open("x", encoding="utf-8", newline="\n") as f:
            f.write("\n".join([*self.body, "</svg>", ""]))


def selection(rows):
    """One impaired path. Use the first non-blocked attempt, including failed outcomes."""
    data = {}
    for r in rows:
        if (r["cohort"] not in ("formal", "repeat") or r["fault"] != "disconnect" or
                (int(r["rtt_ms"]), float(r["loss_pct"]), int(r["jitter_ms"])) != (100, .5, 20)):
            continue
        key = r["engine"], r["policy"], int(r["interval_s"]), r["cohort"]
        if key in data or r["n"] != "30" or r["measured_n"] != "30":
            raise ValueError("duplicate or incomplete set of measurements")
        values = (float(r["p95_ms"])/1000 if r["p95_ms"] else None, float(r["probe_bytes_per_min"])/1024)
        if any(v is not None and (v < 0 or not math.isfinite(v)) for v in values):
            raise ValueError("invalid data")
        data[key] = values
    if len(data) != 48:
        raise ValueError("requires two runs of all 24 common-network groups")
    maxima = [max(pair[k] or 0 for pair in data.values()) for k in range(2)]
    limits = (max(10, math.ceil(maxima[0]/10)*10), max(1, math.ceil(maxima[1])))
    fig = Figure("探测间隔、恢复耗时与探测开销",
                 "单一候选断开    /    往返 100 毫秒    /    单向丢包 0.5%    /    抖动 20 毫秒    /    每轮每组 30 次", 912)
    fig.rect(35, 118, 34, 10, BLUE, 2)
    fig.label(80, 129, "首次成功的 P95（秒）")
    fig.rect(331, 118, 34, 10, RUST, 2)
    fig.label(376, 129, "探测开销（KiB/分）")
    fig.rect(621, 118, 36, 10, GRID, 2)
    fig.line(645, 113, 645, 133, INK, 3)
    fig.label(670, 129, "短竖线为第二轮实测")
    fig.rect(900, 111, 32, 22, "#e0f4ef", 3)
    fig.label(945, 129, "默认间隔")
    for col, engine in enumerate(("MIHOMO", "CONCORD")):
        left = 32+col*560
        for group, (policy, name, default) in enumerate((("fallback", "稳定优先", 30), ("url-test", "自动优选", 60))):
            top = 158+group*331
            fig.rect(left, top, 544, 311, "#f6f9fc", 9)
            fig.label(left+17, top+33, engine.title() + "   /   " + name, 21, bold=True)
            fig.label(left+522, top+33, policy, 17, SOFT, "end")
            fig.line(left+18, top+48, left+526, top+48)
            fig.label(left+18, top+74, "间隔", 15, SOFT)
            for pos, units, color in ((0, "P95 · 秒", BLUE), (1, "KiB/分", RUST)):
                x = left+93+224*pos
                fig.label(x, top+74, units, 15, color, bold=True)
                fig.label(x+207, top+74, "0 – " + str(limits[pos]), 14, SOFT, "end")
            for j, interval in enumerate(INTERVALS):
                y = top+100+j*35
                if interval == default:
                    fig.rect(left+8, y-15.5, 528, 31, "#e0f4ef", 5)
                fig.label(left+60, y+6, f"{interval} 秒", 16, GREEN if interval == default else INK, "end",
                          interval == default)
                for pos, color in enumerate((BLUE, RUST)):
                    x = left+93+224*pos
                    v = data[engine, policy, interval, "formal"][pos]
                    repeat = data[engine, policy, interval, "repeat"][pos]
                    fig.rect(x, y-5, 136, 10, "#e0e8ef", 2)
                    if v is not None:
                        fig.rect(x, y-5, 136*v/limits[pos], 10, color, 2)
                    if repeat is not None:
                        tick = x+136*repeat/limits[pos]
                        fig.line(tick, y-9, tick, y+9, "#ffffff", 5)
                        fig.line(tick, y-9, tick, y+9, INK, 2.4)
                    fig.label(x+207, y+6, "—" if v is None else f"{v:.2f}", 16, INK, "end", interval == default)
    fig.line(32, 826, 1136, 826)
    fig.label(32, 855, "条形与数值为第一轮。计时从故障注入至其他可用候选首次成功返回，未恢复的样本保留在分位数排序末端。", 16, SOFT)
    fig.label(32, 884, "开销按源站观察到的探测请求和响应头估算，含预热，不含传输层开销。第二轮使用独立种子，在相同条件下运行。", 16, SOFT)
    return fig


def stability(rows, actions):
    data, periods = soak.summary(rows, actions)
    duration = rows[-1]["elapsed_s"]
    if duration <= 0:
        raise ValueError("empty time axis")
    hours, rem = divmod(duration, 3600)
    title = f"连续服务观测   /   {hours} 小时 {rem//60:02d} 分"
    pids = (data["core"]["pid_transitions"], data["web"]["pid_transitions"])
    fig = Figure(title,
                 "Debian 12 · QEMU    /    Mihomo 通过 HY2 持续发起请求    /    每分钟记录服务、订阅与磁盘状态", 860)
    metrics = [("业务请求成功", f'{data["ok"]:,}', INK),
               ("业务请求失败", f'{data["failed"]:,}', RUST),
               ("重建连接", data["reconnects"], INK),
               ("订阅读取成功", f'{len(rows)-data["subscription_failures"]:,} / {len(rows):,}', INK),
               ("记录到续期成功", f'{len(data["renewal_success"])} 次', GREEN)]
    fig.rect(32, 115, 1104, 99, "#f2f7fa", 10)
    for i, (name, value, color) in enumerate(metrics):
        x = 59+i*218
        if i:
            fig.line(x-28, 136, x-28, 195, "#cfdae4")
        fig.label(x, 149, name, 16, SOFT)
        fig.label(x, 189, value, 27, color, bold=True)
    fig.rect(33, 247, 27, 4, BLUE)
    fig.label(71, 255, f"核心    PID 变化 {pids[0]} 次")
    fig.rect(293, 247, 27, 4, GREEN)
    fig.label(331, 255, f"网页    PID 变化 {pids[1]} 次")
    fig.rect(554, 242, 9, 14, RUST)
    fig.label(574, 255, "区间内失败的请求")
    fig.line(810, 237, 810, 259, "#597c91", 2)
    fig.label(821, 255, "续期检查成功")

    left, width = 167, 945
    def x(t):
        return left + width*t/duration

    def panel(y, name, unit, lo, hi):
        fig.label(32, y+22, name, 17, bold=True)
        fig.label(32, y+48, unit, 15, SOFT)
        fig.rect(left, y, width, 101, "#f7f9fc", 3)
        for label in (lo, hi):
            v = y if label == hi else y+100
            fig.label(left-12, v+5, label, 14, SOFT, "end")
            fig.line(left, v, left+width, v)
        for stamp in data["renewal_success"]:
            at = x(stamp-data["start"])
            fig.line(at, y, at, y+100, "#829dac", 1.8)
        return lambda v: y+100*(hi-v)/(hi-lo)

    def trace(series, color):
        if series:
            points = " ".join(f"{a:.1f},{b:.1f}" for a, b in series)
            fig.body.append(f'<polyline points="{points}" fill="none" stroke="{color}" '
                            'stroke-linecap="round" stroke-linejoin="round" stroke-width="2.4"/>')

    rss = [r[k]["rss_KiB"]/1024 for r in rows for k in soak.SERVICES if r[k]]
    free = [r["free_MiB"] for r in rows]
    scale = panel(300, "常驻内存", "MiB", max(0, 5*(math.floor(min(rss)/5)-1)), 5*(1+math.ceil(max(rss)/5)))
    for name, color in zip(soak.SERVICES, (BLUE, GREEN)):
        segment = []
        previous = None
        for row in rows:
            proc = row[name]
            if proc is None or proc["pid"] != previous:
                trace(segment, color)
                segment = []
            if proc:
                segment.append((x(row["elapsed_s"]), scale(proc["rss_KiB"]/1024)))
                previous = proc["pid"]
        trace(segment, color)

    scale = panel(453, "可用磁盘", "MiB", 50*(math.floor(min(free)/50)-1), 50*(1+math.ceil(max(free)/50)))
    trace([(x(r["elapsed_s"]), scale(r["free_MiB"])) for r in rows], SOFT)
    scale = panel(606, "失败请求", "次 / 区间", 0, max(5, max(p["failed"] for p in periods)))
    for p in periods:
        if p["failed"]:
            end = scale(p["failed"])
            fig.rect(x(p["elapsed_s"])-2, end, 4, scale(0)-end, RUST, 1)
    step = max(1, math.ceil(duration/(9*3600)))
    for t in range(0, duration, step*3600):
        if x(t) < left+width-55:
            fig.label(x(t), 732, f"{t//3600} h", 15, SOFT, "middle")
    fig.label(left+width, 732, f"{duration/3600:.2f} h", 15, SOFT, "end")
    fig.line(32, 765, 1136, 765)
    fig.label(32, 797, "各区间约 60 秒。内存曲线在进程切换处断开。磁盘显示整个数据卷的可用空间，包含试验过程中暂存的工具。", 16, SOFT)
    fig.label(32, 827, "续期检查针对自备证书。请求重建连接后继续计数。操作时间、失败区间、CPU 和文件描述符可在原始数据中核对。", 16, SOFT)
    return fig


def charts(groups, machine, output):
    with groups.open(encoding="utf-8", newline="") as src:
        first = selection(csv.DictReader(src))
    second = stability(soak.samples(machine / "soak.jsonl"), soak.activities(machine / "activity"))
    output.mkdir(parents=True, exist_ok=False)
    first.save(output / "selection.svg")
    second.save(output / "soak.svg")


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--groups", type=Path, required=True)
    cli.add_argument("--soak", type=Path, required=True)
    cli.add_argument("--output", type=Path, required=True)
    args = cli.parse_args()
    charts(args.groups, args.soak, args.output)
