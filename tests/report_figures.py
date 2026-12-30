"""Make the two static release charts from the verified experiment reports."""
import argparse
import itertools
import json
import math
from pathlib import Path
from xml.sax.saxutils import escape

INK = "#123e50"
MUTED = "#476372"
TEAL = "#007969"
ROSE = "#b13459"
GOLD = "#925608"
VIOLET = "#58589f"
WHITE = "#ffffff"


class Figure:
    def __init__(self, height, title, description, caption):
        self.lines = [
            f'<svg xmlns="http://www.w3.org/2000/svg" width="1000" height="{height}"'
            f' viewBox="0 0 1000 {height}" role="img" aria-labelledby="title desc">',
            f'<title id="title">{escape(title)}</title><desc id="desc">{escape(description)}</desc>',
            '<g font-family="Segoe UI, PingFang SC, Microsoft YaHei, Noto Sans CJK SC, sans-serif">',
            f'<rect width="1000" height="{height}" rx="22" fill="#f6fbf9"/>',
            '<path d="M33 58 Q150 54 278 58" stroke="#86e6cf" stroke-width="7" stroke-linecap="round" fill="none"/>',
            '<path d="M939 28Q941 41 951 43Q940 45 939 58Q936 45 925 43Q937 41 939 28Z"'
            ' stroke="#123e50" stroke-width="2" fill="#76e3ca"/>',
            '<path d="M964 19Q965 28 973 30Q965 31 964 39Q962 31 955 30Q962 28 964 19Z"'
            ' stroke="#123e50" stroke-width="2" fill="#ff9ebb"/>',
        ]
        self.text(30, 53, title, 29, bold=True)
        self.text(32, 91, caption, 18, MUTED)

    def text(self, x, y, value, size=17, color=INK, anchor="start", bold=False):
        weight = 700 if bold else 500
        self.lines.append(f'<text x="{x}" y="{y}" fill="{color}" text-anchor="{anchor}" font-size="{size}"'
                          f' font-weight="{weight}">{escape(str(value))}</text>')

    def box(self, x, y, w, h, fill, r=6):
        self.lines.append(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" fill="{fill}" rx="{r}"/>')

    def mark(self, x, y, category):
        if category == 0:
            shape = f'<circle cx="{x}" cy="{y}" r="6.6" fill="{TEAL}"/>'
        elif category == 1:
            shape = f'<circle cx="{x}" cy="{y}" r="5.6" fill="#f3f1fd" stroke-width="3.4" stroke="{VIOLET}"/>'
        elif category == 2:
            shape = f'<path d="M{x} {y-8}l8 8-8 8-8-8Z" fill="{ROSE}"/>'
        elif category == 3:
            shape = f'<path d="M{x-7} {y+7}l7-14 7 14Z" fill="{GOLD}"/>'
        else:
            shape = f'<path d="M{x-5} {y}h10" stroke="{MUTED}" stroke-width="3"/>'
        self.lines.append(shape)

    def render(self):
        return "\n".join([*self.lines, "</g></svg>", ""])


def result(row):
    if not row or not row.get("successful_after"):
        return 4
    if row["finished_preferred"]:
        return int(bool(row["departures"]))
    return 2 if row["returned_then_left"] else 3


def selection(rows):
    # A blocked run may be repeated. Preserve the first non-blocked attempt for each scheduled case.
    trials = {}
    for row in sorted(rows, key=lambda r: r["attempt"]):
        if row["kind"] == "probe" and row["outcome"] != "blocked":
            assert row["policy"] == "fallback" and row["windows_n"] == 6
            k = row["engine"], row["design_seed"], row["probe"], row["repeat"]
            trials.setdefault(k, row)
    groups = list(itertools.product(("MIHOMO", "CONCORD"), (271, 272), ("http", "https")))
    if set(trials) != {(*group, i) for group in groups for i in range(30)}:
        raise ValueError("expected all 240 probe cases")
    fig = Figure(616, "断开首选节点后，最后用的是哪一条？",
                 "每行三十次。按客户端内核、种子和检测协议分组，区分曾返回首选与末次仍在首选的次数。",
                 "稳定优先  ·  首选为 Naive HTTPS  ·  每 30 秒探测，故障解除后观察六个周期")
    labels = ["回到后未离开", "再离开又回到", "回过，末次在备用", "未回首选", "缺少观测"]
    for i, x in enumerate((40, 236, 434, 631, 797)):
        fig.mark(x, 131, i)
        fig.text(x+17, 137, labels[i])
    for x, title in [(32, "内核"), (132, "种子"), (198, "探测")]:
        fig.text(x, 182, title, 16, MUTED)
    for x, title in [(864, "曾回到"), (946, "末次首选")]:
        fig.text(x, 182, title, 16, MUTED, "middle")
    for i in (1, 5, 10, 15, 20, 25, 30):
        fig.text(282+18*(i-1), 182, i, 16, MUTED, "middle")
    for n, (engine, seed, probe) in enumerate(groups):
        y = 213+n*43+13*(n//4)
        fig.box(19, y-19, 962, 39, WHITE if n % 4 < 2 else "#e9f6f2", 8)
        if not n % 4:
            fig.text(32, y+6, engine.title(), 18, bold=True)
        if not n % 2:
            fig.text(132, y+6, seed)
        fig.text(198, y+6, probe.upper(), 16)
        counts = [0]*5
        for i in range(30):
            index = result(trials[engine, seed, probe, i])
            counts[index] += 1
            fig.mark(282+18*i, y, index)
        for x, val in [(864, sum(counts[:3])), (946, sum(counts[:2]))]:
            fig.text(x, y+6, val, 19, INK, "middle", True)
    fig.text(32, 584, "每个符号代表一次实验。以解除故障后的成功请求判定路径。末次使用首选，不保证全程连通。", 17, MUTED)
    return fig.render()


def endurance(report):
    a, b = report["control"], report["maintenance"]
    hours = min(a["elapsed_s"], b["elapsed_s"]) / 3600
    names = ("steady", "check", "device", "remove", "rollback", "certificate")
    if set(a["windows"]) != {"steady"} or set(b["windows"]) != set(names):
        raise ValueError("expected one control and all five maintenance windows")
    fig = Figure(613, "哪些操作附近出现了连接中断？",
                 "每行是一种业务路径，表格中各格为失败请求次数。最后一列为维护机最长连续中断的估算秒数。",
                 f"两台客机各观测约 {hours:.1f} 小时  ·  每种路径每 2 秒一次请求  ·  单元格显示失败次数")
    for x, title, color in [(255, "对照机", TEAL), (486, "维护机", INK), (840, "维护机最长中断", ROSE)]:
        fig.text(x, 135, title, 18, color, "middle", True)
    for x, w, color in [(221, 68, "#8fd5c8"), (300, 380, "#abc5ca"), (704, 265, "#edb3c0")]:
        fig.box(x, 145, w, 3, color, 1)
    fig.text(32, 176, "路径")
    fig.text(140, 176, "连接")
    fig.text(255, 176, "全程", 16, MUTED, "middle")
    for i, title in enumerate(("平时", "检查", "添加", "停用", "回滚", "换证")):
        fig.text(330+i*64, 176, title, 16, MUTED, "middle")
    max_s = max(trace["longest_outage_ms"] for trace in b["paths"].values())/1000
    end = max(5, math.ceil(max_s/5)*5)
    fig.text(715, 176, "0 s", 16, MUTED)
    fig.text(886, 176, f"{end} s", 16, MUTED, "end")
    labels = ("HY2 主端口", "HY2 跳跃", "稳定优先", "自动优选")
    for n, (mode, lane) in enumerate(itertools.product(("fixed", "hopping", "stable", "fast"), ("tunnel", "fresh"))):
        key = mode+"_"+lane
        y = 208+n*41+7*(n//2)
        fig.box(19, y-19, 962, 38, WHITE, 8)
        if not n % 2:
            fig.text(32, y+6, labels[n//2], 17, bold=True)
        fig.text(144, y+6, "复用" if lane == "tunnel" else "新建")
        failures = [a["paths"][key]["failed"], *(b["windows"][k]["paths"][key]["failed"] for k in names)]
        if sum(failures[1:]) != b["paths"][key]["failed"]:
            raise ValueError("unaccounted requests")
        for i, value in enumerate(failures):
            x = (330+64*(i-1)) if i else 255
            if value:
                fig.box(x-26, y-15, 52, 30, "#ffe5ec")
            fig.text(x, y+6, value, 18, ROSE if value else MUTED, "middle", bool(value))
        secs = b["paths"][key]["longest_outage_ms"]/1000
        fig.box(715, y-5, 171, 10, "#e0efec", 5)
        if secs:
            fig.box(715, y-5, round(171*secs/end, 2), 10, ROSE, 5)
        fig.text(965, y+6, f"{secs:.2f} s", 16, INK, "end")
    fig.text(32, 586, "以采样区间是否与操作及随后 60 秒重叠来分组。接近操作时间的失败未必由该操作引起。", 17, MUTED)
    return fig.render()


def build(source, target):
    rows = (source/"selection/attempts.jsonl").read_text(encoding="utf-8").splitlines()
    chart = selection(json.loads(row) for row in rows)
    timeline = endurance(json.loads((source/"endurance/summary.json").read_bytes()))
    target.mkdir(parents=True, exist_ok=False)
    (target/"selection.svg").write_bytes(chart.encode())
    (target/"endurance.svg").write_bytes(timeline.encode())


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, required=True, help="verified results directory")
    parser.add_argument("--output", type=Path, required=True, help="new directory for both charts")
    args = parser.parse_args()
    build(args.input, args.output)
