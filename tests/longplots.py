"""Regenerate GitHub figures entirely from OneVPN aggregate CSV files."""
import argparse
import csv
from pathlib import Path

import matplotlib as mpl
mpl.use("Agg")
from matplotlib import pyplot as plt
from matplotlib.lines import Line2D
import numpy as np

mpl.rcParams.update({"font.family": "DejaVu Sans", "font.size": 10.5, "axes.titlesize": 13,
                     "axes.titleweight": "bold", "axes.titlepad": 11, "axes.labelpad": 7,
                     "text.color": "#162d44", "axes.labelcolor": "#294a61", "xtick.color": "#355169",
                     "ytick.color": "#355169", "axes.edgecolor": "#ccd9e2", "svg.fonttype": "none",
                     "axes.spines.top": False, "axes.spines.right": False, "axes.spines.left": False,
                     "svg.hashsalt": "OneVPN211"})
STYLE = {"A": ("#175ba6", "o", "A   8/20"), "C": ("#be4917", "s", "C   32/80"),
         "B": ("#008276", "^", "B   8/20 + cap"), "D": ("#774d9f", "D", "D   32/80 + cap"),
         "native": ("#293e55", "o", "Native"), "hy2": ("#be4917", "s", "HY2"),
         "ss": ("#175ba6", "^", "SS 2022"), "tuic": ("#008276", "D", "TUIC v5"),
         "wg": ("#774d9f", "v", "WireGuard")}
PRIMARY = ("S3", "S7", "S8")
LABELS = ("200 / 150", "500 / 150", "1000 / 200")
PROTOS = ("native", "ss", "hy2", "tuic", "wg")
SPECS = "Maximum stream / connection windows, MiB   ·   + cap = 8 MiB socket ceilings"
ERROR = "Whiskers show 95% t intervals for independent trial means."


def read(root, name):
    with (root/(name+".csv")).open(encoding="utf-8") as stream:
        return list(csv.DictReader(stream))


def page(title, caption, groups="AC", rows=2, cols=2):
    fig, axes = plt.subplots(rows, cols, figsize=(13.4, 1.75+3.25*rows), squeeze=False)
    fig.subplots_adjust(top=1-1.48/fig.get_figheight(), bottom=.66/fig.get_figheight(),
                        left=.073, right=.972, wspace=.235, hspace=.54)
    fig.text(.04, 1-.41/fig.get_figheight(), title, size=19, weight="bold")
    fig.text(.04, 1-.7/fig.get_figheight(), caption, size=10.5, color="#455e70")
    fig.text(.963, 1-.4/fig.get_figheight(), "OneVPN   /   v2.1.1", size=11, ha="right", color="#455e70")
    legend = [Line2D([], [], color=STYLE[g][0], marker=STYLE[g][1], label=STYLE[g][2], lw=2) for g in groups]
    fig.legend(handles=legend, ncol=len(groups), loc="upper left", frameon=False, fontsize=11,
               bbox_to_anchor=(.033, 1-.755/fig.get_figheight()))
    for ax in axes.flat:
        ax.grid(axis="y", color="#e0e8ed", lw=.8)
        ax.set_axisbelow(True)
        ax.tick_params(length=0, pad=5)
    return fig, list(axes.flat)


def label(ax, title, unit, xlabel=""):
    ax.set_title(title, loc="left")
    ax.set_ylabel(unit)
    ax.set_xlabel(xlabel)
    ax.set_ylim(0, max(.01, ax.get_ylim()[1]*1.035))
    ax.margins(x=.08)


def save(root, name, fig, *, preview=False):
    svg = root / (name + ".svg")
    fig.savefig(svg, metadata={"Date": None})
    lines = svg.read_text(encoding="utf-8").splitlines()
    svg.write_bytes("".join(line.rstrip() + "\n" for line in lines).encode("utf-8"))
    if preview:
        fig.savefig(root/(name+".png"), dpi=96)
    plt.close(fig)


def plot(root, dest, preview, primary_only=False):
    table = read(root, "metrics")
    by = {(r["stage"], r["scene"], r["group"], r["mode"], r["direction"], int(r["flows"]),
           r["proto"], int(r["size"]), float(r["offered"]), r["metric"]): r for r in table}

    def metric(s, g, direction="d", stage="main", *, mode=None, name="mbps", n=1, proto="hy2",
               size=0, offered=0):
        row = by[stage, s, g, mode or direction, direction, n, proto, size, offered, name]
        return np.array([float(row[k]) for k in ("mean", "low", "high")])

    def bars(ax, labels, read_point, groups="AC"):
        x = np.arange(len(labels))
        width = .78/len(groups)
        for idx, g in enumerate(groups):
            values, lo, hi = np.array([read_point(g, i) for i in x]).T
            pos = x + width*(idx-(len(groups)-1)/2)
            ax.bar(pos, values, width*.91, color=STYLE[g][0])
            ax.errorbar(pos, values, yerr=np.maximum(0, [values-lo, hi-values]), fmt="none",
                        ecolor="#1d2c38", capsize=3, linewidth=1.2)
        ax.set_xticks(x, labels)

    def line(ax, x, values, g, band=False):
        mean, lo, hi = np.asarray(values).T
        color, mark, _ = STYLE[g]
        if band:
            ax.fill_between(x, np.maximum(0, lo), hi, color=color, alpha=.13)
        ax.errorbar(x, mean, yerr=None if band else np.maximum(0, [mean-lo, hi-mean]), capsize=3,
                    elinewidth=1.1, color=color, marker=mark, markersize=4 if band else 6, lw=2)

    dest.mkdir(parents=True, exist_ok=True)
    fig, axes = page("Independent HY2 transfers", SPECS+"   ·   n = 10 per condition", "ABCD")
    for ax, (title, name, direction, unit) in zip(axes, [
            ("Download", "mbps", "d", "Mbps"), ("Upload", "mbps", "u", "Mbps"),
            ("Download   /   ICMP P95", "ping_p95", "d", "ms"),
            ("Download   /   tunnel request P95", "echo_p95", "d", "ms")]):
        bars(ax, LABELS, lambda g, i: metric(PRIMARY[i], g, direction, name=name), "ABCD")
        label(ax, title, unit, "Link Mbps / idle target ms")
    save(dest, "independent", fig, preview=preview)

    if not primary_only:
        fig, axes = page("Where the larger window helps", "HY2 download   ·   Fixed RTT or bandwidth   ·   "+ERROR)
        bw = ["B100", "S3", "B300", "B400", "S7", "B750", "B1000"]
        delay = ["R20", "R50", "R100", "S7", "R200", "R250"]
        for ax, scenarios, key, title, xlabel in (
                (axes[0], bw, "rate", "Bandwidth sweep   /   150 ms", "Link Mbps"),
                (axes[1], delay, "rtt", "RTT sweep   /   500 Mbps", "Target RTT (ms)"),
                (axes[2], bw, "bdp_mib", "Bandwidth-delay product   /   150 ms", "Target BDP (MiB)")):
            for g in "AC":
                x = [float(by["main" if s in PRIMARY else "scan", s, g, "d", "d", 1, "hy2", 0, 0, "mbps"][key])
                     for s in scenarios]
                line(ax, x, [metric(s, g, stage="main" if s in PRIMARY else "scan") for s in scenarios], g)
            label(ax, title, "Mbps", xlabel)
        axes[2].axvline(8, ls="--", color="#6e8090", lw=1.2)
        axes[2].text(8.3, .93, "8 MiB", transform=axes[2].get_xaxis_transform(), color="#526c82")
        bars(axes[3], ["0%", "0.1%", "1%"], lambda g, i:
             metric(["S3","S4","S5"][i], g, stage="other" if i else "main"))
        label(axes[3], "Independent loss   /   200 Mbps, 150 ms", "Mbps", "Loss per direction")
        save(dest, "paths", fig, preview=preview)

    fig, axes = page("Goodput over time", "Each point is a mean across 10 transfers. Shading shows 95% t intervals. The first 5 s are warm-up.")
    series = read(root, "series")
    for ax, (scene, direction) in zip(axes, (("S7","d"), ("S8","d"), ("S7","u"), ("S8","u"))):
        for g in "AC":
            samples = [[float(r[k]) for k in ("mean","low","high")] for r in series
                       if (r["stage"], r["scene"], r["direction"], r["group"]) == ("main", scene, direction, g)]
            line(ax, np.arange(1, 36), samples, g, band=True)
        ax.axvspan(0, 5, color="#c0d3e4", alpha=.23)
        ax.set_xlim(0, 35.5)
        label(ax, ("Download" if direction == "d" else "Upload")+"   /   "+LABELS[PRIMARY.index(scene)], "Mbps", "Receiver time (s)")
    save(dest, "timeline", fig, preview=preview)

    fig, axes = page("Order, waiting and simultaneous load", "Independent, second direction after each gap, and simultaneous transfer   ·   "+ERROR, rows=3)
    choices = ["Solo", "0 s", "1 s", "5 s", "RTT", "Both"]
    for i, s in enumerate(PRIMARY):
        for j, (direction, prefix) in enumerate((("u", "du"), ("d", "ud"))):
            def pick(g, ix):
                mode = (direction, prefix+"0", prefix+"1", prefix+"5", prefix+"r", "bi")[ix]
                stage = ("main", "order", "wait", "wait", "wait", "order")[ix]
                return metric(s, g, direction, stage, mode=mode)
            ax = axes[2*i+j]
            bars(ax, choices, pick)
            label(ax, ("Upload" if j == 0 else "Download")+"   /   "+LABELS[i], "Mbps")
    save(dest, "order", fig, preview=preview)
    if primary_only:
        return

    fig, axes = page("Download costs and concurrency", "CPU combines both engines, 100% = one vCPU. Memory is their summed RSS. Flow counts refer to CONNECT streams.")
    for g in "AC":
        x = [metric(s, g)[0] for s in PRIMARY]
        y = [metric(s, g, name="core_pct") for s in PRIMARY]
        for (xi, (yi, lo, hi)) in zip(x, y):
            axes[0].errorbar(xi, yi, yerr=[[yi-lo],[hi-yi]], capsize=3, marker=STYLE[g][1],
                             color=STYLE[g][0], lw=1.4, ms=8)
        for ax, s in zip(axes[2:], ("S7","S8")):
            line(ax, [1, 4, 8, 16], [metric(s, g)]+[metric(s, g, stage="multi", n=n) for n in (4,8,16)], g)
            ax.set_xticks([1,4,8,16])
    axes[0].set_xlim(left=0)
    label(axes[0], "Processor use vs. goodput", "CPU (%)", "Mbps")
    bars(axes[1], LABELS, lambda g, i: metric(PRIMARY[i], g, name="rss"))
    label(axes[1], "Resident memory", "MiB", "Link Mbps / idle target ms")
    for ax, tag in zip(axes[2:], LABELS[1:]):
        label(ax, "Aggregate download   /   "+tag, "Mbps", "Concurrent streams")
    save(dest, "resources", fig, preview=preview)

    fig, axes = page("UDP delivery by requested load", "One-way application traffic   ·   200 Mbps, 150 ms   ·   1000 B   ·   n = 3 per point, intervals are exploratory", PROTOS)
    offered = [1.6,10,50,100,160,190]
    for g, offset, tag in (("A",0,"212,992 B"), ("B",1,"8 MiB")):
        for proto in PROTOS:
            for ix, name in ((0, "udp_loss"), (2, "mbps")):
                line(axes[ix+offset], offered,
                     [metric("S3", g, "udp", "udp", name=name, proto=proto, size=1000, offered=v)
                      for v in offered], proto)
        label(axes[offset], "Loss   /   "+tag+" cap", "Unreceived (%)", "Requested Mbps")
        label(axes[2+offset], "Delivered payload   /   "+tag+" cap", "Mbps", "Requested Mbps")
    for left, right in (axes[:2],axes[2:]):
        top = max(left.get_ylim()[1], right.get_ylim()[1])
        left.set_ylim(0, top)
        right.set_ylim(0, top)
    save(dest, "udp", fig, preview=preview)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, default=Path(__file__).resolve().parent/"results/v2.1.1")
    parser.add_argument("--dest", type=Path, default=Path(__file__).resolve().parents[1]/"docs/figures-v2.1.1")
    parser.add_argument("--preview", action="store_true")
    parser.add_argument("--primary-only", action="store_true", help="Draw only the completed main and sequence panels")
    opts = parser.parse_args()
    plot(opts.input, opts.dest, opts.preview, opts.primary_only)
