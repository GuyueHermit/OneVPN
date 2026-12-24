"""Read-only observations and opt-in socket limits. Recovery must work with just the stdlib."""
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import time

PROC = Path("/proc")
SYS = Path("/sys")
KEYS = ("rmem_max", "wmem_max")
LIMIT = 8 << 20
CONF = Path("/etc/sysctl.d/90-onevpn-udp.conf")
STATE = Path("/var/lib/onevpn/udp.json")
FIELDS = ("InDatagrams", "OutDatagrams", "InErrors", "RcvbufErrors", "SndbufErrors", "NoPorts")
UNKNOWN = "未确认"


def read(path):
    try:
        return path.read_text(encoding="utf-8").strip()
    except (OSError, UnicodeError):
        return ""


def number(s):
    return int(s) if s.isascii() and s.isdigit() else None


def run(*cmd):
    try:
        p = subprocess.run(cmd, text=True, capture_output=True, timeout=4, env={**os.environ, "LC_ALL": "C"})
        if not p.returncode:
            return p.stdout.strip()
    except (OSError, subprocess.SubprocessError, UnicodeError):
        pass
    return ""


def knobs():
    return {k: PROC / "sys/net/core" / k for k in KEYS}


def limits():
    return {k: number(read(path)) for k, path in knobs().items()}


def memory():
    m = re.search(r"^MemTotal:\s*(\d+) kB", read(PROC / "meminfo"), re.M)
    if not m:
        return None
    total = int(m[1])*1024
    for name in ("memory.max", "memory/memory.limit_in_bytes"):
        cap = number(read(SYS / "fs/cgroup" / name))
        if cap is not None:
            total = min(total, cap)
    return total


def body(values):
    return "# OneVPN managed file\n" + "".join(f"net.core.{k} = {LIMIT}\n" for k in KEYS if k in values)


def saved():
    if STATE.is_symlink() or CONF.is_symlink():
        raise ValueError("发现软链接")
    if not STATE.exists() and not CONF.exists():
        return {}
    values = json.loads(STATE.read_text())
    if (not isinstance(values, dict) or not values or
            any(k not in KEYS or type(v) is not int or not 0 < v < LIMIT for k, v in values.items())
            or CONF.read_bytes() != body(values).encode()):
        raise ValueError("受管配置已变更")
    return values


def custom(key):
    # Do not override explicit admin settings on this or the next boot.
    paths = [Path("/etc/sysctl.conf")]
    for root in (CONF.parent, Path("/run/sysctl.d"), Path("/usr/local/lib/sysctl.d"), Path("/usr/lib/sysctl.d")):
        paths.extend(root.glob("*.conf"))
    return any(p != CONF and re.search(r"(?m)^\s*-?net[./]core[./](" + key + r"|\*)\s*=", read(p))
               for p in paths)


def plan(cfg):
    if not set(cfg.get("nodes", ())).intersection(("hy2", "tuic")):
        return {}, "未启用 Hysteria 2 或 TUIC"
    try:
        if saved():
            return {}, "已有受管配置，保留实时值"
    except (ValueError, OSError):
        return {}, "同名文件或记录已变化，保留原状"
    values = limits()
    if None in values.values():
        return {}, "无法读取完整参数"
    if min(values.values()) >= LIMIT:
        return {}, "上限已充足"
    if (memory() or 0) < 1 << 30:
        return {}, "可确认的内存不足 1 GiB"
    try:
        vm = subprocess.run(["systemd-detect-virt", "--container"], capture_output=True, timeout=3)
        if vm.returncode != 1 or vm.stdout.strip() != b"none":
            return {}, "容器环境或隔离状态未知"
        if any(not os.access(path, os.W_OK) or os.statvfs(path).f_flag & os.ST_RDONLY for path in knobs().values()):
            return {}, "只读或权限不足"
        delta = {k: v for k, v in values.items() if 0 < v < LIMIT and not custom(k)}
    except (OSError, subprocess.SubprocessError, AttributeError):
        return {}, "系统不支持或权限不足"
    return delta, "、".join(f"{k} {v} → {LIMIT}" for k, v in delta.items()) or "已存在用户配置"


def set_value(key, value):
    path = knobs()[key]
    path.write_text(str(value)+"\n", encoding="ascii")
    if number(read(path)) != value:
        raise OSError(f"无法确认 net.core.{key}")


def undo(values):
    """Conditional undo is also safe to repeat after a crash."""
    if not values or not STATE.exists():
        return
    if (STATE.is_symlink() or CONF.is_symlink() or json.loads(STATE.read_text()) != values or
            (CONF.exists() and CONF.read_bytes() != body(values).encode())):
        raise RuntimeError("UDP 配置已被修改，保留现场。")
    for k, old in values.items():
        if number(read(knobs()[k])) == LIMIT:
            set_value(k, old)
    CONF.unlink(missing_ok=True)
    STATE.unlink()


def apply(values):
    if not values:
        return False
    import deployment
    try:
        if saved() or any(limits()[k] != v or custom(k) for k, v in values.items()):
            print("UDP 参数已变更，跳过。")
            return False
        deployment.atomic(STATE, json.dumps(values))
        deployment.atomic(CONF, body(values), 0o644)
        for k in values:
            if limits()[k] != values[k]:
                raise OSError("应用期间参数已改变")
            set_value(k, LIMIT)
    except BaseException as exc:
        undo(values)
        if not isinstance(exc, (OSError, ValueError)):
            raise
        print(f"UDP 上限未应用，已撤销本次修改。{exc}")
        return False
    print("已提高 Socket 上限。仅对新申请的缓冲区生效。")
    return True


def restore(preview=False):
    try:
        values = saved()
    except (ValueError, OSError):
        print(f"已保留用户修改或无法确认归属的文件，请核对 {CONF} 和 {STATE}。")
        return
    if not values:
        print("没有受管 UDP 参数。")
        return
    for k, v in values.items():
        print(k, f"{LIMIT} → {v}" if limits()[k] == LIMIT else "保留实时值（已变更或不可读）")
    if not preview:
        undo(values)
        print("已移除受管 UDP 配置，保留其他系统设置。")


def counters():
    lines = [s.split()[1:] for s in read(PROC / "net/snmp").splitlines() if s.startswith("Udp:")]
    v4 = dict(zip(*lines)) if len(lines) == 2 else {}
    v6 = {s[4:]: v for s, v in (row.split() for row in read(PROC / "net/snmp6").splitlines()
                                if row.startswith("Udp6") and len(row.split()) == 2)}
    return {prefix: {k: number(table.get(k, "")) for k in FIELDS}
            for prefix, table in (("Udp", v4), ("Udp6", v6))}


def sample():
    boot = read(PROC / "sys/kernel/random/boot_id")
    return boot, counters()


def delta(before, after):
    old, new = before[1], after[1]
    def diff(a, b):
        if not before[0] or before[0] != after[0] or a is None or b is None or b < a:
            return None
        return b-a
    return {p: {k: diff(old[p][k], new[p][k]) for k in FIELDS} for p in new}


def show(table):
    for p, stats in table.items():
        print(p, "  ".join(f"{k}={v if v is not None else '?'}" for k, v in stats.items()))


def sockets(cfg):
    for proto in ("hy2", "tuic", "ss"):
        if proto not in cfg.get("nodes", ()):
            continue
        port = cfg["ports"][proto]
        out = run("ss", "-Huanm", "sport", "=", ":" + str(port))
        matches = re.findall(r"skmem:\(r(\d+),rb(\d+),t(\d+),tb(\d+),[^)]*?,d(\d+)\)", out)
        if not matches:
            print(f"{proto} UDP/{port}  套接字内存和丢弃数未确认")
        for r, rb, t, tb, drops in matches[:8]:
            print(f"{proto} UDP/{port}  接收 {r}/{rb}  发送 {t}/{tb} 字节  累计 drops={drops}（按端口观察）")


def devices():
    print("虚拟化", run("systemd-detect-virt") or UNKNOWN)
    seen = set()
    for family in ("4", "6"):
        try:
            routes = json.loads(run("ip", "-j", "-" + family, "route", "show", "default"))
            names = {i["dev"] for route in routes for i in [route, *route.get("nexthops", [])] if i.get("dev")}
        except (ValueError, TypeError, AttributeError):
            names = None
        print("IPv" + family + " 默认路由", UNKNOWN if names is None else "、".join(sorted(names)) or "主表无默认路由")
        for dev in sorted((names or set()) - seen):
            if not re.fullmatch(r"[a-zA-Z0-9_.:-]{1,15}", dev):
                continue
            seen.add(dev)
            base = SYS / "class/net" / dev
            print(dev, "MTU", read(base / "mtu") or UNKNOWN, "qdisc", run("tc", "qdisc", "show", "dev", dev) or UNKNOWN)
            features = run("ethtool", "-k", dev)
            for key in ("tx-udp-segmentation", "generic-receive-offload", "rx-udp-gro-forwarding", "rx-gro-list"):
                value = re.search("^" + key + r":\s*(on|off)(.*)$", features, re.M)
                detail = UNKNOWN
                if value:
                    detail = ("已开" if value[1] == "on" else "关闭") + ("，固定" if "[fixed]" in value[2] else "，可配置")
                print(" ", key, detail)
            print("  网卡累计", *(k+"="+(read(base / "statistics" / k) or "?")
                                   for k in ("rx_errors", "tx_errors", "rx_dropped", "tx_dropped")))
    print("设备开关仅反映内核报告的能力。QUIC 实际使用 GSO/GRO 或批量收发情况未确认。")


def status(cfg, managed_kernel):
    import bbr
    import kernel
    import profiles
    algo = bbr.current()
    print("TCP", algo, "BBR 版本", kernel.version() if algo == "bbr" else "未使用或未知",
          "内核", platform.release(), "OneVPN 管理", managed_kernel)
    display_limits()
    show_capacity()
    print("上限与实际 Socket 内存不同，Linux 可能报告双倍记账值。")
    nodes = cfg.get("nodes", ())
    print("QUIC（按发布配置，实际客户端未确认）", ", ".join(n for n in nodes if n in ("hy2", "tuic")) or ("无" if nodes else UNKNOWN))
    if "hy2" in nodes:
        print("Hysteria 2  未指定带宽，服务端与配套 Mihomo 默认自适应 BBR。接收流/连接窗口初始及上限 8/20 MiB。")
        print("可选 mihomo-bdp.yaml 仅将客户端上限提高到 32/80 MiB，初始值不变。客户端实际采用情况未确认。")
    if "tuic" in nodes:
        print("TUIC v5  服务端与订阅均为 bbr。流/连接接收窗口自动调节，服务端 2/3 至 6/15 MiB，"
              "配套 Mihomo 1.5/6.4 至 15/64 MiB。运行时窗口未确认。")
    print("代理出口策略", profiles.EGRESS[cfg.get("egress", "dual")] if cfg else UNKNOWN)
    devices()
    print("本网络命名空间 UDP 累计值（? 表示未知）")
    show(counters())
    sockets(cfg)


def display_limits():
    try:
        owned = saved()
    except (OSError, ValueError):
        owned = None
    for k, v in limits().items():
        label = UNKNOWN if owned is None else ("受管" if k in owned else "非受管")
        if owned and k in owned and v != LIMIT:
            label += "，实时值已变化"
        print("net.core." + k, v if v is not None else UNKNOWN, "字节", label)


def show_capacity():
    total = memory()
    print("内存上限 MiB", total // (1 << 20) if total else UNKNOWN)
    for resource in ("cpu", "memory"):
        match = re.search(r"^some avg10=([\d.]+)", read(PROC / "pressure" / resource), re.M)
        print(resource, "系统压力 PSI some avg10", match[1] if match else UNKNOWN)


def softnet():
    rows = read(PROC / "net/softnet_stat").splitlines()
    try:
        return [int(row.split()[1], 16) for row in rows] or None
    except (IndexError, ValueError):
        return None


def diagnose(cfg, seconds):
    first = sample()
    queued = softnet()
    print(f"被动采样 {seconds} 秒，不发送测速流量。", flush=True)
    start = time.monotonic()
    time.sleep(seconds)
    last = sample()
    changes = delta(first, last)
    print(f"实际间隔 {time.monotonic() - start:.2f} 秒。以下为当前网络命名空间的计数增量。")
    show(changes)
    display_limits()
    show_capacity()
    now = softnet()
    if (last[0] and first[0] == last[0] and queued and now and len(queued) == len(now)
            and all(y >= x for x, y in zip(queued, now))):
        dropped = sum(now) - sum(queued)
        print("[建议关注]" if dropped else "[正常]", "所有协议 softnet 丢弃增量", dropped)
    else:
        print("[无法确认] softnet 丢弃增量")
    sockets(cfg)
    for p, row in changes.items():
        r, s = row["RcvbufErrors"], row["SndbufErrors"]
        if r or s:
            print(f"[检测到问题] {p} 本地缓冲区错误增加。核对端口、CPU 和内存后可预览 performance apply --plan。")
        if row["InErrors"] or row["NoPorts"]:
            print(f"[建议关注] {p} 入站错误或无监听端口计数增加。检查监听与其他应用。")
        if None in row.values():
            print(f"[无法确认] {p} 计数缺失、重置或启动标识变化。")
        elif not r and not s:
            if row["InDatagrams"] or row["OutDatagrams"]:
                print(f"[正常] {p} 采样期间有流量，未观察到缓冲区错误增加。")
            else:
                print(f"[无法确认] {p} 无数据报活动，建议在有流量时复测。")
    print("统计包含其他应用，InErrors 可能与子项重叠。计数不代表公网丢包率或 OneVPN 独占丢包。")
