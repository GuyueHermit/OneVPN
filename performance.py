"""Read-only observations and opt-in socket limits. Recovery must work with just the stdlib."""
import json
import os
from pathlib import Path
import platform
import re
import secrets
import stat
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


def body(values, nonce=""):
    marker = f"# transaction {nonce}\n" if nonce else ""
    return "# OneVPN managed file\n" + marker + "".join(f"net.core.{k} = {LIMIT}\n" for k in KEYS if k in values)


def boot_id():
    return read(PROC / "sys/kernel/random/boot_id")


def present(path):
    try:
        mode = path.lstat().st_mode
    except FileNotFoundError:
        return False
    if not stat.S_ISREG(mode):
        raise ValueError(f"拒绝处理软链接或非常规文件 {path}")
    return True


def originals(values):
    return (type(values) is dict and bool(values) and
            all(k in KEYS and type(v) is int and 0 < v < LIMIT for k, v in values.items()))


def record():
    """Read and validate the journal without repairing or acquiring a write lock."""
    if not present(STATE):
        if present(CONF):
            raise ValueError("只有同名配置，缺少原始参数记录")
        return None
    data = json.loads(STATE.read_text(encoding="utf-8"))
    if originals(data):
        # A flat 2.1.0 record has no intent marker. Require the exact legacy file.
        data = dict(schema=2, phase="legacy", before=data, armed=list(data), boot="", nonce="")
    elif (not isinstance(data, dict) or set(data) != {"schema", "phase", "before", "armed", "boot", "nonce"}
          or data["schema"] != 2 or not originals(data["before"]) or not isinstance(data["boot"], str)
          or not isinstance(data["nonce"], str) or not isinstance(data["armed"], list)
          or data["phase"] not in ("pending", "applying", "committed", "restoring", "unlinking")
          or data["armed"] != list(data["before"])[:len(data["armed"])]
          or (data["phase"] == "pending" and data["armed"])
          or (data["phase"] == "committed" and data["armed"] != list(data["before"]))
          or not (re.fullmatch("[0-9a-f]{32}", data["nonce"]) or
                  (not data["nonce"] and data["phase"] in ("restoring", "unlinking")))):
        raise ValueError("无法识别 UDP 记录")
    if present(CONF):
        if CONF.read_bytes() != body(data["before"], data["nonce"]).encode():
            raise ValueError("持久化配置被修改或不属于该事务")
    elif data["phase"] not in ("pending", "unlinking"):
        raise ValueError("持久化配置缺失，无法区分手工删除和旧版中断")
    return data


def incomplete(data):
    return bool(data and data["phase"] not in ("legacy", "committed"))


def guidance(data):
    changed = data["boot"] and data["boot"] != boot_id()
    return (f"UDP 调整未完成（{data['phase']}" + ("，曾重启" if changed else "") +
            "）。请运行 sudo onevpn performance restore 恢复，或运行 apply 恢复后重新评估。")


def conflict(exc):
    return f"保留现场，无法确认归属（{exc}）。请核对 {CONF} 和 {STATE}。"


def notice(deployment_only=False):
    import deployment
    try:
        if deployment.JOURNAL.exists():
            print("软件部署事务尚未完成，相关 UDP 调整须随部署恢复。请检查 onevpn-recover.service。")
        if deployment_only:
            return
        data = record()
    except PermissionError:
        print("权限不足，无法核对部署和 UDP 调整记录。请用 sudo 复查。")
        return
    except (ValueError, OSError) as exc:
        print(conflict(exc))
        return
    if incomplete(data):
        print(guidance(data))


def saved():
    data = record()
    if incomplete(data):
        raise ValueError(guidance(data))
    return data["before"] if data else {}


def custom(key):
    # Do not override explicit admin settings on this or the next boot.
    paths = [Path("/etc/sysctl.conf")]
    for root in (CONF.parent, Path("/run/sysctl.d"), Path("/usr/local/lib/sysctl.d"), Path("/usr/lib/sysctl.d")):
        paths.extend(root.glob("*.conf"))
    return any(p != CONF and re.search(r"(?m)^\s*-?net[./]core[./](" + key + r"|\*)\s*=", read(p))
               for p in paths)


def plan(cfg, protected=()):
    try:
        data = record()
        if incomplete(data):
            return {}, guidance(data)
        if data:
            return {}, "已有受管配置，保留实时值"
    except (ValueError, OSError) as exc:
        return {}, conflict(exc)
    if not set(cfg.get("nodes", ())).intersection(("hy2", "tuic")):
        return {}, "未启用 Hysteria 2 或 TUIC"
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
        delta = {k: v for k, v in values.items() if k not in protected and 0 < v < LIMIT and not custom(k)}
    except (OSError, subprocess.SubprocessError, AttributeError):
        return {}, "系统不支持或权限不足"
    return delta, "、".join(f"{k} {v} → {LIMIT}" for k, v in delta.items()) or "已存在用户配置"


def set_value(key, value):
    path = knobs()[key]
    path.write_text(str(value)+"\n", encoding="ascii")
    if number(read(path)) != value:
        raise OSError(f"无法确认 net.core.{key}")


def save(data, phase):
    import deployment
    data["phase"] = phase
    deployment.atomic(STATE, json.dumps(data), 0o600, phase == "pending")


def remove(path):
    import deployment
    path.unlink()
    if os.name == "posix":
        deployment.sync(path.parent)


def rollback_keys(data):
    # sysctl.d may have loaded *all* managed parameters on a subsequent boot.
    if not present(CONF):
        return ()
    if data["boot"] != boot_id():
        return tuple(data["before"])
    return tuple(data["armed"])


def revert(data):
    """Called under the same lock as deployment. Keep a retryable state until both unlinks."""
    if data != record():
        raise ValueError("恢复期间记录已变化")
    if present(CONF):
        armed = rollback_keys(data)
        if data["phase"] != "unlinking" or data["boot"] != boot_id():
            save(data, "restoring")
            for key in armed:
                if record() != data:
                    raise ValueError("恢复期间配置已变化")
                now = limits()[key]
                if now is None:
                    raise OSError(f"无法核对 net.core.{key}，暂缓恢复")
                if now == LIMIT:
                    set_value(key, data["before"][key])
                elif now != data["before"][key]:
                    print(f"{key} 实时值已变化，保留 {now}。")
            if data != record():
                raise ValueError("恢复期间配置已变化")
            save(data, "unlinking")
        if data != record():
            raise ValueError("清理期间记录已变化")
        remove(CONF)
    if data != record() or present(CONF):
        raise ValueError("清理期间出现其他配置")
    remove(STATE)


def undo(values, nonce=None):
    """Roll back only the adjustment made by this installation, including legacy logs."""
    try:
        data = record()
        if data and values:
            if data["before"] != values or (nonce is not None and data["nonce"] != nonce):
                raise ValueError("回滚事务与现存记录不匹配")
            revert(data)
    except ValueError as exc:
        # Never prevent a software rollback just because the admin edited sysctl.d.
        print(conflict(exc))


def recover(protected=None):
    """Finish interrupted standalone operations before planning a new write."""
    try:
        data = record()
        if incomplete(data):
            print(guidance(data))
            revert(data)
            # A new apply in the same command must not immediately raise a value
            # we just left untouched because another writer changed it.
            if protected is not None:
                current = limits()
                protected.update(k for k, v in data["before"].items() if current[k] != v)
                if protected:
                    print("本次跳过外部变更的参数", "、".join(sorted(protected)))
            print("已撤销上次未完成的 UDP 调整。")
    except ValueError as exc:
        print(conflict(exc))
        return False
    return True


def apply(values, nonce=None):
    if not values:
        return False
    import deployment
    if not originals(values):
        raise ValueError("原始参数无效")
    data = dict(schema=2, phase="pending", before=values, armed=[], boot=boot_id(),
                nonce=nonce or secrets.token_hex(16))
    try:
        if record() or any(limits()[k] != v or custom(k) for k, v in values.items()):
            print("UDP 参数已变更，跳过。")
            return False
        save(data, "pending")
        deployment.atomic(CONF, body(values, data["nonce"]), 0o644, True)
        for k in values:
            if limits()[k] != values[k] or custom(k) or data != record():
                raise OSError("应用期间参数或文件已改变")
            data["armed"].append(k)
            save(data, "applying")
            if limits()[k] != values[k] or data != record():
                raise OSError("写入前参数或文件已改变")
            set_value(k, LIMIT)
        if data != record() or any(limits()[k] != LIMIT for k in values):
            raise OSError("提交前 UDP 配置校验失败")
        save(data, "committed")
    except BaseException as exc:
        undo(values, data["nonce"])
        if not isinstance(exc, (OSError, ValueError)):
            raise
        print(f"UDP 上限未应用。{exc}")
        return False
    print("已提高 Socket 上限。仅对新申请的缓冲区生效。")
    return True


def restore(preview=False):
    try:
        data = record()
        if not data:
            print("没有受管 UDP 参数。")
            return
        if incomplete(data):
            print(guidance(data))
        for k in rollback_keys(data):
            v = data["before"][k]
            print(k, f"{LIMIT} → {v}" if limits()[k] == LIMIT else "保留实时值（已变更或不可读）")
        if not preview:
            revert(data)
            print("已移除受管 UDP 配置，保留其他系统设置。")
    except (ValueError, OSError) as exc:
        print(conflict(exc))
        if not preview and isinstance(exc, OSError):
            raise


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


def listeners(cfg):
    """Use the same transport map as deployment. No hop range is a bound socket."""
    import services
    if not cfg or not cfg.get("nodes"):
        return {}
    try:
        return services.ports_for(cfg)
    except (ValueError, KeyError, TypeError):
        return {}


def core_inodes():
    import services
    try:
        return services.service_sockets(services.CORE) or None
    except (OSError, ValueError, subprocess.SubprocessError):
        return None


def transports(cfg):
    import services
    configured = listeners(cfg)
    owners = core_inodes() if configured else None
    try:
        table = services.proc_ports() if configured else {}
    except (OSError, ValueError, IndexError):
        table = None

    def observed(net, name):
        pair = next((pair for pair, target in configured.items() if pair[0] == net and target == name), None)
        if not pair:
            return "disabled"
        if table is None or owners is None:
            return "unknown"
        current = table.get(pair, set())
        return "owned" if current & owners else "foreign" if current else "missing"

    quic = [name for name in ("hy2", "tuic") if observed("udp", name) != "disabled"]
    if observed("udp", "naive") != "disabled":
        quic.append("Naive QUIC")
    return {"quic": quic, "naive_https": observed("tcp", "naive"), "naive_quic": observed("udp", "naive"),
            "web_h3": bool(cfg.get("web_h3")), "client_transport": "unknown"}


def udp_observations(cfg):
    udp = {port: name for (net, port), name in listeners(cfg).items() if net == "udp"}
    if not udp:
        return []
    owners = core_inodes()
    result = []
    seen = set()
    for family in (4, 6):
        # -O keeps socket memory on the same line as its inode. Never infer ownership from the port.
        output = run("ss", "-HulnmeO", "-" + str(family))
        for line in output.splitlines():
            row = line.split()
            if len(row) < 5 or row[0] != "UNCONN":
                continue
            port = number(row[3].rsplit(":", 1)[-1])
            if port not in udp:
                continue
            seen.add(port)
            mem = re.search(r"skmem:\(r(\d+),rb(\d+),t(\d+),tb(\d+),[^)]*?,d(\d+)\)", line)
            inode = re.search(r"\bino:(\d+)\b", line)
            owner = ("unknown" if not owners or not inode else "owned" if inode[1] in owners else "foreign")
            rx, rb, tx, tb, drops = map(int, mem.groups()) if mem else (None,)*5
            result.append(dict(protocol=udp[port], port=port, family=family, owner=owner,
                               rx=rx, rx_limit=rb, tx=tx, tx_limit=tb, drops=drops))
    for port in sorted(udp.keys() - seen):
        result.append(dict(protocol=udp[port], port=port, family=None, owner="unknown",
                           rx=None, rx_limit=None, tx=None, tx_limit=None, drops=None))
    return result


def sockets(cfg):
    rows = udp_observations(cfg)
    if not rows and cfg and not listeners(cfg):
        print("UDP 监听清单未确认")
    labels = {"unknown": "按端口观察，进程归属未确认", "owned": "已核实核心进程", "foreign": "其他进程"}
    for row in rows:
        proto = "Naive QUIC" if row["protocol"] == "naive" else row["protocol"]
        label = f"{proto} UDP/{row['port']} IPv{row['family'] or '?'}"
        if row["drops"] is None:
            print(label, "套接字内存和丢弃数未确认")
        else:
            print(label, f"接收 {row['rx']}/{row['rx_limit']}  发送 {row['tx']}/{row['tx_limit']} 字节"
                         f"  累计 drops={row['drops']}（{labels[row['owner']]}）")


def network_startup():
    """Inspect ifupdown and both Ubuntu Netplan backends, without reading private network files."""
    units = ("networking.service", "systemd-networkd-wait-online.service", "NetworkManager-wait-online.service")
    start, end = "ExecMainStartTimestampMonotonic", "ExecMainExitTimestampMonotonic"
    details = run("systemctl", "show", "--no-pager", "-p", f"Id,LoadState,ActiveState,Result,{start},{end}", *units)
    for block in details.split("\n\n"):
        fields = dict(line.split("=", 1) for line in block.splitlines() if "=" in line)
        unit = fields.get("Id")
        if unit not in units or fields.get("LoadState") != "loaded":
            continue
        a, b = number(fields.get(start, "")), number(fields.get(end, ""))
        elapsed = (b-a)/1e6 if a and b and b >= a else None
        failed = fields.get("ActiveState") == "failed" or fields.get("Result") == "timeout"
        if elapsed is not None or failed:
            print("最近一次网络启动任务", unit, f"{elapsed:.1f} 秒" if elapsed is not None else UNKNOWN)
        if failed or (elapsed is not None and elapsed >= 30):
            print("[建议关注] 网络启动失败或等待较长。请核对 DHCP、地址族和必需网卡。查看 journalctl -b -u", unit)


def devices():
    print("虚拟化", run("systemd-detect-virt") or UNKNOWN)
    network_startup()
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
    details = transports(cfg)
    print("节点 QUIC（配置启用）", "、".join(details["quic"]) or ("无" if listeners(cfg) else UNKNOWN))
    labels = {"unknown": UNKNOWN, "owned": "已核实核心监听", "missing": "未监听",
              "foreign": "其他进程占用", "disabled": "未启用"}
    print("Naive HTTPS", labels[details["naive_https"]], " · Naive QUIC", labels[details["naive_quic"]])
    print("网页 HTTP/3", ("启用" if details["web_h3"] else "关闭") if cfg else UNKNOWN,
          " · 客户端当前使用的传输方式未确认。")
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


# One request per target, no redirects. The transfer test is deliberately small.
SPEED_TARGETS = (
    ("Google", "https://www.gstatic.com/generate_204", 204, 0),
    ("Cloudflare", "https://cp.cloudflare.com/generate_204", 204, 0),
    ("Apple", "https://www.apple.com/library/test/success.html", 200, 68),
    ("Cloudflare 下载", "https://speed.cloudflare.com/__down?bytes=1048576", 200, 1048576),
)


def probe(target, family, port=None):
    label, url, status, size = target
    args = ["curl", "-q", "--silent", "--connect-timeout", "4", "--max-time", "12",
            "--max-filesize", str(max(1024, size)), "--output", os.devnull,
            "--write-out", "%{http_code} %{size_download} %{time_starttransfer} %{time_total}"]
    if port is not None:
        if not 1 <= port <= 65535:
            raise ValueError("无效的本机 HTTP 代理端口")
        args.extend(["--noproxy", "", "--proxy", f"http://127.0.0.1:{port}"])
    else:
        args.extend(["--noproxy", "*"])
        args.extend({"ipv4": ["-4"], "ipv6": ["-6"], "dual": []}[family])
    try:
        result = subprocess.run([*args, url], capture_output=True, timeout=15, check=False)
        if result.returncode:
            print(f"{label} 请求失败，curl 错误码 {result.returncode}")
            return None
        code, count, ttfb, total = result.stdout.split()
        if int(code) != status or int(count) != size:
            print(f"{label} 响应不符，HTTP {int(code)}，收到 {int(count)} 字节")
            return None
        ms, elapsed = float(ttfb) * 1000, float(total)
        if not 0 <= ms <= elapsed * 1000 or elapsed <= 0:
            raise ValueError
    except (OSError, ValueError, subprocess.TimeoutExpired):
        print(f"{label} 超时或无法读取 curl 结果")
        return None
    detail = f"，1 MiB 全程 {elapsed:.2f} s，{size * 8 / elapsed / 1e6:.2f} Mbps" if size >= 1048576 else ""
    print(f"{label} 首字节 {ms:.0f} ms{detail}", flush=True)
    return ms


def connectivity(family, url):
    """Compare the configured 204 endpoint with a second one, only on explicit request."""
    print(f"VPS 直出（{family}）将各访问一次 Google 和 Cloudflare，未测试客户端到 VPS 的链路。", flush=True)
    targets = sorted(SPEED_TARGETS[:2], key=lambda item: item[1] != url)
    primary, other = targets
    print("当前自动组检测目标  " + primary[0] if url else "当前订阅未开启自动检查组。")
    first, second = [probe(t, family) is not None for t in targets]
    if first and second:
        print("两个目标均可用。若客户端仍全部超时，请核对客户端日志、服务器入站端口及本地网络。")
    elif not first and not second:
        print("两个目标均失败，请检查 VPS 出口、DNS 和 TLS。")
    elif url and not first:
        print(f"{other[0]} 可用，可用 sudo onevpn subscription --probe {other[0].lower()} 切换检测目标后刷新订阅。")
    else:
        print("仅有一个目标可达，请核对失败站点的网络路径。")
    return first and second


def speed(family="dual", port=None):
    from statistics import median
    if port is None:
        if family not in ("ipv4", "ipv6", "dual"):
            raise ValueError("无法确定出口策略，已跳过主动测速。")
        print(f"服务器直出（{family}），不包含客户端到 VPS 的路径。")
    else:
        print(f"经本机 HTTP 代理端口 {port}，请固定节点并确认各目标走同一条代理线路。")
    print("将访问 Google、Cloudflare、Apple，含一次 1 MiB 下载。", flush=True)
    times = [probe(t, family, port) for t in SPEED_TARGETS[:-1]]
    valid = [n for n in times if n is not None]
    summary = f"，首字节中位数 {median(valid):.0f} ms" if valid else ""
    print(f"轻量探测成功 {len(valid)}/{len(times)}{summary}")
    downloaded = probe(SPEED_TARGETS[-1], family, port)
    print("短下载含连接开销。低延迟不保证高吞吐，单次失败也可能源于目标站限制。")
    if not valid or downloaded is None:
        raise RuntimeError("测速不完整，请检查出口、DNS 和目标可用性。")


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description="通过本机 HTTP 代理进行多目标测速，不改变节点或规则")
    parser.add_argument("--proxy-port", type=int, required=True)
    try:
        speed(port=parser.parse_args().proxy_port)
    except (RuntimeError, ValueError) as exc:
        parser.exit(1, str(exc) + "\n")
