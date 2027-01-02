"""Read-only local diagnostics. No raw child output, config data, exceptions or identifiers."""
import contextlib
import io
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import signal
import socket
import ssl
import stat
import subprocess
import sys
import time
from urllib.parse import urlsplit

import deployment
import downloads
import exposure
import performance
import portal
import profiles
import release
import renewal
import services as svc

SCHEMA = 1
LOCAL_SECONDS, NETWORK_SECONDS, CLIENT_SECONDS = 60, 18, 2
HEADER_LIMIT = 8192
ORDER = ("fail", "warn", "unknown", "pass", "na")
LABEL = {"pass": "通过", "warn": "警告", "fail": "失败", "unknown": "无法确认", "na": "不适用"}
CLIENT_FIELDS = ("transport", "subscription", "request", "selection")
CLIENT_NAMES = ("oneclash-windows", "oneclash-android", "shadowrocket", "other")
CLIENT_METADATA = {"measured_at", "client_version", "core_version", "run_id"}
CLIENT_MAX_AGE = 24 * 3600
ADVISORY = ("cloud", "client", "inbound")
FIX = "请先运行 sudo onevpn check，核对后再决定是否修复。"


class Deadline(BaseException):
    """Library handlers catching OSError/Exception must not consume our total deadline."""


@contextlib.contextmanager
def bounded(seconds):
    if not hasattr(signal, "setitimer"):
        yield
        return

    def expire(*unused):
        raise Deadline()
    old = signal.signal(signal.SIGALRM, expire)
    alarm = signal.setitimer(signal.ITIMER_REAL, seconds)
    try:
        yield
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, old)
        if alarm[0]:
            signal.setitimer(signal.ITIMER_REAL, *alarm)


class Report:
    def __init__(self):
        self.rows = []
        self.policy = None
        self.changed_at = None

    def add(self, layer, subject, name, status, evidence, impact="", step=""):
        if status not in ORDER:
            raise ValueError()
        self.rows.append(dict(layer=layer, object=subject, name=name, status=status, evidence=evidence,
                              impact=impact or ("本项正常" if status == "pass" else "本次未覆盖"),
                              next=step or ("无需处理" if status in ("pass", "na") else FIX)))

    def test(self, layer, subject, name, probe, impact, step=FIX):
        try:
            status, text = probe()
        except (PermissionError, subprocess.TimeoutExpired, TimeoutError, NotImplementedError):
            status, text = "unknown", "权限不足或检查超时"
        except Exception:
            status, text = "fail", "校验失败，已省略原始错误"
        self.add(layer, subject, name, status, text, *(() if status in ("pass", "na") else (impact, step)))
        return status

    def section(self, layer, name, seconds, action):
        # Also suppress output from old check helpers that normally print directly.
        try:
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()), bounded(seconds):
                action()
        except Deadline:
            self.add(layer, name, "检查时限", "unknown", f"超过 {seconds} 秒", "本层未完成", "核对系统负载后重试。")
        except Exception:
            self.add(layer, name, "检查未完成", "unknown", "无法取得完整证据", "本层结论不完整", FIX)

    def result(self, version):
        rows = sorted(self.rows, key=lambda r: ORDER.index(r["status"]))
        counted = {r["status"] for r in rows if r["object"] not in ADVISORY or r["status"] != "unknown"}
        code = 1 if "fail" in counted else 3 if "unknown" in counted else 2 if "warn" in counted else 0
        core = next((r["status"] for r in rows if r["object"] == "core"), None)
        summary = {"pass": "核心进程与目标配置一致", "fail": "核心停止或运行内容不一致"}.get(core, "核心状态尚未确认")
        inbound = next((r["status"] for r in rows if r["object"] == "inbound"), None)
        summary += "，" + {"pass": "客户端报告公网连接成功", "fail": "客户端报告公网连接失败"}.get(
            inbound, "公网可达性尚未验证")
        return dict(schema=SCHEMA, version=version, exit_code=code, summary=summary, checks=rows)


def programs(app):
    managed = json.loads((svc.DATA / "managed.json").read_bytes())
    entries = managed["_programs"]
    files = [svc.APP / name for name in app.MODULES]
    nodes = json.loads((svc.LIVE / "state.json").read_bytes())["settings"]["nodes"]
    files.extend(svc.BIN / (name + ext) for name in release.packages(nodes) for ext in ("", ".sha256"))
    files.extend(portal.ROOT / name for name in portal.ASSETS)
    for path in files:
        if path.parent.is_symlink() or not path.is_file() or deployment.fingerprint(path) != entries[str(path)]:
            return "fail", "安装清单、文件内容或权限不一致"
    for path in (svc.CLI, *(svc.UNITS / name for name in svc.service_files())):
        if path.is_symlink() or path.read_text(encoding="utf-8") != managed[str(path)]:
            return "fail", "命令入口或服务定义已变化"
    return "pass", "模块、程序、静态资源、命令和服务文件与安装清单一致"


def candidate(app, cfg, cred):
    pem = app.live_pem()
    files = profiles.render(cfg, cred, pem["certificate"], pem["key"])
    if not app.matches_render(files):
        return "fail", "由当前策略和凭据重新生成的候选内容与磁盘不一致"
    return "pass", "主配置、设备配置和订阅与本版渲染一致"


def runtime(unit):
    outcome, reason = svc.runtime_state(unit)
    return {"ok": "pass", "unknown": "unknown", "stopped": "fail", "stale": "fail"}[outcome], svc.RUNTIME_ISSUES[reason]


def listeners(cfg):
    instances = {unit: svc.service_sockets(unit) for unit in (svc.WEB, svc.CORE)}
    table = svc.proc_ports()
    matched = [bool(table.get(pair, set()) & instances[svc.WEB if label == "web" else svc.CORE])
               for pair, label in svc.ports_for(cfg).items() if label != "acme"]
    if not all(instances.values()):
        return "unknown", "无法取得所有服务的套接字归属"
    return ("pass" if all(matched) else "fail"), f"已核实归属 {sum(matched)}/{len(matched)} 个主监听"


def udp(cfg):
    rows = performance.udp_observations(cfg)
    if not rows:
        return "na", "未配置 UDP 主监听"
    known = [row for row in rows if row["owner"] == "owned" and row["drops"] is not None]
    total = sum(row["drops"] for row in known)
    foreign = sum(row["owner"] == "foreign" for row in rows)
    unknown = len(rows) - len(known) - foreign
    clear = sum(row["drops"] == 0 for row in known)
    status = "warn" if total or foreign else "unknown" if unknown else "pass"
    evidence = (f"已核实 {len(known)}/{len(rows)} 个受管套接字，累计丢弃 {total}，其中 {clear} 个零丢弃。"
                f"其他进程 {foreign} 个，归属或计数未知 {unknown} 个。仅为当前套接字累计值，未测增量")
    return status, evidence


def schedule():
    timer = renewal.timer_status(svc.TIMER)
    if timer["enabled"] is None:
        return "unknown", "无法读取 systemd 定时器"
    if not timer["enabled"] or not timer["active"] or not timer["next"]:
        return "fail", "未启用、未运行或缺少下次触发计划"
    return "pass", "已启用、运行中且有下次触发计划"


def history(app, cfg):
    expires = app.expiry(app.live_pem()["certificate"])
    # Use exactly the 'check' verdict, including rate limiting, clock and pending retries.
    issue = renewal.report(svc.DATA, cfg, expires, svc.RENEW)
    record = renewal.read(svc.DATA, cfg)
    fresh = renewal.freshness(svc.DATA, cfg, record)
    seconds = ssl.cert_time_to_seconds(expires) - time.time()
    state = {"first": "待首次检查", "fresh": "未逾期", "overdue": "已逾期", "severe": "严重逾期",
             "clock": "时钟异常", "catchup": "开机补跑期", "unknown": "无法确认时效"}[fresh]
    details = f"{state}，连续失败 {record.get('failures', 0)} 次，证书剩余 {seconds/3600:.1f} 小时"
    if fresh == "unknown" and seconds > 0 and issue.startswith("没有可核验"):
        return "unknown", details
    return ("fail" if issue else "warn" if fresh == "overdue" or seconds <= renewal.WARN_HOURS * 3600 else "pass"), details


def challenge(cfg):
    if cfg.get("cert"):
        return "na", "自备证书无需本机 ACME 验证"
    port = 443 if cfg.get("challenge") == "tls" else 80
    if ("tcp", port) in svc.proc_ports():
        return "warn", f"验证端口 TCP {port} 当前被占用，可能正在验证"
    return "pass", f"未发现 TCP {port} 监听，未测试公网入站"


def network_rules(attr):
    if attr == "ufw":
        import firewall
        if firewall.pending():
            return "warn", "UFW 待确认，请在新 SSH 连接执行 sudo onevpn firewall confirm，超时自动撤销"
    rules = exposure.load(svc.LIVE)
    if not rules.get(attr):
        return "na", "未托管此类规则"
    issues = exposure.drift({attr: rules[attr]}, readonly=True)
    if not issues:
        return "pass", "受管规则与实际状态相符"
    if "unknown" in issues.values():
        return "unknown", "防火墙未运行、工具不可用或无权读取"
    if unloaded := [v.split("-", 1)[-1] for v in issues.values() if v.startswith("unloaded")]:
        return "fail", "UFW 持久配置仍在，运行规则缺失，涉及 " + "、".join(sorted(set(unloaded)))
    return "fail", "受管规则缺失、冲突或被修改"


def volume(directory):
    # A socket-activated cache need not exist yet. Only ENOENT permits
    # climbing to a parent. Never turn EACCES into an optimistic result.
    while True:
        try:
            info = directory.lstat()
        except FileNotFoundError:
            if directory == directory.parent:
                raise
            directory = directory.parent
            continue
        if not stat.S_ISDIR(info.st_mode):
            raise ValueError("磁盘检查路径不是普通目录")
        return info.st_dev, shutil.disk_usage(directory).free


def cache():
    root = downloads.directory()
    data_dev, data_free = volume(svc.DATA)
    cache_dev, cache_free = volume(root)
    state, limit = downloads.inventory(root, external=True), downloads.limit()
    reserved = state["reserved"]
    quota = limit - state["used"]
    free = cache_free - reserved - downloads.RESERVE
    capacity = max(0, min(quota - downloads.HEADER, free - downloads.HEADER, downloads.MAX_SIZE))
    space = (f"数据与缓存同卷，可用 {cache_free >> 20} MiB" if data_dev == cache_dev else
             f"数据卷可用 {data_free >> 20} MiB，缓存卷可用 {cache_free >> 20} MiB")
    status = "warn" if data_free < downloads.RESERVE or quota < 0 or free <= downloads.HEADER else "pass"
    detail = (f"{space}。缓存已计入 {state['used']} 字节，配额 {limit} 字节。"
              f"待写入 {reserved} 字节，磁盘预留 {downloads.RESERVE >> 20} MiB。"
              f"不淘汰旧包时，按当前快照单包至多 {capacity >> 20} MiB，实际以下载时校验为准")
    return status, detail


def local(report, app):
    if not sys.platform.startswith("linux") or not hasattr(os, "geteuid") or os.geteuid():
        report.add(1, "access", "检查权限", "unknown", "需要 Linux 主机的进程和私有文件读取权限",
                   "无法核实安装状态", "请在服务器上运行 sudo onevpn doctor。")
        return
    if deployment.JOURNAL.exists() or (svc.DATA / "removal.json").exists():
        report.add(1, "transaction", "未完成操作", "fail", "检测到部署或卸载进度，本次未尝试恢复",
                   "配置可能处于切换中", "请核对 sudo onevpn status 和恢复服务日志，按提示恢复或重试卸载。")
        return
    if not deployment.current():
        report.add(1, "state", "安装状态", "fail", "没有当前配置", "本机尚未完成安装", "请先预览安装计划。")
        return
    with (svc.DATA / "lock").open("rb") as lock:
        import fcntl
        try:
            fcntl.flock(lock, fcntl.LOCK_SH | fcntl.LOCK_NB)
        except BlockingIOError:
            report.add(1, "transaction", "并发操作", "unknown", "另一个事务正在执行", "尚无稳定快照", "请稍后重试。")
            return
        if deployment.JOURNAL.exists() or (svc.DATA / "removal.json").exists():
            raise RuntimeError()
        cfg, cred = app.read_state()
        report.changed_at = int(svc.LIVE.lstat().st_mtime)
        report.policy = (cfg.get("egress", "dual"), profiles.check_url(cfg) if profiles.selection(cfg)[1] else None)
        checks(report, app, cfg, cred)


def checks(report, app, cfg, cred):
    test = report.test
    files = test(1, "programs", "安装清单", lambda: programs(app), "可能运行了不同版本", "请备份并核对安装来源和定制文件。")
    rendered = test(1, "candidate", "候选与当前配置", lambda: candidate(app, cfg, cred), "下发内容可能不一致",
                    "请核对磁盘文件和版本，使用安装器 --plan 预览。")
    trusted = files == rendered == "pass"
    def validate():
        svc.validate(svc.LIVE, readonly=True)
        return "pass", "已启用的代理内核和 Caddy 均接受当前配置"
    if trusted:
        test(1, "validate", "配置解析", validate, "服务可能无法重启")
    else:
        report.add(1, "validate", "配置解析", "unknown", "文件或候选内容未确认，未调用校验程序")
    steps = ("服务可能停止或仍使用旧身份", "请核对服务定义和版本，修复后执行 sudo onevpn restart。")
    test(2, "core", "代理核心", lambda: runtime(svc.CORE), *steps)
    web = test(2, "web", "订阅服务", lambda: runtime(svc.WEB), *steps)
    test(2, "listeners", "监听归属", lambda: listeners(cfg), "部分节点可能不可用")
    def https():
        svc.https_health(cfg, cred["token"], svc.web_evidence(cfg))
        return "pass", "已核验本机 TLS、订阅正文、无效令牌和静态资源"
    def devices():
        if not cred.get("devices"):
            return "na", "没有独立设备"
        app.verify_devices(cfg, cred)
        return "pass", "独立设备的 HTTPS 订阅与各自凭据相符"
    if trusted and web == "pass":
        if test(2, "https", "本机 HTTPS", https, "客户端可能无法安全刷新订阅") == "pass":
            test(2, "devices", "独立设备", devices, "独立设备可能收到错误配置")
        else:
            report.add(2, "devices", "独立设备", "unknown", "HTTPS 核验未通过，未发送设备请求")
    else:
        report.add(2, "https", "本机 HTTPS", "unknown", "文件或服务未确认，未发送本机私密请求")
        report.add(2, "devices", "独立设备", "unknown", "未发送设备请求")
    test(2, "timer", "续期计划", schedule, "自动续期可能停止", "请核对 systemctl status onevpn-renew.timer。")
    test(2, "renewal", "证书与续期历史", lambda: history(app, cfg), "证书可能不能按期更换",
         "请运行 sudo onevpn status 查看记录，核对验证端口或外部签发工具后再续期。")
    if "ovpn" in cfg["nodes"]:
        test(2, "openvpn", "OpenVPN 独立证书", lambda: app.ovpn_status(cred["ovpn"]),
             "原生客户端可能无法建立新连接", "核对最近轮换时间，重新导入 client.ovpn。")
    test(2, "challenge", "验证端口", lambda: challenge(cfg), "下次签发可能失败", "请核对占用者和续期进程。")
    test(2, "ufw", "UFW", lambda: network_rules("ufw"), "主机入站规则可能不符",
         "请核对 ufw show added，缺失时先预览 sudo onevpn install --plan --ufw。")
    test(2, "hop", "HY2 跳跃", lambda: network_rules("hop"), "跳跃端口可能不可用",
         "请核对 nft list table inet onevpn_hy2，不要删除外部同名表。")
    def listener():
        if not svc.active(svc.DOWNLOAD_SOCKET) or not Path("/run/onevpn-download.sock").is_socket():
            return "fail", "下载套接字不可用"
        return "pass", "本机下载套接字已就绪，未触发下载"
    test(2, "download", "下载套接字", listener, "网页安装包下载可能失败", "请检查 systemctl status onevpn-download.socket。")
    test(2, "disk", "磁盘与缓存", cache, "可能无法更新安装包", "请检查 sudo onevpn cache status 和磁盘余量。")
    test(2, "udp", "UDP 统计", lambda: udp(cfg), "无法排除接收队列丢包", "请用 sudo onevpn diagnose 对比增量。")


def resolve(host):
    families = {}
    try:
        for family, _, _, _, addr in socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM):
            ip = ipaddress.ip_address(addr[0])
            if family in (socket.AF_INET, socket.AF_INET6) and ip.is_global and not ip.is_multicast:
                families.setdefault(family, addr)
    except OSError:
        pass
    return families


def direct(family, addr, target):
    # Exactly one connection to a fixed destination. Never follow a redirect
    # or use proxy environment variables. Read only a bounded response header.
    with socket.socket(family, socket.SOCK_STREAM) as raw:
        raw.settimeout(2.5)
        raw.connect(addr)
        host = target.hostname
        with ssl.create_default_context().wrap_socket(raw, server_hostname=host) as tls:
            tls.sendall(f"HEAD {target.path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode("ascii"))
            headers = bytearray()
            while len(headers) < HEADER_LIMIT:
                block = tls.recv(min(1024, HEADER_LIMIT - len(headers)))
                if not block:
                    break
                headers.extend(block)
                if b"\r\n\r\n" in headers:
                    return headers.partition(b"\r\n")[0].split()[1:2] == [b"204"]
    return False


def network(report):
    results = {socket.AF_INET: [], socket.AF_INET6: []}
    labels = {socket.AF_INET: "IPv4", socket.AF_INET6: "IPv6"}
    policy = report.policy
    selected = None
    found = 0
    for label, url, _, _ in performance.SPEED_TARGETS[:2]:
        target = urlsplit(url)
        endpoints = resolve(target.hostname)
        found += int(bool(endpoints))
        hits = 0
        paths = {}
        for family, values in results.items():
            ok, evidence = None, "DNS 无可用公网记录"
            if family in endpoints:
                try:
                    ok = direct(family, endpoints[family], target)
                    evidence = "HTTPS 204" if ok else "HTTP 响应不符"
                except OSError as error:
                    ok = False
                    evidence = "TLS 失败" if isinstance(error, ssl.SSLError) else "连接失败"
            values.append(ok)
            paths[family] = (ok, labels[family] + " " + evidence)
            hits += int(bool(ok))
        if policy and policy[1] == url:
            selected = label, paths
        report.add(3, "probe." + label.lower(), label + " 检测目标",
                   "pass" if hits else "fail" if endpoints else "unknown",
                   "VPS 直出，" + "，".join(row[1] for row in paths.values()),
                   "该目标可达" if hits else "选线探测可能超时",
                   "无需处理" if hits else "请先检查 DNS、出口和 TLS，必要时切换检测目标。")
    report.add(3, "dns", "系统 DNS", ("fail", "warn", "pass")[found],
               f"两个探测域名中 {found} 个返回公网地址", "解析正常" if found == 2 else "可能影响域名访问",
               "无需处理" if found == 2 else "请核对系统 DNS 和上游解析器。")
    for family, name in ((socket.AF_INET, "IPv4"), (socket.AF_INET6, "IPv6")):
        values = results[family]
        count = sum(v is not None for v in values)
        passed = sum(bool(v) for v in values)
        status = "na" if not count else "pass" if count == passed else "warn"
        report.add(3, "direct." + name.lower(), name + " 直出", status,
                   f"收到 {passed}/{count} 个预期响应" if count else "没有此地址族的解析结果",
                   "只代表 VPS 直出", "请对照实际代理结果和出口设置。" if status != "pass" else "无需处理。")
    if not policy:
        return
    if not policy[1]:
        report.add(3, "egress.probe", "当前出口与选线目标", "na", "本次订阅没有自动检测组")
        return
    if not selected or policy[0] not in profiles.EGRESS:
        report.add(3, "egress.probe", "当前出口与选线目标", "unknown", "无法确认当前出口或目标")
        return
    label, paths = selected
    allowed = [row for family, row in paths.items() if policy[0] in ("dual", labels[family].lower())]
    hit = any(row[0] for row in allowed)
    status = "pass" if hit else "fail" if any(row[0] is False for row in allowed) else "unknown"
    detail = f"{label} · " + "，".join(row[1] for row in allowed) + "。仅测允许地址族的 VPS 直出，未验证实际代理"
    report.add(3, "egress.probe", "当前出口与选线目标", status, detail,
               "选线目标在允许的地址族可达" if hit else "自动组的目标可能不可用",
               "请在客户端实测节点。" if hit else "请核对出口策略、DNS 和选线目标，再用客户端复测。")


def read_client(path):
    def unique(items):
        data = dict(items)
        if len(data) != len(items):
            raise ValueError()
        return data
    if path.is_symlink() or not path.is_file():
        raise ValueError()
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    with os.fdopen(os.open(path, flags), "rb") as source:
        info = os.fstat(source.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > 4096:
            raise ValueError()
        raw = source.read(4097)
    if len(raw) > 4096:
        raise ValueError()
    data = json.loads(raw.decode("utf-8"), object_pairs_hook=unique)
    required = {"schema", "client", "scope", *CLIENT_FIELDS}
    if (not isinstance(data, dict) or not required <= set(data) <= required | CLIENT_METADATA
            or type(data["schema"]) is not int or data["schema"] != SCHEMA or data["client"] not in CLIENT_NAMES
            or data["scope"] not in ("lab", "public") or any(data[k] not in ORDER for k in CLIENT_FIELDS)):
        raise ValueError()
    for field in ("client_version", "core_version"):
        if field in data and (not isinstance(data[field], str)
                              or not re.fullmatch(r"\d{1,5}\.\d{1,5}(?:\.\d{1,5})?", data[field], re.ASCII)):
            raise ValueError()
    if "measured_at" in data and (type(data["measured_at"]) is not int or not 0 < data["measured_at"] <= 253402300799):
        raise ValueError()
    if "run_id" in data and (not isinstance(data["run_id"], str) or not re.fullmatch("[0-9a-f]{16}", data["run_id"])):
        raise ValueError()
    return data


def evidence_age(data, changed_at):
    stamp = data.get("measured_at")
    if stamp is None:
        return False, "时效未知"
    age = int(time.time()) - stamp
    if age < 0:
        return False, "时间晚于服务器，请校时"
    if changed_at and stamp < changed_at:
        return False, "早于当前配置切换"
    if age > CLIENT_MAX_AGE:
        return False, "距今超过 24 小时"
    return True, f"距今 {age // 60} 分钟"


def client(report, path):
    inbound = "unknown"
    if path is None:
        report.add(4, "client", "客户端证据", "unknown", "未提供客户端结果", "无法判断设备侧连接",
                   "如需对照，请用 --client 指定匿名结果文件。")
    else:
        try:
            data = read_client(path)
        except Exception:
            report.add(4, "client.format", "客户端证据", "fail", "无法读取或不符合匿名格式",
                       "未采用客户端结论", "只提供约定字段，文件不超过 4096 字节。")
        else:
            public = data["scope"] == "public"
            fresh, age = evidence_age(data, report.changed_at)
            if public and fresh and data["transport"] in ("pass", "fail"):
                inbound = data["transport"]
            prefix = "客户端自报" if public else "隔离联调"
            meta = [age]
            if "measured_at" in data:
                meta.append(renewal.timestamp(data["measured_at"]))
            for k, name in (("client_version", "客户端"), ("core_version", "内核"), ("run_id", "测试标识")):
                if k in data:
                    meta.append(name + " " + data[k])
            report.add(4, "client.scope", "报告来源与时间", "na", " · ".join((prefix, *meta)),
                       "一次自报结果，未核实设备与服务器的关联", "请用相同测试标识核对本轮记录。"
                       if "run_id" in data else "请对照测试时间，必要时重新测量。")
            for field, name in zip(CLIENT_FIELDS, ("连接到服务器", "订阅导入", "实际代理请求", "自动选线")):
                status = data[field]
                report.add(4, "client." + field, name, status, f"{prefix} · {data['client']} · {LABEL[status]}",
                           "仅代表这次客户端测试", "请在该设备上复测。" if status in ("warn", "fail", "unknown") else "无需处理")
    report.add(4, "inbound", "公网入站", inbound,
               "仅依据近期客户端自报，未独立确认本次连接" if inbound != "unknown" else "没有时效可确认的公网客户端结果",
               "本机检查不能证明公网入站", "请在目标网络上从客户端验证。")


def diagnose(args, app):
    report = Report()
    report.section(1, "local", LOCAL_SECONDS, lambda: local(report, app))
    report.add(2, "cloud", "云安全组", "unknown", "未读取云平台配置", "无法核实公网放行规则",
               "请在云控制台对照 sudo onevpn ports。")
    if args.network:
        report.section(3, "network", NETWORK_SECONDS, lambda: network(report))
        if report.policy is None:
            report.add(3, "egress.probe", "当前出口与选线目标", "unknown", "没有可核实的配置快照，未判断代理路径")
    else:
        report.add(3, "network", "直出与 DNS", "na", "未请求联网检查",
                   "未验证外部探测目标", "如需测试请加 --network。")
    report.section(4, "client.input", CLIENT_SECONDS, lambda: client(report, args.client))
    return report.result(app.VERSION)


def run(args, app):
    if sys.platform.startswith("linux"):
        os.environ["PATH"] = "/usr/sbin:/usr/bin:/sbin:/bin"
    data = diagnose(args, app)
    if args.json:
        print(json.dumps(data, ensure_ascii=False, separators=(",", ":")))
    else:
        print(data["summary"])
        for row in data["checks"]:
            print(f"L{row['layer']}  {LABEL[row['status']]}  {row['name']}  ·  {row['evidence']}")
            if row["status"] in ("fail", "warn", "unknown"):
                print(f"    {row['impact']}。{row['next']}")
    return data["exit_code"]
