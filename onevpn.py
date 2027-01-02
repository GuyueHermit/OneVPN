#!/usr/bin/env python3
"""OneVPN command-line entry point, run via install.sh or the installed onevpn wrapper."""
import argparse
import contextlib
import copy
from dataclasses import dataclass
import errno
import hashlib
import ipaddress
import json
import os
import platform
from pathlib import Path
from typing import Optional
import re
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import ssl

import bbr
import certs
import deployment
import downloads
import exposure
import firewall as fw
import kernel
import performance
import portal
import profiles as p
import release
import removal
import renewal
import services as svc
from services import APP, BIN, DATA, LIVE, CLI, UNITS, WEB, CORE, TIMER, RENEW, MARKER

SOURCE = Path(__file__).resolve().parent
VERSION = "v2.8.4"
MODULES = ("portal.py", "profiles.py", "core.py", "release.py", "services.py", "certs.py", "bbr.py", "kernel.py",
           "deployment.py", "performance.py", "exposure.py", "firewall.py", "downloads.py", "renewal.py", "removal.py",
           "doctor.py", "onevpn.py")
# Keep existing custom menu numbers independent of the lite preset.
CUSTOM_ORDER = tuple(dict.fromkeys(("hy2", "reality", "trojan", "ss",
                                    *(n for n in p.PROTOCOLS if n != "xhttp"), "xhttp")))
POLICY_KEYS = ("health_check", "ads", "allow_domain", "remove_domain", "clear_allowlist", "probe", "hy2_client",
               "client_ipv6")


class Parser(argparse.ArgumentParser):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, allow_abbrev=False, **kwargs)


def parser():
    cli = Parser(prog="onevpn", description="管理个人 VPN 和 Mihomo 订阅")
    cmds = cli.add_subparsers(dest="action")
    deploy = cmds.add_parser("install", help="初次安装或更新，默认复用现有密钥及设置", prog="bash OneVPN.sh")
    for target in (cli, deploy):
        target.add_argument("--version", action="version", version="OneVPN " + VERSION)
    deploy.add_argument("--host", help="已解析的域名或公网 IPv4")
    deploy.add_argument("--email", help="可选的 Let's Encrypt 账户邮箱")
    deploy.add_argument("--accept-tos", action="store_true", help="同意 Let's Encrypt 服务条款")
    deploy.add_argument("--cert", help="自备 PEM 证书完整链的绝对路径，需同时传入 --key")
    deploy.add_argument("--key", help="自备 PEM 私钥的绝对路径")
    deploy.add_argument("--acme", action="store_true", help="从自备证书切换到自动签发")
    deploy.add_argument("--mode", choices=("recommended", "lite", "full", "custom"),
                        help="新装推荐 5 个协议（含 NaiveProxy），lite 精简 2 个，full 全部 14 个。升级保留当前协议")
    naive = deploy.add_mutually_exclusive_group()
    naive.add_argument("--naive", action="store_true", help="为现有协议增加 Naive HTTPS 和 QUIC（OneClash、FlClash 0.9.7+ 或 Mihomo 1.19.36+）")
    naive.add_argument("--no-naive", action="store_true", help="停用 NaiveProxy，删除专用监听和密码，链接不变")
    subscription = cmds.add_parser("subscription", help="查看或修改订阅策略，不重启代理核心")
    subscription.add_argument("--plan", action="store_true", help="预览订阅策略和容量，不写入")
    for target in (deploy, subscription):
        target.add_argument("--health-check", metavar="default|off|all|列表",
                            help="订阅后台检查。default 只测推荐协议，off 仅手选，all 测可用节点，或指定 reality,hy2 等")
        target.add_argument("--probe", choices=p.CHECK_URLS, help="自动组检测网址，默认 google")
        target.add_argument("--client-ipv6", choices=p.CLIENT_IPV6,
                            help="客户端 IPv6 策略。新装 auto，旧用户保持原行为，legacy 恢复跟随 VPS 出口")
        target.add_argument("--hy2-client", choices=("auto", "fixed"),
                            help="Clash 的 HY2 端口。auto 跟随服务端跳跃设置，fixed 只用主端口。保留服务端规则")
        target.add_argument("--ads", choices=("on", "off"), help="订阅广告过滤，默认开启")
        target.add_argument("--allow-domain", action="append", default=[], metavar="域名",
                            help="添加广告过滤例外，包括子域名，匹配后交给 OneVPN 组。可重复指定")
        target.add_argument("--remove-domain", action="append", default=[], metavar="域名",
                            help="撤销广告过滤例外。可重复指定")
        target.add_argument("--clear-allowlist", action="store_true", help="清空广告过滤例外")
    deploy.add_argument("--only", help="自定义协议，用逗号分隔。all 表示全部。支持 " + ",".join(p.PROTOCOLS))
    deploy.add_argument("--port", action="append", default=[], metavar="NAME=PORT",
                        help="固定指定端口，如 --port web=7443。新装节点随机分配，订阅优先 TCP 443")
    hop = deploy.add_mutually_exclusive_group()
    hop.add_argument("--hy2-hop", metavar="auto|START-END", help="新装自动选择 8 个连续 HY2 跳跃端口，需 nft 和云端放行")
    hop.add_argument("--no-hy2-hop", action="store_true", help="关闭受管跳跃，保留固定 HY2 端口")
    deploy.add_argument("--no-http3", action="store_true", help=argparse.SUPPRESS)
    rules = deploy.add_mutually_exclusive_group()
    rules.add_argument("--ufw", action="store_true", help="给已启用的 UFW 添加所需入站规则")
    rules.add_argument("--enable-ufw", action="store_true", help="安装后开启 UFW，首次启用需在新 SSH 连接中确认")
    rules.add_argument("--no-ufw", action="store_true", help="跳过防火墙询问，保留现有规则管理方式")
    protection = cmds.add_parser("firewall", help="检查、启用和确认主机防火墙")
    protection.add_argument("operation", choices=("status", "plan", "enable", "confirm", "rollback"),
                            nargs="?", default="status")
    deploy.add_argument("--egress", choices=p.EGRESS, help="明确指定出口，升级默认保留原策略。单栈不可用时停止")
    tuning = deploy.add_mutually_exclusive_group()
    tuning.add_argument("--no-bbr", action="store_true", help="本次不调整 TCP 和内核")
    tuning.add_argument("--bbr", choices=("auto", "system", "v3"), default="auto",
                        help="默认保留系统内核。system 跳过选项菜单，v3 主动进入预检，换核需交互确认")
    family = cmds.add_parser("egress", help="查看或切换代理出口，不修改服务器的 SSH 和网卡")
    family.add_argument("family", choices=p.EGRESS, nargs="?")
    boot = cmds.add_parser("kernel", help="BBRv3 预检、安装、启动确认和回退")
    boot.add_argument("operation", choices=("plan", "install", "confirm", "status", "rollback"))
    deploy.add_argument("--cache", help="从指定目录读取已下载的三个官方 tar.gz 包")
    mirror = cmds.add_parser("cache", help="管理门户按需下载的客户端安装包，不影响离线安装目录")
    mirror.add_argument("operation", choices=("status", "quota", "clean"), nargs="?", default="status")
    mirror.add_argument("mib", type=int, nargs="?", help="quota 的总预算，单位 MiB，默认为 1024")
    mirror.add_argument("--plan", action="store_true", help="只读预览配额和清理范围")
    deploy.add_argument("--plan", action="store_true", help="只读预检，已知阻断条件返回非零退出码。请用 root 核对升级")
    udp = deploy.add_mutually_exclusive_group()
    udp.add_argument("--udp-tuning", action="store_true", help="显式尝试提高不足的 UDP Socket 上限")
    udp.add_argument("--no-udp-tuning", action="store_false", dest="udp_tuning", help="保留现有上限（默认）")
    deploy.set_defaults(udp_tuning=False)
    perf = cmds.add_parser("performance", help="查看性能状态、调整 UDP 上限或恢复未完成的调整")
    perf.add_argument("operation", choices=("apply", "restore", "status"), default="status", nargs="?")
    perf.add_argument("--plan", action="store_true", help="只读预览，不执行恢复。restore 可重试中断的恢复")
    diag = cmds.add_parser("diagnose", help="被动采样 UDP 计数，可选多目标测速")
    probes = diag.add_mutually_exclusive_group()
    probes.add_argument("--speed", action="store_true", help="主动测试 VPS 出口，访问 Google、Cloudflare、Apple，含 1 MiB 下载")
    probes.add_argument("--connectivity", action="store_true", help="检查本机订阅和两个 204 目标，不下载测速文件")
    diag.add_argument("--duration", type=int, default=5, metavar="秒", help="1 到 300 秒，默认 5")
    report = cmds.add_parser("doctor", help="只读分层诊断，默认不联网、不修复、不显示私密配置")
    report.add_argument("--json", action="store_true", help="输出版本化 JSON")
    report.add_argument("--network", action="store_true", help="额外检查系统 DNS 和两种直出路径，最多四次 HTTPS 请求")
    report.add_argument("--client", type=Path, help="读取本地匿名客户端结果文件，不上传")
    node = cmds.add_parser("rotate-node", help="轮换单个节点的认证信息，保留订阅地址")
    node.add_argument("node", choices=p.PROTOCOLS)
    device = cmds.add_parser("device", help="独立设备订阅，不增开端口")
    device.add_argument("operation", choices=("list", "add", "url", "rotate", "remove"))
    device.add_argument("name", nargs="?")
    for cmd, hint in (("url", "显示私密订阅地址"), ("ports", "查看所需入站端口"),
                      ("status", "查看运行状态"), ("check", "核验配置、监听端口、证书及订阅"),
                      ("renew", "检查证书，仅在变更后重启"), ("rotate-link", "只更换订阅 URL"),
                      ("rotate-all", "更换链接和所有节点的认证信息"), ("restart", "重启服务并检查"),
                      ("uninstall", "移除服务和命令，保留私有数据及证书")):
        cmds.add_parser(cmd, help=hint)
    return cli


def default_address():
    """Ask the OS for the outbound IPv4 address. No packet or IP lookup service is needed."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.connect(("192.0.2.1", 9))
            return p.clean_host(sock.getsockname()[0])
    except (OSError, ValueError):
        return ""


def ask_address():
    default = default_address()
    if not sys.stdin.isatty():
        if default:
            return default
        raise ValueError("未检测到公网地址。请登录服务器终端重试，或使用 --host 指定域名或公网 IPv4。")
    if default:
        print(f"检测到公网 IP  {default}")
    while True:
        question = ("按回车使用此 IP，或输入域名、其他公网 IPv4 > " if default
                    else "请输入服务器公网 IPv4 或域名 > ")
        try:
            return p.clean_host(input(question).strip() or default)
        except ValueError as exc:
            print(exc)


def mode_summary(nodes):
    group = set(nodes)
    label = ("精简" if group == set(p.LITE) else
             "推荐" if group in (set(p.RECOMMENDED), set(p.DEFAULT_PROTOCOLS)) else
             "完整" if group in (set(p.NODES), set(p.PROTOCOLS)) else "自定义")
    if "naive" in group:
        return f"{label}模式（{len(group)} 个协议，{len(group) + 1} 个节点）"
    return f"{label}模式（{len(nodes)} 个节点）"


def ask_custom():
    print("\n可用协议")
    choices = {}
    for i, name in enumerate(CUSTOM_ORDER, 1):
        choices[str(i)] = name
        print(f"  {i:2}  {p.PROTOCOLS[name]}")
    while True:
        reply = input("输入协议编号，用空格或逗号隔开，例如 1,2 > ").strip()
        nodes = [choices.get(s, s) for s in re.split(r"[,，\s]+", reply)]
        if (all(n in p.PROTOCOLS for n in nodes) and len(nodes) == len(set(nodes))
                and any(n in p.NODES for n in nodes)):
            return nodes
        print("请至少选择一个常规协议，不要重复。按 Ctrl+C 可取消。")


def select_nodes(args, old):
    if args.only is not None:
        if args.mode in ("lite", "full", "recommended") or (args.mode == "custom" and args.only == "all"):
            raise ValueError("请单独使用 --mode 或 --only 协议列表。")
        return list(p.PROTOCOLS) if args.only == "all" else [n.strip() for n in args.only.split(",")]
    mode = args.mode
    interactive = not args.plan and sys.stdin.isatty()
    if mode is None and interactive and not (args.accept_tos or args.cert or args.port or args.acme
                                              or args.naive or args.no_naive):
        choices = {"1": "lite", "2": "recommended", "3": "custom"}
        print("\n选择安装模式")
        print("  1  精简 " + "、".join(p.NODES[name][2] for name in p.LITE))
        print("  2  推荐" + ("" if old else "（默认）") + " " + "、".join(p.PROTOCOLS[n] for n in p.DEFAULT_PROTOCOLS))
        print(f"  3  自定义 从全部 {len(p.PROTOCOLS)} 个协议中选择")
        if old:
            current = p.protocols(old)
            print("  4  保留当前协议（默认）  " + mode_summary(current) + "  " + "、".join(current))
            choices["4"] = None
        print("Windows 和 Android 推荐 OneClash。iPhone 和 iPad 推荐 Shadowrocket（小火箭）。")
        print("NaiveProxy 提供 HTTPS 和 QUIC。使用这两条线路需兼容内核，如 Mihomo 1.19.36+。")
        while True:
            hint = "保留当前协议" if old else "使用推荐模式"
            answer = input(f"输入 {'、'.join(choices)}，回车{hint} > ").strip() or ("4" if old else "2")
            if answer in choices:
                mode = choices[answer]
                break
            print("请输入有效的编号，或直接回车。")
    if mode == "custom":
        if not interactive:
            raise ValueError("自定义模式需要选择协议，请使用 --only hy2,reality 等。")
        return ask_custom()
    if mode == "full":
        return list(p.PROTOCOLS)
    if mode == "lite":
        return list(p.LITE)
    if mode == "recommended" or not old:
        return list(p.DEFAULT_PROTOCOLS)
    # A stale flag without a listener must not open a new port on upgrade.
    return p.protocols(old) if old.get("naive_port") else list(old["nodes"])


def fixed_ports(args):
    return {item.split("=")[0] for item in args.port}


def interface_addresses():
    """Match a route's source to an up, non-loopback interface. NAT addresses count."""
    try:
        data = subprocess.run(["ip", "-j", "address", "show", "up"], check=True,
                              capture_output=True, text=True, timeout=4)
        addresses = {}
        for link in json.loads(data.stdout):
            flags = link.get("flags", [])
            if ("UP" not in flags or "LOOPBACK" in flags or
                    link.get("operstate", "UNKNOWN") not in ("UP", "UNKNOWN")):
                continue
            for item in link.get("addr_info", []):
                if (item.get("scope") != "global" or item.get("tentative") or
                        item.get("dadfailed") or item.get("valid_life_time") == 0):
                    continue
                addr = ipaddress.ip_address(item["local"])
                if not (addr.is_loopback or addr.is_link_local or addr.is_unspecified or addr.is_multicast):
                    addresses[addr] = link["ifname"]
        return addresses
    except (OSError, subprocess.SubprocessError, ValueError, KeyError, TypeError, AttributeError):
        return None


def family_probe(family, addresses):
    """UDP connect selects a route and a source locally, without sending a probe packet."""
    version = socket.AF_INET6 if family == "ipv6" else socket.AF_INET
    number = 6 if family == "ipv6" else 4
    if addresses is not None and not any(addr.version == number for addr in addresses):
        if family == "ipv6" and (kernel.text("/proc/sys/net/ipv6/conf/all/disable_ipv6") == "1"
                                 or not Path("/proc/net/if_inet6").exists()):
            return False, "系统已禁用或不支持 IPv6"
        return False, "已启用的网卡没有可用地址"
    uncertain = False
    for target in p.resolvers(family):
        try:
            with socket.socket(version, socket.SOCK_DGRAM) as sock:
                sock.connect((target, 443))
                addr = ipaddress.ip_address(sock.getsockname()[0].split("%")[0])
            if addr.version != number or addr.is_unspecified or addr.is_loopback or addr.is_link_local:
                continue
            if addresses is None:
                return True, "有本地路由，无法核对网卡"
            if addr in addresses:
                return True, addresses[addr] + " 有可用地址与路由"
        except OSError as exc:
            if exc.errno not in (errno.ENETUNREACH, errno.EHOSTUNREACH, errno.EAFNOSUPPORT, errno.EADDRNOTAVAIL):
                uncertain = True
    if uncertain:
        return None, "无法确认出口路由，请核对权限与网卡"
    return False, "未检测到可用出口路由"


def network_status():
    addresses = interface_addresses()
    result = {}
    print("\n本机网卡与路由检测（不向外发送测试流量）")
    for family, label in (("ipv4", "IPv4"), ("ipv6", "IPv6")):
        usable, reason = family_probe(family, addresses)
        result[family] = usable
        print(f"  {label}  {reason}")
    return result


@dataclass(frozen=True)
class EgressPlan:
    previous: Optional[str]
    target: str
    detected: tuple
    unknown: tuple
    effective: tuple
    reason: str
    needs_choice: bool


def egress_plan(previous, override, available):
    """Only an explicit override may change an existing restriction."""
    target = override or previous or "dual"
    if target not in p.EGRESS or (previous is not None and previous not in p.EGRESS):
        raise ValueError("无法识别代理出口，请先核对原配置。")
    families = ("ipv4", "ipv6")
    detected = tuple(k for k in families if available.get(k) is True)
    unknown = tuple(k for k in families if available.get(k) is None)
    effective = tuple(k for k in detected if target in ("dual", k))
    reason = ""
    if not effective:
        if target == "dual":
            reason = "无法确认任何可用出口" if unknown else "IPv4 和 IPv6 出口均不可用"
        else:
            reason = p.EGRESS[target] + ("，路由未确认" if target in unknown else "，当前没有可用出口路由")
    needs_choice = bool(reason and detected and not override and previous in families)
    return EgressPlan(previous, target, detected, unknown, effective, reason, needs_choice)


def describe_egress(plan):
    def labels(items):
        return "、".join(k.replace("ip", "IP") for k in items) or "无"
    print("原出口策略", plan.previous or "未安装", "  目标策略", plan.target)
    print("当前网卡可用", labels(plan.detected), "  未确认", labels(plan.unknown),
          "  策略允许且当前可用", labels(plan.effective))
    if plan.reason:
        print("出口检查未通过，本次不能继续。", plan.reason, "。保留原配置。", sep="")
        if plan.needs_choice:
            print(f"请恢复原路由，或明确选择 --egress {plan.detected[0]} 或 --egress dual。")
        else:
            print("请先核对网卡、出口路由或显式指定的 --egress。")
    else:
        print("出口检查通过，无需重新选择。")


def choose_egress(default, available=None):
    if available is None:
        available = network_status()
    print("\n选择代理访问网站时使用的出口。保留 SSH、订阅与节点入口。")
    plan = egress_plan(default, None, available)
    usable = plan.detected
    if not usable:
        print("未检测到可用出口。请检查网卡与路由，保留当前出口设置。")
        return default
    if len(usable) == 1:
        only = usable[0]
        good, other = ("IPv4", "IPv6") if only == "ipv4" else ("IPv6", "IPv4")
        restrict = default == only
        if plan.needs_choice:
            print(f"原出口 {default} 当前不可用或未确认。")
            print("  1  保留原策略并取消本次升级（默认）")
            print(f"  2  明确切换至仅 {good}")
            print("  3  恢复双栈策略，允许两种地址族")
            while True:
                answer = input("输入 1、2、3，回车取消升级 > ").strip()
                if answer in ("", "1"):
                    return default
                if answer in ("2", "3"):
                    return only if answer == "2" else "dual"
                print("请输入有效编号。")
        print(f"仅检测到 {good} 出口。双栈允许日后恢复的 {other}，单栈会持续限制代理出口。")
        while True:
            prompt = "[Y/n]" if restrict else "[y/N]"
            reply = input(f"是否禁用 {other} 代理出口，仅使用 {good}？{prompt} ").strip().lower()
            if not reply:
                return only if restrict else "dual"
            if reply in ("是", "y", "yes"):
                return only
            if reply in ("否", "n", "no"):
                return "dual"
            print("请输入 y 或 n。")
    choices = dict(enumerate(p.EGRESS, 1))
    for i, name in choices.items():
        print(f"  {i}  {p.EGRESS[name]}" + ("（默认）" if name == default else ""))
    while True:
        answer = input("输入 1、2、3，回车使用默认出口 > ").strip()
        if not answer:
            return default
        if answer in ("1", "2", "3"):
            return choices[int(answer)]
        print("请输入有效编号。")


def check_egress(family):
    decision = egress_plan(None, family, network_status())
    if decision.reason:
        raise ValueError(f"{decision.reason}，请核对出口路由。保留现有配置。")


def allow_domain(value):
    domain = p.clean_host(value)
    if p.is_ip(domain):
        raise ValueError("广告过滤例外请使用域名，不支持 IP 地址。")
    return domain


def set_policy(args, cfg):
    if args.client_ipv6 == "legacy":
        cfg.pop("client_ipv6", None)
    elif args.client_ipv6:
        cfg["client_ipv6"] = args.client_ipv6
    if args.health_check is not None:
        policy = args.health_check.strip().lower()
        if policy == "default":
            cfg.pop("health_check", None)
        elif policy in ("all", "off"):
            cfg["health_check"] = policy
        else:
            keys = [k.strip() for k in policy.split(",")]
            if len(set(keys)) != len(keys) or not all(k in p.protocols(cfg) and k in p.PROTOCOLS for k in keys):
                raise ValueError("--health-check 请使用 default、off、all 或不重复的已启用协议，例如 reality,hy2。")
            if "https" in keys and len(p.protocols(cfg)) > 1:
                raise ValueError("HTTPS CONNECT 仅支持 TCP，混合订阅不能将它加入自动检查组。")
            cfg["health_check"] = ",".join(keys)
    if args.probe == "google":
        cfg.pop("probe", None)
    elif args.probe:
        cfg["probe"] = args.probe
    if args.hy2_client == "auto":
        cfg.pop("hy2_client", None)
    elif args.hy2_client == "fixed":
        if "hy2" not in cfg["nodes"]:
            raise ValueError("请先启用 hy2，再设置订阅的 HY2 端口。")
        cfg["hy2_client"] = "fixed"
    if args.ads == "on":
        cfg.pop("ads", None)
    elif args.ads == "off":
        cfg["ads"] = False
    add = set(map(allow_domain, args.allow_domain))
    remove = set(map(allow_domain, args.remove_domain))
    if add & remove or (remove and args.clear_allowlist):
        raise ValueError("请勿同时添加和移除同一域名，清空例外时无需指定移除项。")
    domains = set() if args.clear_allowlist else set(map(allow_domain, cfg.get("allow_domains", ())))
    domains = (domains - remove) | add
    if len(domains) > 64:
        raise ValueError("最多设置 64 个广告过滤例外域名。")
    if domains:
        cfg["allow_domains"] = sorted(domains)
    else:
        cfg.pop("allow_domains", None)


def check_params(args, old):
    cfg = copy.deepcopy(old or {"ports": p.PORTS, "client_ipv6": "auto"})
    for legacy in ("web_h3", "naive", "naive_port"):
        cfg.pop(legacy, None)
    cfg["egress"] = args.egress or cfg.get("egress", "dual")
    cfg["ports"].setdefault("xhttp", p.PORTS["xhttp"])
    selected = select_nodes(args, old)
    custom = args.mode == "custom" or args.only not in (None, "all")
    if selected.count("naive") > 1 or (custom and args.no_naive and "naive" in selected):
        raise ValueError("NaiveProxy 不能重复选择，也不能同时指定 naive 和 --no-naive。")
    cfg["nodes"] = [n for n in selected if n != "naive"]
    if not cfg["nodes"]:
        raise ValueError("请至少搭配一个基础协议，例如 --only reality,naive。")
    if args.naive or ("naive" in selected and not args.no_naive):
        cfg["naive"] = True
    set_policy(args, cfg)
    if args.hy2_hop is not None:
        if "hy2" not in cfg["nodes"]:
            raise ValueError("端口跳跃需要启用 hy2。")
        if args.hy2_hop != "auto":
            cfg["hy2_hop"] = exposure.parse_range(args.hy2_hop)
    elif args.no_hy2_hop or "hy2" not in cfg["nodes"]:
        cfg.pop("hy2_hop", None)
    fixed_values = {}
    for item in args.port:
        name, eq, port = item.partition("=")
        if (name not in p.PORTS and name != "naive") or not eq or not port.isdecimal():
            raise ValueError("端口格式错误，请使用 --port reality=8443 等。")
        if name != "web" and name not in p.protocols(cfg):
            raise ValueError(f"本次没有启用 {name}，请去掉对应 --port 或先在 --only 中选择该协议。")
        if name in fixed_values and fixed_values[name] != int(port):
            raise ValueError(f"重复指定的端口不一致，{name}={fixed_values[name]} 与 {item} 冲突。")
        fixed_values[name] = int(port)
        if name == "naive":
            cfg["naive_port"] = int(port)
        else:
            cfg["ports"][name] = int(port)
    if args.cert or args.key:
        if not args.cert or not args.key or args.acme:
            raise ValueError("请同时提供 --cert 和 --key，且不要同时使用 --acme。")
        if not all(Path(f).is_absolute() for f in (args.cert, args.key)):
            raise ValueError("自备证书及私钥需要绝对路径。")
        cfg.update(cert=args.cert, key=args.key)
    if args.acme:
        cfg.pop("cert", None)
        cfg.pop("key", None)
    fixed = fixed_ports(args)
    # The saved ACME choice is a preference. A requested TCP listener has
    # priority, but preflight must still find a genuinely free challenge port.
    if cfg.get("challenge") == "tls" and any(
            cfg.get("naive_port") == 443 if n == "naive" else
            cfg["ports"][n] == 443 and "tcp" in p.transports(n) for n in fixed):
        cfg.pop("challenge")
    p.bindings(cfg, svc.pending_nodes(cfg, old, fixed) | svc.random_nodes(cfg, old, fixed))
    if not args.plan or args.host:
        cfg["host"] = p.clean_host(args.host or cfg.get("host") or ask_address())
    if not cfg.get("cert"):
        email = args.email or cfg.get("email", "")
        if email and (not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", email) or email.startswith("-")):
            raise ValueError("证书账户邮箱格式错误。")
        if args.plan:
            return cfg
        if not args.accept_tos and (not old or old.get("cert") or old.get("email", "") != email):
            print("证书将自动申请并续期。Let's Encrypt 条款见 https://letsencrypt.org/repository/")
            if not sys.stdin.isatty() or input("同意条款并开始安装？[y/N] ").strip().lower() not in ("y", "yes", "是", "同意"):
                raise ValueError("自动签发需同意条款，或提供已有的 --cert 和 --key。")
        cfg["email"] = email
    return cfg


def show_hy2_client(cfg):
    if "hy2" not in cfg["nodes"]:
        return
    if cfg.get("hy2_client") == "fixed":
        note = "，服务端保留原跳跃范围，已导入的旧配置仍可使用" if cfg.get("hy2_hop") else ""
        print("Clash HY2  固定主端口（fixed）" + note)
    elif cfg.get("hy2_hop"):
        print("Clash HY2  主端口和跳跃范围（auto）")
    else:
        print("Clash HY2  跟随服务端（auto），当前仅使用主端口")


def client_policy(cfg):
    return p.client_ipv6_effect(cfg.get("egress", "dual"), cfg.get("client_ipv6", "legacy"))


def same_subscription(previous, cfg):
    # An explicit legacy value and the original missing field render identically.
    return {"client_ipv6": "legacy", **previous} == {"client_ipv6": "legacy", **cfg}


def client_fields(effect):
    return {"ipv6": str(effect.ipv6).lower(), "dns.ipv6": str(effect.aaaa).lower(),
            "dns.fake-ip-range6": effect.pool or "未指定",
            "dns.default-nameserver": "[" + ", ".join(effect.bootstrap) + "]"}


def show_client_policy(cfg):
    effect = client_policy(cfg)
    print(f"客户端 IPv6  {effect.mode}  {p.CLIENT_IPV6[effect.mode]}。")
    fields = client_fields(effect)
    print("订阅开关  ipv6=" + fields["ipv6"] + "  dns.ipv6=" + fields["dns.ipv6"] + "（AAAA）")
    print("IPv6 虚拟池  dns.fake-ip-range6=" + fields["dns.fake-ip-range6"])
    print("DNS 引导  dns.default-nameserver=" + fields["dns.default-nameserver"])
    if effect.mode == "legacy":
        if not effect.ipv6:
            print("跟随 IPv4 出口的旧策略关闭了两处 IPv6。")
        print("可用 sudo onevpn subscription --client-ipv6 auto --plan 预览独立设置。")
    elif effect.mode == "auto":
        print("本地 IPv6 可用但单查 AAAA 无结果时，可预览 sudo onevpn subscription --client-ipv6 dual --plan。")
    elif effect.mode == "ipv4":
        print("这是显式的客户端限制。纯 IPv6 网络下，OneClash 可能为保持连接覆盖此设置。")
    print("客户端可能覆盖订阅。实际 DNS 应答和 TUN 地址需在设备上核对。")
    if set(cfg["nodes"]) & {"wg", "ovpn"}:
        print("原生 WireGuard 和 OpenVPN 配置仍按 VPS 出口使用全隧道。")


def client_changes(previous, cfg):
    old, new = client_policy(previous), client_policy(cfg)
    before, after = client_fields(old), client_fields(new)
    changes = [f"  {key}  {value} → {after[key]}" for key, value in before.items() if value != after[key]]
    lines = [f"客户端 IPv6 策略  {old.mode} → {new.mode}"]
    if old.mode == "legacy" and not old.ipv6 and old != new:
        lines.append("  原策略跟随 IPv4 出口，两处 IPv6 均关闭。")
    lines.extend(changes or ["  IPv6 开关、虚拟池和 DNS 引导均不变。"])
    if old.bootstrap != new.bootstrap:
        lines.append("DNS 引导切换为" + ("系统解析器" if new.bootstrap == ("system",) else "指定的 DoH 地址")
                     + "。节点域名仍独立解析，请在客户端检查系统 DNS 和 TUN 路由。")
    if old.mode != new.mode:
        undo = f"sudo onevpn subscription --client-ipv6 {old.mode}"
        lines.extend(["仅回退客户端 IPv6 策略，先预览再执行并刷新订阅。", "  " + undo + " --plan", "  " + undo])
    return lines


def show_checks(cfg):
    show_client_policy(cfg)
    show_hy2_client(cfg)
    print("测速偏好  " + cfg.get("health_check", "default"))
    print("主订阅  " + p.selection_summary(cfg))
    device_cfg = p.device_settings(cfg)
    if device_cfg["nodes"]:
        print("独立设备  " + (p.selection_summary(device_cfg) if device_cfg != cfg else "与主订阅相同"))
    else:
        print("当前协议不提供独立设备订阅。")
    _, checked = p.selection(cfg)
    if checked:
        labels = {**p.PROTOCOLS, **p.NAIVE_NAMES}
        print("稳定优先顺序  " + " → ".join(labels[k] for k in p.stable_keys(checked)))
        print("自动组检测  " + p.check_url(cfg))
    else:
        print("订阅仅手动选择节点，不生成自动检查组。")
    print("广告过滤  " + ("开启" if cfg.get("ads", True) else "关闭"))
    if cfg.get("allow_domains"):
        print("过滤例外" + ("（暂停）" if not cfg.get("ads", True) else "（OneVPN 组）"),
              "、".join(cfg["allow_domains"]))


def show_ports(cfg):
    print(mode_summary(p.protocols(cfg)))
    show_checks(cfg)
    print("代理出口  " + p.EGRESS[cfg.get("egress", "dual")])
    print("\n需要允许的入站端口")
    print(svc.port_summary(cfg))
    if cfg.get("hy2_hop"):
        print("额外放行 UDP 跳跃端口（云安全组）", "%d-%d" % tuple(cfg["hy2_hop"]))
    for (net, port), name in svc.ports_for(cfg).items():
        method = "TLS-ALPN-01" if cfg.get("challenge") == "tls" else "HTTP-01"
        label = {"web": "HTTPS 订阅", "acme": method + " 证书签发与续期"}.get(name)
        if name == "naive":
            label = "Naive HTTPS" if net == "tcp" else "Naive QUIC"
        print(f"  {port:5}/{net}   {name:<9} {label or p.PROTOCOLS[name]}")
    print("请同时检查云安全组与主机防火墙。")


def subscription_links(cfg, token):
    base = p.subscription_base(cfg, token)
    print("用浏览器打开下方链接即可下载并导入。Windows 和 Android 推荐 OneClash。")
    print("iPhone 和 iPad 推荐 Shadowrocket（小火箭）。用 Safari 打开同一链接，点「一键导入」并选用配置。")
    if cfg.get("naive_port"):
        print("使用 Naive HTTPS 和 QUIC 需兼容内核，如 Mihomo 1.19.36+ 或 FlClash 0.9.7+。")
    print(base + "clash.yaml")


def urls(cfg, cred):
    print("\n主链接（含广告过滤） · 请勿分享" if cfg.get("ads", True) else "\n主链接（广告过滤已关闭） · 请勿分享")
    subscription_links(cfg, cred["token"])
    print("用浏览器打开可下载客户端并一键导入，也可直接粘贴到客户端。")
    print("再次查看请运行 sudo onevpn url")
    for name, content in p.native_files(cfg, cred).items():
        path = LIVE / name
        if not path.is_symlink() and path.is_file() and path.read_bytes() == content.encode("utf-8"):
            print("原生客户端配置  " + str(path))
        else:
            print(name + " 缺失或已改变，请先执行 sudo onevpn check。")


def policy_requested(args):
    return args.health_check is not None or any(getattr(args, key) for key in POLICY_KEYS[1:])


def policy_install(args):
    """Do not interpret an actual release upgrade as a subscription edit."""
    if not policy_requested(args):
        return False
    defaults = vars(parser().parse_args(["install"]))
    if any(value != defaults[key] for key, value in vars(args).items()
           if key not in (*POLICY_KEYS, "no_bbr", "plan", "asset_repairs")):
        return False
    return SOURCE == APP or all((APP / name).is_file() and (APP / name).read_bytes() == (SOURCE / name).read_bytes()
                                for name in MODULES)


def matches_render(files):
    for name, body in files.items():
        path = LIVE / name
        if path.is_symlink() or not path.is_file() or path.read_bytes() != body.encode("utf-8"):
            return False
    for name in ("wg.conf", "client.ovpn"):
        if name not in files and ((LIVE / name).is_symlink() or (LIVE / name).exists()):
            return False
    return True


def unchanged(cfg, cred, files):
    """A no-op requires a matching renderer, disk, live credentials and useful services."""
    if not matches_render(files):
        raise RuntimeError("磁盘配置与当前版本不符，请先预览并执行完整升级。")
    for unit in (CORE, WEB, TIMER, svc.DOWNLOAD_SOCKET):
        if not svc.active(unit):
            raise RuntimeError(f"{unit} 未运行，请执行 sudo onevpn check 并修复服务。")
    verify_endpoints(cfg, cred, seconds=3)
    exposure.report_drift(exposure.drift(exposure.load(LIVE)))


def subscription(args, previous, cred):
    cfg = copy.deepcopy(previous)
    set_policy(args, cfg)
    print("代理出口  " + p.EGRESS[cfg.get("egress", "dual")])
    show_checks(cfg)
    if not policy_requested(args) and not args.plan:
        return
    if deployment.JOURNAL.exists():
        raise RuntimeError("软件更新尚未提交，须先恢复上次部署。")
    if cfg.get("web_h3") or bool(cfg.get("naive_port")) != bool(cfg.get("naive")):
        raise RuntimeError("检测到旧版监听设置，请先使用新安装包执行完整升级。")
    if args.plan:
        show_capacity(cfg, cred)
        print(migration_notice(previous, cfg, subscription_only=True))
    pem = live_pem()
    files = p.render(cfg, cred, pem["certificate"], pem["key"])
    if cfg == previous and not args.plan:
        unchanged(cfg, cred, files)
        print("订阅策略未变，无需重启。")
        return
    if (LIVE / "server.json").read_bytes() != files["server.json"].encode("utf-8"):
        raise RuntimeError("代理配置与当前版本不符，请先执行完整升级。")
    if not svc.running_matches(CORE, LIVE, BIN):
        raise RuntimeError("无法确认运行中的核心程序、服务定义或配置与本版一致，请先执行完整升级。")
    if args.plan:
        if cfg == previous:
            print("订阅策略未变，无需重启。")
            return
        print("需要加载新配置时只重启订阅服务，保留代理核心、密钥、端口和系统参数。")
        return
    if not svc.active(CORE) or not svc.active(TIMER):
        raise RuntimeError("代理核心或证书定时器未运行，请先执行 sudo onevpn check。")
    activate(cfg, cred, files, web_only=True)
    refresh = "无需刷新订阅。" if same_subscription(previous, cfg) else "请在使用主链接和独立链接的设备上刷新订阅。"
    print("已更新订阅策略，代理核心未重启。" + refresh)


def show_capacity(cfg, cred, *, listing=False, supplied=False):
    pem = live_pem() if (LIVE / "web.json").is_file() else {}
    if supplied:
        # Price a replacement chain and key without reading their contents during --plan.
        for field, option in (("certificate", "cert"), ("key", "key")):
            path = Path(cfg[option])
            if path.is_file():
                size = path.stat().st_size
                if size > p.budget("web.json"):
                    raise ValueError("web.json 预计超过 systemd 凭据预算，请检查证书链和私钥大小。")
                pem[field] = "x" * size
    try:
        sizes, room = p.estimate(cfg, cred, pem)
    except ModuleNotFoundError as exc:
        if exc.name != "yaml" or cred:
            raise
        print("未安装 python3-yaml，暂时无法估算订阅容量。正式安装时会补齐依赖并核验。")
        return
    devices = (cred or {}).get("devices", {})
    if not listing:
        print("预计配置大小  " + "  ".join(f"{name} {size:,} / {p.budget(name):,} 字节"
                                                for name, size in sizes.items()))
    print(f"按当前模板估算，现有 {len(devices)} 台独立设备，还可添加约 {room} 台（最多 32 台）。")
    for name, size in sizes.items():
        if size > p.budget(name):
            warning = f"{name} 预计超过 systemd 凭据预算，请减少独立设备、协议或过滤例外。"
            if not listing:
                raise ValueError(warning)
            print(warning)
        elif p.budget(name) - size < 32768:
            print(f"{name} 接近容量上限，证书长度和设备名可能影响结果。")
    if not listing:
        print("按所选、现有或示例证书长度估算，最终以安装时的实际字节数为准。")


def device(args, cfg, cred):
    devices = cred.setdefault("devices", {})
    name = args.name
    op = args.operation
    if op == "list":
        if name:
            raise ValueError("device list 不接受设备名。")
        print(f"独立设备数量  {len(devices)} / 32")
        print("设备", "、".join(sorted(devices)) or "无")
        for filename, label in (("web.json", "订阅配置"), ("server.json", "服务配置")):
            size = (LIVE / filename).stat().st_size
            budget = p.budget(filename)
            print(f"{label}容量  {size / 1024:.1f} KiB / {p.CREDENTIAL_LIMIT // 1024} KiB"
                  f"  本版可用余量 {max(0, budget - size) / 1024:.1f} KiB")
        show_capacity(cfg, cred, listing=True)
        return
    if not name or not re.fullmatch("[a-zA-Z0-9_-]{1,32}", name):
        raise ValueError("请指定 1–32 位英文字母、数字、下划线或短横线作为设备名。")
    device_cfg = p.device_settings(cfg)
    if op != "remove" and not device_cfg["nodes"]:
        raise ValueError("当前协议不支持独立设备身份。请先启用推荐模式或 WireGuard 等协议。")
    if op == "add":
        if name in devices:
            raise ValueError("设备名已存在。")
        slots = set(range(3, 35)) - {v["slot"] for v in devices.values()}
        if not slots:
            raise ValueError("已达到 32 台额外设备的上限。")
        devices[name] = p.new_device(min(slots))
    elif name not in devices:
        raise ValueError("设备不存在。")
    elif op == "remove":
        # Never turn a revocation into a repair of unrelated identity drift.
        import doctor
        if doctor.candidate(sys.modules[__name__], cfg, cred)[0] != "pass":
            raise RuntimeError("尚未撤销，当前配置与保存的身份不一致，请先执行 sudo onevpn doctor。")
        revoked = devices.pop(name)["token"]
    elif op == "rotate":
        devices[name] = p.new_device(devices[name]["slot"])
    if op != "url":
        pem = live_pem()
        p.credentials(cfg["host"], BIN / "sing-box", nodes=p.protocols(cfg), existing=cred)
        expired = activate(cfg, cred, p.render(cfg, cred, pem["certificate"], pem["key"]), revoke=op == "remove")
    if op == "remove":
        try:
            svc.assert_loaded()
            if expired:
                print("已从运行中的代理和网页凭据移除设备", name)
                print("网页证书已过期，未通过 HTTPS 验证旧链接。请修复证书并运行 sudo onevpn renew 和 sudo onevpn check。")
                return
            verify_endpoints(cfg, cred, rejected=revoked)
        except (RuntimeError, ValueError, OSError, subprocess.SubprocessError) as exc:
            raise RuntimeError("设备停用已写入磁盘，尚未完整核实运行状态或旧链接。"
                               "请运行 sudo onevpn check 并检查服务。") from exc
        print("已撤销设备链接和凭据", name, "。已核对运行配置和旧链接拒绝响应。")
    else:
        print("设备", name, "独立节点", p.selection_summary(device_cfg))
        if op == "rotate":
            print("原设备链接及凭据已失效，请重新导入新的 clash.yaml。")
        print("私密订阅，请勿分享")
        subscription_links(cfg, devices[name]["token"])


def preflight_installation(*, preview=False):
    """Keep incompatible systemd overrides and damaged shared files out of the journal."""
    removal.inspect_units([*svc.service_files(), deployment.GUARD.name])
    manifest = DATA / "managed.json"
    if manifest.is_symlink() or portal.ROOT.is_symlink():
        raise RuntimeError("拒绝使用被重定向的资源目录或安装清单。")
    if not manifest.is_file():
        return
    known = json.loads(manifest.read_bytes())
    # After uninstall/reinstall the old manifest records programs and
    # resources that are intentionally gone. There is no installed
    # generation to validate or repair; the new installer will replace the
    # manifest. Keep symlink rejection above and still run the unit checks.
    if not CLI.is_file() or not (APP / "onevpn.py").is_file() or not portal.ROOT.exists():
        return
    entries = known.get("_programs", {})
    missing = []
    for name in known.get("_assets", ()):
        if not portal.valid_name(name):
            raise RuntimeError("安装清单中的门户资源名称无效。")
        path = portal.ROOT / name
        expected = [path.stem, 0o644]
        if entries.get(str(path)) != expected or path.is_symlink() or path.exists() and not path.is_file():
            raise RuntimeError(f"无法确认门户资源归属 {name}。")
        if not path.exists():
            missing.append(path)
        elif deployment.fingerprint(path) != expected:
            raise RuntimeError(f"门户资源内容或权限发生变化 {name}，请核对安装清单，未切换配置。")
    if not known.get("_assets"):
        return
    if (not portal.ROOT.is_dir() or os.name == "posix" and
            (portal.ROOT.stat().st_mode & 0o7777 != 0o755 or portal.ROOT.stat().st_uid != os.geteuid())):
        raise RuntimeError("门户资源目录归属或权限不符，请检查 /opt/onevpn/assets。")
    repairs = {}
    for path in missing:
        content = portal.ASSETS.get(path.name)
        if content is None and SOURCE != APP:
            # A new bundle may have different assets. Only use the old renderer
            # after verifying its code and local import against its manifest.
            reusable = True
            for module in ("portal.py", "downloads.py"):
                code = APP / module
                if not code.is_file():
                    reusable = False
                    break
                if code.is_symlink() or deployment.fingerprint(code) != entries.get(str(code)):
                    raise RuntimeError("未找到可核验的同版门户资源，请恢复备份。")
            if reusable:
                content = subprocess.check_output([
                    sys.executable, "-IB", "-c", "import sys; sys.path.insert(0,sys.argv[1]); "
                    "import portal; sys.stdout.buffer.write(portal.ASSETS[sys.argv[2]])", str(APP), path.name],
                    stderr=subprocess.DEVNULL, timeout=10)
        if content is None:
            # This name belongs only to the previous generation, which is
            # already gone or whose old renderer was removed. It is safe to
            # retire; a currently shipped asset always has content above.
            continue
        if content is None or hashlib.sha256(content).hexdigest() != path.stem:
            raise RuntimeError(f"没有与安装清单相符的资源 {path.name}，未切换配置。")
        repairs[path] = content
    for path, content in repairs.items():
        if not preview:
            deployment.atomic(path, content, 0o644, exclusive=True)
        print("将从同版资源补齐" if preview else "已从同版资源补齐", path.name)
    return {path.name: data for path, data in repairs.items()}


def check_owned():
    for path in (BIN, APP / "assets", DATA / "managed.json", DATA / "lock", APP / ".onevpn", DATA / ".onevpn"):
        if path.is_symlink():
            raise RuntimeError(f"拒绝操作被重定向的路径 {path}。")
    for path in (CLI, *(UNITS / name for name in svc.service_files())):
        if path.is_symlink() or (path.exists() and MARKER not in path.read_text(encoding="utf-8")[:100]):
            raise RuntimeError(f"发现非本项目的同名文件 {path}，不会覆盖。")
    for root in (APP, DATA):
        if root.is_symlink() or (root.exists() and any(root.iterdir()) and not (root / ".onevpn").is_file()):
            raise RuntimeError(f"目录 {root} 不是受管目录。")


def setup_dirs():
    for root in (APP, DATA):
        root.mkdir(mode=0o700, exist_ok=True, parents=True)
        mode = 0o755 if root == APP else 0o700
        if root.stat().st_mode & 0o7777 != mode:
            root.chmod(mode)
        if not (root / ".onevpn").is_file():
            (root / ".onevpn").touch(mode=0o600, exist_ok=False)


def managed_files(programs=()):
    wrapper = f'#!/bin/sh\n{MARKER}\nexec /usr/bin/python3 -EsB {APP}/onevpn.py "$@"\n'
    external = [(CLI, wrapper, 0o755)] + [(UNITS / n, body, 0o644) for n, body in svc.service_files().items()]
    manifest = DATA / "managed.json"
    known = json.loads(manifest.read_text()) if manifest.exists() else {}
    for path, body, mode in external:
        if path.is_symlink() or (path.exists() and path.read_text(encoding="utf-8") != known.get(str(path), body)):
            raise RuntimeError(f"受管文件已定制，请先备份并核对 {path}。")
    contents = {str(path): body for path, body, _ in external}
    if programs:
        contents["_assets"] = sorted(portal.ASSETS)
        contents["_programs"] = {
            str(path): deployment.fingerprint(source) if isinstance(source, Path) else
            [hashlib.sha256(source.encode("utf-8") if isinstance(source, str) else source).hexdigest(), mode]
            for path, source, mode in programs if source is not None}
    return external + [(manifest, json.dumps(contents), 0o600)]


def install_files(binaries):
    """Prepare the complete file list before replacing anything in the running installation."""
    CLI.parent.mkdir(parents=True, exist_ok=True, mode=0o755)
    BIN.mkdir(exist_ok=True)
    BIN.chmod(0o755)
    _, files = portal.plan(DATA / "managed.json", LIVE / "web.json", CLI.is_file())
    portal.ROOT.mkdir(mode=0o755, exist_ok=True)
    portal.ROOT.chmod(0o755)
    manifest = DATA / "managed.json"
    owned = json.loads(manifest.read_bytes()).get("_programs", {}) if manifest.exists() else {}
    for name in (*release.PACKAGES, *release.OPTIONAL):
        for suffix in ("", ".sha256"):
            target, source = BIN / (name + suffix), binaries / (name + suffix)
            if name in release.OPTIONAL:
                if not source.exists() and str(target) not in owned:
                    continue
                if target.is_symlink() or target.exists() and deployment.fingerprint(target) != owned.get(str(target)):
                    raise RuntimeError(f"无法确认 {target} 归属或文件已被修改。")
                if not source.exists():
                    if target.exists():
                        files.append((target, None, None))
                    continue
            files.append((target, source, None))
    for name in MODULES:
        code = (SOURCE / name).read_text(encoding="utf-8")
        compile(code, name, "exec")
        files.append((APP / name, code, 0o644))
    return files + managed_files(files)


def read_state():
    if not LIVE.exists():
        if LIVE.is_symlink():
            raise RuntimeError("current 指向的配置已丢失，请先恢复备份。")
        return None, None
    state = json.loads((LIVE / "state.json").read_text(encoding="utf-8"))
    if state.get("schema", 1) != 1:
        raise RuntimeError("配置格式不受当前版本支持，请使用与原安装匹配的版本。")
    return state["settings"], state["credentials"]


def live_pem():
    web = json.loads((LIVE / "web.json").read_text(encoding="utf-8"))
    return web["apps"]["tls"]["certificates"]["load_pem"][0]


def expiry(pem):
    result = subprocess.run(["openssl", "x509", "-noout", "-enddate"], input=pem,
                            text=True, capture_output=True, check=True, timeout=5)
    return result.stdout.strip().split("=", 1)[-1]


def ovpn_status(identity):
    try:
        dates = {kind: ssl.cert_time_to_seconds(expiry(identity[name])) for kind, name in (
            ("CA", "ca.crt"), ("服务端", "server.crt"), ("客户端", "client.crt"))}
    except (KeyError, ValueError, OSError, subprocess.SubprocessError):
        return "unknown", "OpenVPN 独立证书无法核验，请检查本机配置和 OpenSSL。"
    left = min(dates.values()) - time.time()
    status = "fail" if left <= 0 else "warn" if left <= 7 * 86400 else "pass"
    message = "OpenVPN 证书到期  " + "，".join(f"{kind} {renewal.timestamp(ts)}" for kind, ts in dates.items())
    if identity.get("rotated"):
        message += "。最近轮换 " + renewal.timestamp(identity["rotated"]) + "，使用旧文件的设备请重新导入 client.ovpn"
    if status != "pass":
        message += ("。已过期" if status == "fail" else "。7 天内到期")
        message += "，请检查续期任务。轮换后需刷新订阅或重新导入 client.ovpn"
    return status, message + "。"


def activate(cfg, cred, files, install=False, web_only=False, retired=(), enable_bbr=False,
             binaries=BIN, udp=None, revoke=False):
    reinstalling = install and (not CLI.is_file() or not (APP / "onevpn.py").is_file())
    candidate = Path(tempfile.mkdtemp(prefix="set-", dir=DATA))
    try:
        if not install:
            for name in ("hop.json", "ufw.json"):
                if (LIVE / name).exists():
                    files[name] = (LIVE / name).read_text()
        for name, body in files.items():
            deployment.atomic(candidate / name, body)
        state = json.dumps({"schema": 1, "settings": cfg, "credentials": cred}, indent=2)
        deployment.atomic(candidate / "state.json", state)
        expired = False
        if "web.json" in files:
            leaf = json.loads(files["web.json"])["apps"]["tls"]["certificates"]["load_pem"][0]["certificate"]
            try:
                deployment.verify_chain(cfg["host"], leaf)
            except RuntimeError:
                if not revoke or leaf != live_pem()["certificate"]:
                    raise
                deployment.verify_chain(cfg["host"], leaf, expired=True)
                expired = True
        svc.validate(candidate, binaries)
        if revoke:
            if install or web_only or udp:
                raise RuntimeError("停用设备不能与其他变更同时提交。")
            log = deployment.prepare(candidate, [], None, content_only=True, revoke=True)
            deployment.finish_revocation(log)
            return expired
        reuse_core = install and not udp and svc.running_matches(CORE, candidate, binaries)
        reuse_web = ((install or web_only) and svc.running_matches(WEB, candidate, binaries)
                     and svc.active(svc.DOWNLOAD_SOCKET))
        if install:
            print("候选程序及配置校验通过，正在准备更新…", flush=True)
        log = deployment.prepare(candidate, install_files(binaries) if install else [], udp,
                                 web_only=web_only, content_only=not install)
        changed = {Path(item["target"]) for item in log.get("files", ())}
        reuse_core = reuse_core and not changed.intersection({
            BIN / "sing-box", BIN / "xray", BIN / "hysteria", APP / "core.py", UNITS / CORE})
        reuse_web = reuse_web and not changed.intersection({BIN / "caddy", UNITS / WEB, APP / "downloads.py",
                                                            UNITS / svc.DOWNLOAD_SOCKET, UNITS / svc.DOWNLOAD_SERVICE})
        deployment.publish(log)
        if "network" in log:
            exposure.transition(*log["network"])
        if udp:
            performance.apply(udp, log["udp_id"])
        deployment.switch_to(candidate)
        if log.get("handoff"):
            # Free all destination sockets before Caddy's first bind.
            svc.ctl("stop", CORE)
            reuse_web = reuse_core = False
        if not reuse_web:
            deployment.restart_managed(WEB, control=svc.ctl)
        if not web_only and not reuse_core:
            deployment.restart_managed(CORE, control=svc.ctl)
        if install:
            if reuse_core:
                print("核心程序、服务定义和运行配置一致，保留代理进程。")
            if reuse_web:
                print("订阅服务及运行配置一致，保留 HTTPS 进程。")
            print("正在自检本机端口和 HTTPS 订阅…", flush=True)
        verified = verify_endpoints(cfg, cred, retired=retired, strict=False)
        if install:
            svc.ctl("enable", WEB, CORE, TIMER)
            deployment.restart_managed(TIMER, control=svc.ctl)
        if not svc.active(svc.DOWNLOAD_SOCKET):
            raise RuntimeError("客户端下载套接字未运行。")
        for unit in (WEB, CORE, TIMER):
            if not svc.active(unit):
                raise RuntimeError(f"{unit} 未运行。")
            if install:
                svc.ctl("is-enabled", "--quiet", unit)
        if "drift" in log:
            issues = exposure.drift(exposure.load(LIVE))
            if any(log["drift"].get(k) != v for k, v in issues.items()):
                raise RuntimeError("更新期间受管网络规则发生新的变化，请检查 UFW 和 HY2 跳跃规则。")
        else:
            exposure.verify()
        deployment.close()
    except BaseException:
        if revoke and deployment.JOURNAL.exists():
            raise RuntimeError("已记录停用决定，尚未确认生效。请排除故障后运行 "
                               "sudo systemctl restart onevpn-recover.service 并执行 sudo onevpn check。")
        if not deployment.recover():
            deployment.clear()
            if candidate.exists() and candidate != LIVE.resolve():
                shutil.rmtree(candidate)
        raise
    if verified is False:
        raise RuntimeError("磁盘配置已提交，运行凭据尚未核实。请检查 /proc 权限并运行 sudo onevpn check，"
                           "在此之前不能确认旧身份已停用。")
    if install:
        if cfg.get("host"):
            if reinstalling:
                try:
                    renewal.reset(DATA)
                except OSError:
                    print("未能重置旧续期记录，请核对数据目录并执行 sudo onevpn renew。", file=sys.stderr)
            renewal.mark_start(DATA, cfg)
        if enable_bbr:
            bbr.enable()


def verify_endpoints(cfg, cred, **options):
    with svc.health_budget(60):
        verified = svc.health(cfg, cred["token"], **options)
        if cred.get("devices"):
            verify_devices(cfg, cred)
        return verified


def verify_devices(cfg, cred):
    import concurrent.futures
    import contextvars
    if not cred.get("devices"):
        return
    with svc.health_budget(45):
        pem = live_pem()
        cert, key = pem["certificate"], pem["key"]
        config, proxies = p.server_and_clients(cfg, cred, cert, key)
        context = ssl.create_default_context()
        total = len(cred["devices"])
        count = 0
        futures = []
        with concurrent.futures.ThreadPoolExecutor(max_workers=min(4, total)) as pool:
            try:
                for _, token, docs in p.device_profiles(cfg, cred, cert, key, config, proxies):
                    svc.remaining(1, "设备订阅生成")
                    futures.append(pool.submit(contextvars.copy_context().run, svc.verify_web, cfg, token, docs,
                                               invalid=False, context=context))
                for future in concurrent.futures.as_completed(futures, timeout=svc.remaining(45, "设备校验")):
                    future.result()
                    count += 1
                if count != total:
                    raise RuntimeError(f"独立设备校验不完整，已核对 {count}/{total}。")
            except (TimeoutError, concurrent.futures.TimeoutError) as exc:
                raise RuntimeError(f"独立设备校验超时，已核对 {count}/{total}。") from exc
            finally:
                for future in futures:
                    future.cancel()


def firewall(cfg, ports):
    # Prepare intent only. Mutations happen under the deployment journal.
    return exposure.plan(cfg, ports, add=True)


def cache_command(args):
    if args.mib is not None and args.operation != "quota":
        raise ValueError("仅 cache quota 接受 MiB 参数。")
    root = downloads.directory()
    quota = downloads.limit()
    content = downloads.inventory(root, external=True)
    print(f"安装包缓存  配额 {quota >> 20} MiB  占用 {content['used']} 字节（含待写 {content['reserved']}，旧读者 {content['detached']}）")
    if content["busy"]:
        print("尚有请求正在处理，占用为最近快照，清理需等传输结束。")
    keep = quota
    if args.mib is not None:
        body = downloads.quota_text(args.mib)
        keep = args.mib << 20
        print(f"目标配额 {args.mib} MiB。")
    elif args.operation == "clean":
        keep = 0
    scan = args.operation == "clean" or args.mib is not None
    proposed = 0
    for row in content["files"]:
        victim = scan and not row["busy"] and content["used"] - proposed > keep
        if victim:
            proposed += row["size"]
        label = "暂不可清" if row["busy"] else "拟清理" if victim else "保留"
        print(label, row["path"].name, row["version"], row["size"], "字节")
    for key, row in sorted(content["usage"].items()):
        print(key, "命中", row["hits"], "回退", row["fallbacks"], "失败", row["failures"],
              "最近异常", downloads.REASONS[row["reason"]])
    totals = content["totals"]
    if totals:
        print("匿名统计（近期请求可能尚未计入）")
        for fields in (
            (("opens", "获取对象"), ("damaged", "缓存校验失败"), ("rejected", "上游正文校验失败")),
            (("head", "HEAD"), ("full", "GET 200"), ("partial", "GET 206"), ("invalid", "416"),
             ("preparing", "准备中"), ("unavailable", "获取失败 503"), ("busy", "连接超限")),
            (("sent", "发往网页服务的字节"), ("complete", "完整响应体"), ("interrupted", "传输中断")),
        ):
            print("  ".join(f"{label} {totals.get(key, 0)}" for key, label in fields))
    if not scan:
        return
    if args.plan:
        print("预览可释放", proposed, "字节。不会更改配置或删除文件。")
        return
    if args.mib is not None:
        # Serialize a quota reduction with the server's space reservation and open readers.
        with downloads.lease(root, exclusive=True) if root.exists() else contextlib.nullcontext():
            if keep != quota:
                deployment.atomic(downloads.QUOTA, body, 0o644, exclusive=not downloads.QUOTA.exists())
            released = downloads.trim(root, keep, external=True)
    else:
        released = downloads.clean(root)
    print(f"已清理 {released} 字节，保留其他应用文件及缓存使用统计。")


def uninstall():
    check_owned()
    _, identity = read_state()
    if identity:
        count = len(identity.get("devices", {}))
        print(f"卸载会停止服务并保留证书、主账号及 {count} 台独立设备的身份。重装可能复用原链接和节点凭据。")
        print("需要永久停用时，请在卸载前用 onevpn device remove 设备名，或用 onevpn rotate-all 轮换全部身份。"
              "请勿用轮换前的备份恢复访问。", flush=True)
    removal.run(MODULES, managed_files)


def previous_ports(previous):
    if not previous:
        return set()
    ports = set(svc.ports_for(previous))
    # Account for the old listener only when reporting and checking retired ports.
    if previous.get("web_h3"):
        ports.add(("udp", previous["ports"]["web"]))
    return ports


def hop_ports(cfg):
    span = (cfg or {}).get("hy2_hop")
    return set(range(span[0], span[1] + 1)) if span else set()


def hop_changes(previous, cfg):
    """Cloud rules also cover forwarded UDP and may still serve another listener."""
    before, after = hop_ports(previous), hop_ports(cfg)
    old_udp = before | {n for net, n in previous_ports(previous) if net == "udp"}
    new_udp = after | {n for net, n in svc.ports_for(cfg) if net == "udp"}
    return after - old_udp, (before | after) & old_udp & new_udp, before - new_udp


def ranges(ports):
    groups = []
    for n in sorted(ports):
        if groups and groups[-1][1] + 1 == n:
            groups[-1][1] = n
        else:
            groups.append([n, n])
    return ",".join(str(a) if a == b else f"{a}-{b}" for a, b in groups) or "无"


def show_hop_changes(previous, cfg):
    if hop_ports(previous) or hop_ports(cfg):
        add, keep, retire = hop_changes(previous, cfg)
        print(f"云安全组 UDP 跳跃范围  新增 {ranges(add)}  保留 {ranges(keep)}  可核对撤销 {ranges(retire)}")
        if retire:
            print("请在客户端刷新订阅、确认其他服务也不需要后再撤销旧范围。")


def migration_notice(previous, cfg, *, subscription_only=False):
    """Subscription endpoints and embedded node endpoints have different lifetimes."""
    if not previous:
        return "首次安装后请导入主订阅或独立设备订阅。"
    messages = client_changes(previous, cfg)
    if subscription_only:
        messages.append("代理出口、节点凭据、订阅链接及原生 WireGuard 和 OpenVPN 配置保持不变。")
        if same_subscription(previous, cfg):
            return "\n".join(messages + ["无需刷新订阅。"])
        messages.append("应用后请在使用主账号或独立设备链接的所有设备上刷新订阅。")
    moved = previous["host"] != cfg["host"] or previous["ports"]["web"] != cfg["ports"]["web"]
    how = "主账号用 sudo onevpn url，独立设备用 sudo onevpn device url 设备名。"
    if not subscription_only and moved:
        messages.append("订阅地址已变更，请获取新链接并重新导入 clash.yaml。" + how)
    elif not subscription_only:
        # A renderer upgrade can change routing even with unchanged settings.
        messages.append("本版仅提供 clash.yaml。链接以此文件名结尾的设备请刷新订阅，无需重新导入。")
        messages.append("使用其他旧订阅地址的设备需要重新导入。" + how)
    if cfg.get("health_check") != "off":
        for label, old, new in (("主订阅", previous, cfg),
                                ("独立设备", p.device_settings(previous), p.device_settings(cfg))):
            if not new["nodes"] or not p.selection(old)[1] or p.selection(new)[1]:
                continue
            if label == "独立设备" and old == previous and new == cfg:
                continue
            messages.append(label + "的测速候选已清空，将改为手选。可用 "
                            "sudo onevpn subscription --health-check default --plan 预览恢复默认策略。")
    if cfg.get("hy2_client") == "fixed" and ("hy2" in previous["nodes"]) != ("hy2" in cfg["nodes"]):
        messages.append("已保留 HY2 固定端口偏好，" + ("本次重新生效。" if "hy2" in cfg["nodes"] else "再次启用时生效。"))
    if p.DEVICE_NODES.intersection(previous["nodes"]) and not p.DEVICE_NODES.intersection(cfg["nodes"]):
        messages.append("所选协议不支持独立设备。要保留设备订阅，请选择支持独立身份的协议。")
    for node, filename in (("wg", "wg.conf"), ("ovpn", "client.ovpn")):
        if node in previous["nodes"] and node not in cfg["nodes"]:
            messages.append(filename + " 将停用，请改用其他节点。")
        elif node in cfg["nodes"] and (node not in previous["nodes"] or previous["host"] != cfg["host"]
                or previous["ports"][node] != cfg["ports"][node]
                or previous.get("egress", "dual") != cfg.get("egress", "dual")):
            messages.append("使用原生配置的设备请重新导入 " + filename + "。")
    return "\n".join(messages)


def changes(args, previous, cfg, protected=()):
    before = set(p.protocols(previous)) if previous else set()
    after = set(p.protocols(cfg))
    old_ports = previous_ports(previous)
    new_ports = set(svc.ports_for(cfg))
    if previous:
        print("当前", mode_summary(before), "、".join(p.protocols(previous)))
        print(migration_notice(previous, cfg))
    if args.plan:
        if not previous:
            print("首次安装将启动代理核心和订阅服务。")
        else:
            print("完整升级会核对程序、服务和运行配置，不能复用时会重启代理核心，连接可能中断。")
            print("只调整客户端 IPv6 可用 sudo onevpn subscription --client-ipv6 "
                  + client_policy(cfg).mode + " --plan 预览，无需重启代理核心。")
    if not cfg.get("cert"):
        mode = "TLS-ALPN-01，需放行 TCP 443" if cfg.get("challenge") == "tls" else "HTTP-01，需放行 TCP 80"
        changed = previous and (previous.get("cert") or previous.get("challenge") != cfg.get("challenge"))
        print(("证书验证方式将变更为 " if changed else "证书验证 ") + mode + f" 入站。网页端口 TCP {cfg['ports']['web']}。")
    for label, names in (("新增", after-before), ("保留", after & before), ("停用", before-after)):
        print(label + "协议", "、".join(k for k in p.PROTOCOLS if k in names) or "无")
    old_usage = old_ports | {("udp", n) for n in hop_ports(previous)}
    new_usage = new_ports | {("udp", n) for n in hop_ports(cfg)}
    print("新增端口", svc.format_ports(new_ports - old_usage) or "无")
    print("停用端口", svc.format_ports(old_ports - new_usage) or "无")
    transfer = p.handoff(previous, cfg)
    if transfer:
        print("网页与代理核心需要交接端口", svc.format_ports(transfer), "，切换时将短暂中断连接。")
    show_hop_changes(previous, cfg)
    print("出口", p.EGRESS[previous.get("egress", "dual")] if previous else "未安装", "→", p.EGRESS[cfg["egress"]])
    print("TCP 拥塞控制", bbr.current(), "→", "保留系统设置" if args.no_bbr else
          "使用系统内核 BBR（保留自定义算法）" if args.bbr == "system" else
          "预检 BBRv3，换核需单独确认" if args.bbr == "v3" else
          "沿用当前内核，尝试将 CUBIC 调整为 BBR")
    values, note = performance.plan(cfg, protected) if args.udp_tuning else ({}, "保留系统设置")
    print("UDP Socket 上限", note)
    return values


def inspect_performance(args):
    if args.action == "diagnose" or args.operation == "status":
        performance.notice()
    elif args.plan:
        performance.notice(deployment_only=True)
    try:
        cfg, cred = read_state()
        cfg = cfg or {}
        state = kernel.read_state()
        managed = "是" if state.get("version") == platform.release() else "否"
    except (OSError, ValueError, RuntimeError):
        cfg, managed = {}, performance.UNKNOWN
    if not cfg:
        print("无法读取已有配置，仅显示可见的系统信息。")
    if args.action == "diagnose":
        if not 1 <= args.duration <= 300:
            raise ValueError("采样时长需在 1 到 300 秒之间。")
        performance.diagnose(cfg, args.duration)
        if args.speed:
            performance.speed(cfg.get("egress", "dual") if cfg else None)
        if args.connectivity:
            if not cfg:
                raise RuntimeError("无法确认本机订阅和出口设置，已跳过联网检查。")
            try:
                svc.health(cfg, cred["token"], seconds=2)
                print("本机监听、TLS 和订阅检查通过。")
                local = True
            except (RuntimeError, OSError, ValueError, subprocess.SubprocessError) as exc:
                print(f"本机监听、TLS 或订阅异常（{type(exc).__name__}），请运行 sudo onevpn check。")
                local = False
            active = bool(p.checked_nodes(p.protocols(cfg), cfg.get("health_check", "default")))
            ok = performance.connectivity(cfg.get("egress", "dual"), p.check_url(cfg) if active else None)
            if cfg.get("hy2_hop") and cfg.get("hy2_client") != "fixed":
                print("出口检测不经过客户端的 HY2 跳跃。若长连接周期性中断，可执行 "
                      "sudo onevpn subscription --hy2-client fixed 并刷新订阅，改用 auto 可恢复。")
            if not local or not ok:
                raise RuntimeError("部分检查未通过，请按上面的分项结果排查。")
    elif args.operation == "status":
        network_status()
        performance.status(cfg, managed)
    elif args.operation == "restore":
        if performance.restore(args.plan) is False:
            raise RuntimeError("UDP 参数归属或状态无法确认，未完成恢复。核对记录后重试 sudo onevpn performance restore。")
    else:
        protected = set()
        if not args.plan and not performance.recover(protected):
            raise RuntimeError("无法安全应用 UDP 参数，未覆盖已有设置。")
        values, note = performance.plan(cfg, protected)
        print("UDP Socket 上限", note)
        if not args.plan and values:
            if not performance.apply(values):
                raise RuntimeError("UDP 调整没有提交，请核对当前状态。")
            print("现有连接不变。如需重新创建监听套接字，可在方便中断连接时运行 onevpn restart。")


def staging():
    return tempfile.TemporaryDirectory(prefix=".incoming-", dir=APP)


def execute(args):
    with contextlib.ExitStack() as resources:
        return execute_command(args, resources)


def certificate_inputs(cfg, limited):
    if not cfg.get("cert"):
        return
    if limited:
        print("未核验自备证书及私钥的存在性和可读性，请使用 sudo 预览。")
        return
    for option in ("cert", "key"):
        path = Path(cfg[option])
        if not path.is_file() or not path.stat().st_mode & 0o444 or not os.access(path, os.R_OK):
            raise ValueError(f"--{option} 应指向存在且可读的普通文件。")
    print("证书和私钥路径可读，实际安装时再校验内容和信任链。")


def install_plan(args, previous, limited=False, credentials=None):
    trial = not limited and kernel.read_state().get("phase") == "trial"
    if trial and not args.plan:
        raise RuntimeError("内核试启动待确认，请先确认或回退，再更新软件。")
    cfg = check_params(args, previous)
    if args.plan:
        certificate_inputs(cfg, limited)
        if not limited:
            release.preview(args.cache, BIN, cfg["nodes"])
    if "xhttp" in cfg["nodes"]:
        print("VLESS XHTTP 使用独立的 TCP 端口。升级后请刷新原 clash.yaml 订阅。")
    if cfg.get("naive"):
        print("主订阅将包含 NaiveProxy 的 Naive HTTPS 和 Naive QUIC。Windows 和 Android 推荐 OneClash。"
              "FlClash 0.9.7+ 和 Mihomo 1.19.36+ 可用，旧内核可能拒绝整份配置。")
    elif previous and previous.get("naive_port"):
        print("将停用 NaiveProxy，移除专用监听和密码。")
    print("iPhone 和 iPad 推荐 Shadowrocket（小火箭），使用同一份通用订阅。")
    if (previous and "reality" in previous["nodes"] and "reality" in cfg["nodes"]
            and p.is_ip(previous["host"]) and (LIVE / "server.json").is_file()):
        old = json.loads((LIVE / "server.json").read_text(encoding="utf-8"))
        if any(n.get("tag") == "reality" and n.get("tls", {}).get("server_name") == "onevpn.invalid"
               for n in old.get("inbounds", ())):
            print("从旧版纯 IP 部署升级时，REALITY 握手名称会改变。升级后请在所有设备刷新订阅，单独导入的节点请重新导入。")
    interactive = not args.plan and sys.stdin.isatty() and not (args.accept_tos or args.cert or args.acme or args.port)
    if limited:
        print("权限受限，未读取已有安装。按全新安装预览，无法确认升级条件。请用 sudo bash OneVPN.sh --plan 核对升级。")
        if args.enable_ufw or args.ufw:
            print("未检查防火墙或 SSH 端口，须在目标主机以 root 预览。")
        return cfg, interactive
    previous_family = previous.get("egress", "dual") if previous else None
    available = network_status()
    decision = egress_plan(previous_family, args.egress, available)
    if (not args.plan and not args.egress and sys.stdin.isatty() and
            (decision.needs_choice or (interactive and args.mode is None and args.only is None))):
        answer = choose_egress(decision.target, available)
        if answer != decision.target:
            decision = egress_plan(previous_family, answer, available)
    cfg["egress"] = decision.target
    describe_egress(decision)
    if decision.reason:
        if not args.plan:
            raise ValueError(f"{decision.reason}，已停止安装或升级，保留原配置。")
        return None, interactive
    if trial:
        raise RuntimeError("内核试启动待确认，确认或回退之前无法升级。")
    if args.plan and deployment.JOURNAL.exists():
        raise RuntimeError("软件更新尚未提交，须先恢复上次部署。")
    history, _ = portal.plan(DATA / "managed.json", LIVE / "web.json",
                             bool(previous and (LIVE / "web.json").is_file() and CLI.is_file()),
                             available=getattr(args, "asset_repairs", None))
    if history:
        cfg["portal_previous"] = history
    else:
        cfg.pop("portal_previous", None)
    if credentials and credentials.get("devices") and not set(cfg["nodes"]).intersection(p.DEVICE_NODES):
        raise ValueError("当前选择会使已有设备订阅全部失效。请保留至少一个支持独立身份的协议。")
    svc.preflight(cfg, previous, fixed_ports(args), credentials)
    if ("hy2" in cfg["nodes"] and not cfg.get("hy2_hop") and not args.no_hy2_hop
            and (previous is None or args.hy2_hop == "auto")):
        try:
            span = svc.random_hop(cfg)
            # Check nft support without touching host rules. Explicit requests must succeed.
            probe = {"range": span, "port": cfg["ports"]["hy2"], "tag": "OneVPN-" + secrets.token_hex(8)}
            exposure.redirect(None, probe, preview=True)
        except (RuntimeError, OSError, subprocess.SubprocessError) as exc:
            if args.hy2_hop == "auto":
                raise
            print(f"无法自动启用 HY2 跳跃（{exc}），仅使用主端口。")
        else:
            cfg["hy2_hop"] = span
            print("自动选择 HY2 跳跃范围，请在云安全组额外放行 UDP %d-%d。" % tuple(span))
    print("订阅和下载使用 HTTPS（HTTP/2，兼容 HTTP/1.1），网页仅监听 TCP。")
    if args.plan:
        ports = svc.ports_for(cfg)
        trial_fw = fw.offer(ports, explicit=args.enable_ufw, preview=True)
        exposure.plan(cfg, ports, args.ufw or args.enable_ufw and not trial_fw, preview=True)
        show_capacity(cfg, credentials, supplied=bool(args.cert))
    return cfg, interactive


def execute_command(args, resources):
    binaries = BIN
    if args.action == "cache":
        return cache_command(args)
    if args.action in ("performance", "diagnose"):
        inspect_performance(args)
        return
    op = args.action
    limited = op == "install" and args.plan and (not sys.platform.startswith("linux") or os.geteuid() != 0)
    change = op in ("install", "uninstall") or op == "kernel" and args.operation == "install"
    if change and not limited and fw.pending():
        raise RuntimeError("防火墙待确认，请先运行 sudo onevpn firewall status，再确认或回退。")
    if op == "uninstall":
        return uninstall()
    if op == "status":
        performance.notice()
        if fw.pending():
            fw.status()
        if removal.pending():
            print(removal.remaining(removal.pending()))
    previous, cred = (None, None) if limited else read_state()
    if op == "kernel":
        kernel.command(args.operation, previous is not None)
        return
    if previous and (op == "subscription" or (op == "install" and policy_install(args))):
        return subscription(args, previous, cred)
    retired = set()
    udp = {}
    if op == "install":
        cfg, interactive = install_plan(args, previous, limited, cred)
        if cfg is None:
            return 1
        if args.plan:
            if not limited:
                performance.notice()
            if limited:
                print(mode_summary(p.protocols(cfg)))
                print("代理出口  " + p.EGRESS[cfg["egress"]])
                show_checks(cfg)
                print("随机端口须在目标服务器以 root 预览。订阅优先 TCP 443，保留证书验证端口。")
                print("启用协议  " + "、".join(p.PROTOCOLS[n] for n in p.protocols(cfg)))
                print("TCP 拥塞控制", "保留系统设置" if args.no_bbr else
                      "预检 BBRv3，换核需单独确认" if args.bbr == "v3" else "默认保留当前内核，尝试启用系统 BBR")
                return
            show_ports(cfg)
            changes(args, previous, cfg)
            print("出口和端口预检通过，可以继续安装或升级。")
            return
        print("代理出口  " + p.EGRESS[cfg["egress"]])
        print("OneVPN  ·  " + mode_summary(p.protocols(cfg)) + "  ·  默认" + p.check_label(cfg))
        show_checks(cfg)
        if not args.no_bbr:
            print("自检后优先启用内核已有的 BBR。另装 BBRv3 内核需通过预检并单独确认。")
        print("启用协议  " + "、".join(p.PROTOCOLS[n] for n in p.protocols(cfg)))
        if not p.is_ip(cfg["host"]):
            socket.getaddrinfo(cfg["host"], None, type=socket.SOCK_STREAM)
        old_ports = previous_ports(previous)
        ports = set(svc.ports_for(cfg))
        retired = old_ports - ports
        if cfg.get("challenge") == "tls":
            print("已为证书签发和续期预留 TCP 443，订阅使用 TCP " + str(cfg["ports"]["web"]) + "。")
        print("请在云安全组放行  " + svc.port_summary(cfg), flush=True)
        ask = not (args.accept_tos or args.no_ufw or args.ufw) and sys.stdin.isatty()
        trial_fw = fw.offer(ports, interactive=ask, explicit=args.enable_ufw)
        add = args.ufw or args.enable_ufw and not trial_fw
        network_docs = firewall(cfg, ports) if add else exposure.plan(cfg, ports, interactive=ask)
        protected = set()
        performance.recover(protected)
        udp = changes(args, previous, cfg, protected)
        binaries = Path(resources.enter_context(staging()))
        release.install_bins(binaries, args.cache, reuse=BIN, nodes=cfg["nodes"])
        temporary = exposure.challenge_rules(svc.ports_for(cfg), network_docs)
        if temporary:
            resources.enter_context(deployment.challenge(temporary))
    elif not previous:
        raise RuntimeError("尚未安装，请先运行 sudo bash OneVPN.sh。")
    else:
        cfg = previous

    if op == "firewall":
        if args.operation == "enable" and kernel.read_state().get("phase") == "trial":
            raise RuntimeError("请先确认或回退内核试启动。")
        return fw.command(args.operation, cfg, svc.ports_for(cfg))
    if op == "device":
        device(args, cfg, cred)
    elif op == "egress":
        if args.family is None:
            network_status()
            print("当前代理出口  " + p.EGRESS[cfg.get("egress", "dual")])
            show_client_policy(cfg)
            return
        check_egress(args.family)
        cfg = dict(previous, egress=args.family)
        pem = live_pem()
        files = p.render(cfg, cred, pem["certificate"], pem["key"])
        if args.family == previous.get("egress", "dual"):
            unchanged(cfg, cred, files)
            print("代理出口及运行配置未变，无需重启。")
            return
        activate(cfg, cred, files)
        print("代理出口  " + p.EGRESS[args.family] + "。请刷新订阅或重新导入原生配置。")
        show_client_policy(cfg)
    elif op == "url":
        urls(cfg, cred)
    elif op == "ports":
        show_ports(cfg)
    elif op in ("status", "check", "restart"):
        if op == "restart":
            deployment.restart_managed(WEB, CORE, control=svc.ctl)
        print(f"{cfg['host']}  ·  {mode_summary(p.protocols(cfg))}")
        print("代理出口  " + p.EGRESS[cfg.get("egress", "dual")])
        show_client_policy(cfg)
        kernel.status()
        print(svc.port_summary(cfg))
        show_hy2_client(cfg)
        units = {unit: svc.active(unit) for unit in (CORE, WEB, TIMER, svc.DOWNLOAD_SOCKET)}
        for unit, active in units.items():
            print(("运行中  " if active else "未运行  ") + unit)
        issue = renewal.report(DATA, cfg, expiry(live_pem()["certificate"]), RENEW,
                               timer=renewal.timer_status(TIMER))
        if issue:
            print(issue)
        if "ovpn" in cfg["nodes"]:
            state, message = ovpn_status(cred["ovpn"])
            print(message)
            if op != "status" and state in ("fail", "unknown"):
                raise RuntimeError("OpenVPN 独立证书异常，请核对证书和续期任务。")
        if op != "status":
            pem = live_pem()
            if not matches_render(p.render(cfg, cred, pem["certificate"], pem["key"])):
                raise RuntimeError("当前配置、订阅或原生文件与保存的身份不一致，请核对 sudo onevpn doctor。")
            svc.validate(LIVE, readonly=op == "check")
            verify_endpoints(cfg, cred)
            exposure.verify(inspect_live=True)
            missing = [unit for unit, active in units.items() if not active]
            if missing:
                raise RuntimeError("服务或套接字未运行，请检查 " + "、".join(missing))
            if issue:
                raise RuntimeError("当前本机 TLS 和订阅可用，但证书续期检查异常。")
            print("本机检查通过，包含配置、端口归属、TLS 证书、订阅内容与无效令牌。")
    else:
        prior_ovpn = (cred or {}).get("ovpn") if "ovpn" in cfg["nodes"] else None
        if prior_ovpn and op in ("renew", "install"):
            state, message = ovpn_status(prior_ovpn)
            if state != "pass":
                print(message, flush=True)
        if op in ("rotate-all", "rotate-link", "rotate-node"):
            old_pem = live_pem()
            cert, key = old_pem["certificate"], old_pem["key"]
        else:
            # Upgrades keep a managed certificate with more than 72 hours left
            # instead of contacting ACME; renew and the timer still check it.
            cert, key = certs.obtain(cfg, binaries / "lego", DATA / "acme", reuse=op == "install")
            if op == "install":
                print("TLS 证书和私钥已就绪，正在生成并校验节点配置…", flush=True)
        if op == "rotate-all":
            devices = {name: p.new_device(item["slot"]) for name, item in cred.get("devices", {}).items()}
            cred = None
        if op == "rotate-node":
            if args.node not in p.protocols(cfg):
                raise ValueError("该节点未启用。")
            p.forget_node(cred, args.node)
        if op == "rotate-link":
            cred["token"] = secrets.token_urlsafe(32)
        if cred and previous["host"] != cfg["host"]:
            # Never reuse an old OpenVPN server identity under a new hostname.
            cred.pop("ovpn", None)
            if "ovpn" in cfg["nodes"]:
                print("域名或 IP 变更，正在重新生成 OpenVPN 专用证书。")
        elif (cred and op not in ("rotate-link", "rotate-node") and "ovpn" in cfg["nodes"] and "ovpn" in cred
              and certs.ovpn_due(cred["ovpn"])):
            cred["ovpn"] = p.ovpn_identity(cfg["host"])
            print("OpenVPN 独立证书即将到期，正在更新。请刷新订阅或重新导入 client.ovpn。")
        if op == "install" and cred and not cfg.get("naive"):
            p.forget_node(cred, "naive")
        cred = p.credentials(cfg["host"], binaries / "sing-box", nodes=p.protocols(cfg), existing=cred)
        if prior_ovpn and cred.get("ovpn") != prior_ovpn:
            cred["ovpn"]["rotated"] = int(time.time())
        if op == "rotate-all" and devices:
            cred["devices"] = devices
            p.credentials(cfg["host"], binaries / "sing-box", nodes=p.protocols(cfg), existing=cred)
        files = p.render(cfg, cred, cert, key)
        if op == "install":
            files.update(network_docs)
        if op == "renew" and matches_render(files):
            # Do not report an unchanged subscription without checking the devices.
            verify_endpoints(cfg, cred, seconds=3)
            for unit in (TIMER, svc.DOWNLOAD_SOCKET):
                if not svc.active(unit):
                    raise RuntimeError(f"{unit} 未运行，请执行 sudo onevpn check。")
            print("运行配置、原生文件和订阅已核对，无需重启。")
            return
        activate(cfg, cred, files, install=op == "install", web_only=op == "rotate-link", retired=retired,
                 enable_bbr=op == "install" and not args.no_bbr, binaries=binaries, udp=udp)
        count = len(cfg["nodes"]) + (2 if cfg.get("naive_port") else 0)
        print(f"已启用 {count} 个节点，本机检查通过。")
        if op == "rotate-all" and devices:
            print("设备链接也已更新。请运行 onevpn device url 设备名。")
        if op == "install":
            print("请确认云安全组已放行  " + svc.port_summary(cfg))
            if cfg.get("hy2_hop"):
                print("另需放行 UDP %d-%d。" % tuple(cfg["hy2_hop"]))
            show_hop_changes(previous, cfg)
            unused = retired - {("udp", n) for n in hop_ports(cfg)}
            if unused:
                print("OneVPN 已不再使用  " + svc.format_ports(unused))
                print("请核对云安全组和主机防火墙，确认其他服务也不需要后再移除旧放行规则。")
            if previous:
                print(migration_notice(previous, cfg))
        if op != "renew":
            urls(cfg, cred)
        if op == "install" and trial_fw:
            print("OneVPN 已安装。现在单独设置主机防火墙。", flush=True)
            fw.activate(ports, trial_fw)
        elif op == "install" and not args.no_bbr:
            kernel.offer(args.bbr, previous is None and interactive)


def prepare_readonly(args, *, privileged=None):
    """Repeat the read-only installation checks before a --plan preview."""
    if (args.action != "install" or not sys.platform.startswith("linux")
            or not Path("/run/systemd/system").is_dir()):
        return
    if privileged is None:
        privileged = os.geteuid() == 0
    if privileged:
        check_owned()
        managed_files()
        args.asset_repairs = preflight_installation(preview=True)


def readonly(args):
    return (args.action in ("diagnose", "status", "url", "ports", "check")
            or args.action == "egress" and args.family is None
            or args.action == "device" and args.operation in ("list", "url")
            or args.action == "cache" and (args.plan or args.operation != "clean" and args.mib is None)
            or args.action == "subscription" and (args.plan or not policy_requested(args))
            or args.action == "performance" and (args.plan or args.operation == "status")
            or args.action == "install" and args.plan
            or args.action in ("kernel", "firewall") and args.operation in ("plan", "status"))


def interrupted_removal(action, *, preview):
    deleting = removal.pending()
    if not deleting or action == "uninstall":
        return
    if deleting["step"] == "files" and not CLI.exists() and action == "install":
        if preview:
            print("上次卸载仅剩收尾，实际安装将先完成清理。本次预览不修改文件。")
        else:
            removal.finish(deleting)
    else:
        raise RuntimeError(removal.remaining(deleting))


@contextlib.contextmanager
def query_snapshot(args):
    """Share the writer's lock without creating a lock file or starting recovery."""
    if not sys.platform.startswith("linux") or os.geteuid() != 0:
        if args.action not in ("install", "diagnose", "performance"):
            raise RuntimeError("读取安装状态需要在服务器上使用 sudo。")
        yield
        return
    import fcntl
    path = DATA / "lock"
    if DATA.is_symlink() or path.is_symlink():
        raise RuntimeError("配置目录或锁文件被重定向。")
    with contextlib.ExitStack() as stack:
        if path.is_file():
            lock = stack.enter_context(path.open("rb"))
            try:
                fcntl.flock(lock, fcntl.LOCK_SH | fcntl.LOCK_NB)
            except BlockingIOError:
                raise RuntimeError("另一个事务正在执行，尚无稳定快照，请稍后重试。") from None
            if not os.path.samestat(os.fstat(lock.fileno()), path.stat()):
                raise RuntimeError("锁文件已被替换，请稍后重试。")
        elif LIVE.exists() or LIVE.is_symlink():
            raise RuntimeError("缺少受管锁文件，无法确认配置快照。")
        if deployment.JOURNAL.exists():
            raise RuntimeError("软件更新尚未提交。查询不会恢复，请核对 sudo systemctl status onevpn-recover.service。")
        interrupted_removal(args.action, preview=True)
        yield


def main():
    args = parser().parse_args()
    if args.action == "doctor":
        import doctor
        return doctor.run(args, sys.modules[__name__])
    if args.action is None:
        parser().print_help()
        return
    if readonly(args):
        with query_snapshot(args):
            prepare_readonly(args)
            return execute(args)
    if not sys.platform.startswith("linux") or not Path("/run/systemd/system").is_dir():
        raise RuntimeError("请在运行 systemd 的 Debian 或 Ubuntu 服务器上执行。")
    if os.geteuid() != 0:
        raise RuntimeError("需要 sudo 或 root 权限。")
    import fcntl
    os.umask(0o077)
    os.environ["PATH"] = "/usr/sbin:/usr/bin:/sbin:/bin"
    check_owned()
    setup_dirs()
    with (DATA / "lock").open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            print("另一个安装或续期任务正在执行，正在等待它结束…", flush=True)
            fcntl.flock(lock, fcntl.LOCK_EX)
            # Re-import the current release after waiting for a concurrent update.
            lock.close()
            os.execv(sys.executable, [sys.executable, "-EsB", *sys.argv])
        interrupted_removal(args.action, preview=False)
        tracking = renewal.track(DATA, read_state) if args.action == "renew" else contextlib.nullcontext()
        with tracking:
            recovered = deployment.recover(repair_tls=args.action in ("renew", "install"))
            if recovered == deployment.TLS_REPAIRED:
                print("已恢复原配置并验证替换后的 TLS 证书，订阅及设备身份保持不变。")
                if args.action == "renew":
                    return
                # An upgrade invoked from the bundle can safely restart its preflight
                # after repairing an older installation with that version's renderer.
                if SOURCE != APP:
                    os.execv(sys.executable, [sys.executable, "-EsB", *sys.argv])
            if recovered:
                raise RuntimeError("已处理上一次中断的事务，请重新执行命令。")
            deployment.clear()
            deployment.gc()
            if args.action in ("install", "renew", "device", "rotate-link", "rotate-node", "rotate-all",
                               "egress", "subscription", "restart"):
                preflight_installation()
            for path in APP.glob(".incoming-*"):
                if path.is_dir() and not path.is_symlink():
                    shutil.rmtree(path)
            return execute(args)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (KeyboardInterrupt, EOFError):
        sys.exit("操作已取消。")
    except (ValueError, RuntimeError, OSError, subprocess.SubprocessError) as exc:
        sys.exit(f"OneVPN 执行失败：{exc}")
