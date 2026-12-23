#!/usr/bin/env python3
"""OneVPN command-line entry point, run via install.sh or the installed onevpn wrapper."""
import argparse
import copy
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile

import certs
import profiles as p
import release
import services as svc
from services import APP, BIN, DATA, LIVE, CLI, UNITS, WEB, CORE, TIMER, RENEW, MARKER

SOURCE = Path(__file__).resolve().parent
MODULES = ("profiles.py", "release.py", "services.py", "certs.py", "onevpn.py")


def parser():
    cli = argparse.ArgumentParser(prog="onevpn", description="管理个人 VPN 和 Mihomo 订阅")
    cmds = cli.add_subparsers(dest="action")
    deploy = cmds.add_parser("install", help="初次安装或更新，默认复用现有密钥及设置", prog="bash OneVPN.sh")
    deploy.add_argument("--host", help="已解析的域名或公网 IPv4")
    deploy.add_argument("--email", help="可选的 Let's Encrypt 账户邮箱")
    deploy.add_argument("--accept-tos", action="store_true", help="同意 Let's Encrypt 服务条款")
    deploy.add_argument("--cert", help="自备 PEM 证书完整链的绝对路径，需同时传入 --key")
    deploy.add_argument("--key", help="自备 PEM 私钥的绝对路径")
    deploy.add_argument("--acme", action="store_true", help="从自备证书切换到自动签发")
    deploy.add_argument("--only", help="按逗号选择，默认 all。支持 " + ",".join(p.NODES))
    deploy.add_argument("--port", action="append", default=[], metavar="NAME=PORT",
                        help="可选，固定指定端口，如 --port web=7443。省略时自动避开占用")
    deploy.add_argument("--ufw", action="store_true", help="给已启用的 UFW 添加所需入站规则")
    deploy.add_argument("--cache", help="从指定目录读取已下载的三个官方 tar.gz 包")
    deploy.add_argument("--plan", action="store_true", help="只列出所需端口，不安装")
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


def check_params(args, old):
    cfg = copy.deepcopy(old or {"ports": p.PORTS, "nodes": list(p.NODES)})
    if args.only is not None:
        cfg["nodes"] = list(p.NODES) if args.only == "all" else [n.strip() for n in args.only.split(",")]
    for item in args.port:
        name, eq, port = item.partition("=")
        if name not in p.PORTS or not eq or not port.isdecimal():
            raise ValueError("端口格式错误，请使用 --port reality=8443 等。")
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
    p.bindings(cfg)
    if not args.plan or args.host:
        cfg["host"] = p.clean_host(args.host or cfg.get("host") or ask_address())
    if not args.plan and not cfg.get("cert"):
        email = args.email or cfg.get("email", "")
        if email and (not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", email) or email.startswith("-")):
            raise ValueError("证书账户邮箱格式错误。")
        if not args.accept_tos and (not old or old.get("cert") or old.get("email", "") != email):
            print("证书将自动申请并续期。Let's Encrypt 条款见 https://letsencrypt.org/repository/")
            if not sys.stdin.isatty() or input("同意条款并开始安装？[y/N] ").strip().lower() not in ("y", "yes", "是", "同意"):
                raise ValueError("自动签发需同意条款，或提供已有的 --cert 和 --key。")
        cfg["email"] = email
    return cfg


def show_ports(cfg):
    print("\n需要允许的入站端口")
    print(svc.port_summary(cfg))
    for (net, port), name in svc.ports_for(cfg).items():
        method = "TLS-ALPN-01" if cfg.get("challenge") == "tls" else "HTTP-01"
        label = {"web": "HTTPS 订阅", "acme": method + " 证书签发与续期"}.get(name)
        print(f"  {port:5}/{net}   {name:<9} {label or p.NODES[name][2]}")
    print("请同时检查云安全组与主机防火墙。")


def urls(cfg, cred, brief=False):
    suffix = "" if cfg["ports"]["web"] == 443 else ":" + str(cfg["ports"]["web"])
    base = f"https://{cfg['host']}{suffix}/s/{cred['token']}/"
    if brief:
        print("\n在 Clash Verge、FlClash 或 Clash Meta 导入或刷新下方订阅，选择「规则」和「自动优选」。")
        if (LIVE / "shadowrocket.txt").is_file():
            print("Shadowrocket 可用同一地址添加节点订阅，分流配置见 sudo onevpn url。")
        print(base + "clash.yaml")
        print("\n请勿分享链接。再次查看或获取兼容订阅，请运行 sudo onevpn url")
        return
    print("\n订阅链接包含全部连接凭据，请勿分享。")
    for name, label in (("clash.yaml", "通用订阅，默认输出 Clash 完整配置"), ("compat.yaml", "Clash 兼容订阅"),
                        ("shadowrocket.txt", "Shadowrocket 节点订阅（类型 Subscribe）"),
                        ("shadowrocket.conf", "Shadowrocket 可选分流配置（添加节点后在「配置」里导入并启用）"),
                        ("proxies.yaml", "仅节点，供 proxy-providers 使用")):
        if (LIVE / name).exists():
            print(label + "\n" + base + name)
    for name in ("wg.conf", "client.ovpn"):
        if (LIVE / name).exists():
            print("原生客户端配置  " + str(LIVE / name))


def atomic(path, text, mode=0o600):
    with tempfile.NamedTemporaryFile("w", dir=path.parent, encoding="utf-8", delete=False) as tmp:
        tmp.write(text)
        tmp.flush()
        os.fsync(tmp.fileno())
    source = Path(tmp.name)
    source.chmod(mode)
    source.replace(path)


def check_owned():
    for path in (CLI, *(UNITS / name for name in svc.service_files())):
        if path.is_symlink() or (path.exists() and MARKER not in path.read_text(encoding="utf-8")[:100]):
            raise RuntimeError(f"发现非本项目的同名文件 {path}，不会覆盖。")
    for root in (APP, DATA):
        if root.is_symlink() or (root.exists() and any(root.iterdir()) and not (root / ".onevpn").is_file()):
            raise RuntimeError(f"目录 {root} 不是受管目录。")


def setup_dirs():
    for root in (APP, DATA):
        root.mkdir(mode=0o700, exist_ok=True, parents=True)
        root.chmod(0o755 if root == APP else 0o700)
        (root / ".onevpn").touch(mode=0o600, exist_ok=True)


def install_files():
    for name in MODULES:
        atomic(APP / name, (SOURCE / name).read_text(encoding="utf-8"), 0o644)
    CLI.parent.mkdir(parents=True, exist_ok=True, mode=0o755)
    atomic(CLI, f'#!/bin/sh\n{MARKER}\nexec /usr/bin/python3 -EsB {APP}/onevpn.py "$@"\n', 0o755)
    for name, body in svc.service_files().items():
        atomic(UNITS / name, body, 0o644)
    svc.ctl("daemon-reload")


def read_state():
    if not LIVE.exists():
        if LIVE.is_symlink():
            raise RuntimeError("current 指向的配置已丢失，请先恢复备份。")
        return None, None
    state = json.loads((LIVE / "state.json").read_text(encoding="utf-8"))
    return state["settings"], state["credentials"]


def live_pem():
    web = json.loads((LIVE / "web.json").read_text(encoding="utf-8"))
    return web["apps"]["tls"]["certificates"]["load_pem"][0]


def expiry(pem):
    result = subprocess.run(["openssl", "x509", "-noout", "-enddate"], input=pem,
                            text=True, capture_output=True, check=True)
    return result.stdout.strip().split("=", 1)[-1]


def switch_to(directory):
    link = DATA / (".link-" + secrets.token_hex(6))
    link.symlink_to(directory.name, target_is_directory=True)
    link.replace(LIVE)


def activate(cfg, cred, files, install=False, web_only=False):
    """Stage all artifacts; keep previous configuration until both services are healthy."""
    old = LIVE.resolve(strict=True) if LIVE.exists() else None
    candidate = Path(tempfile.mkdtemp(prefix="set-", dir=DATA))
    changed = False
    try:
        for name, body in files.items():
            atomic(candidate / name, body)
        atomic(candidate / "state.json", json.dumps({"settings": cfg, "credentials": cred}, indent=2))
        svc.validate(candidate)
        if install:
            print("配置校验通过，正在启动订阅和节点服务…", flush=True)
            install_files()
        switch_to(candidate)
        changed = True
        svc.ctl("restart", WEB)
        if not web_only:
            svc.ctl("restart", CORE)
        if install:
            print("正在自检本机端口和 HTTPS 订阅…", flush=True)
        svc.health(cfg, cred["token"])
        if install:
            svc.ctl("enable", WEB, CORE, TIMER)
            svc.ctl("start", TIMER)
    except BaseException:
        if changed:
            if old:
                switch_to(old)
                svc.ctl("restart", WEB, CORE, check=False)
                print("启动或自检失败，已切回上一次配置。", file=sys.stderr)
            else:
                svc.ctl("disable", "--now", TIMER, CORE, WEB, check=False)
                LIVE.unlink(missing_ok=True)
        shutil.rmtree(candidate)
        raise
    if old and old.parent == DATA and old.name.startswith("set-"):
        shutil.rmtree(old)


def firewall(cfg):
    if not shutil.which("ufw"):
        raise RuntimeError("没有找到 UFW。请去掉 --ufw，并自行检查主机防火墙。")
    status = subprocess.check_output(["ufw", "status"], env={**os.environ, "LC_ALL": "C"}, text=True)
    if "Status: active" not in status:
        print("UFW 未启用，未添加规则。")
        return
    for net, port in svc.ports_for(cfg):
        subprocess.run(["ufw", "allow", f"{port}/{net}", "comment", "OneVPN"], check=True)


def uninstall():
    check_owned()
    svc.ctl("disable", "--now", TIMER, CORE, WEB)
    svc.ctl("stop", RENEW, check=False)
    for name in svc.service_files():
        (UNITS / name).unlink(missing_ok=True)
    svc.ctl("daemon-reload")
    CLI.unlink(missing_ok=True)
    for name in MODULES:
        (APP / name).unlink(missing_ok=True)
    for name in release.PACKAGES:
        (BIN / name).unlink(missing_ok=True)
        (BIN / (name + ".sha256")).unlink(missing_ok=True)
    print(f"服务已移除，密钥和证书保留在 {DATA}。请检查云安全组和防火墙的旧规则。")


def execute(args):
    if args.action == "install" and args.plan:
        previous = read_state()[0] if sys.platform.startswith("linux") and os.geteuid() == 0 else None
        cfg = check_params(args, previous)
        if sys.platform.startswith("linux"):
            svc.preflight(cfg, bool(previous), {item.split("=")[0] for item in args.port})
        show_ports(cfg)
        return
    previous, cred = read_state()
    op = args.action
    if op == "uninstall":
        uninstall()
        return
    if op == "install":
        if not previous and not args.only:
            print(f"OneVPN  ·  默认安装全部 {len(p.NODES)} 个节点，自动优选线路。")
        cfg = check_params(args, previous)
        if not p.is_ip(cfg["host"]):
            socket.getaddrinfo(cfg["host"], None, type=socket.SOCK_STREAM)
        svc.preflight(cfg, bool(previous), {item.split("=")[0] for item in args.port})
        if cfg.get("challenge") == "tls":
            print("已为证书签发和续期预留 TCP 443，订阅使用 TCP " + str(cfg["ports"]["web"]) + "。")
        print("请在云安全组放行  " + svc.port_summary(cfg), flush=True)
        release.install_bins(BIN, args.cache)
        use_ufw = args.ufw
        if not use_ufw and not previous and not args.accept_tos and sys.stdin.isatty() and shutil.which("ufw"):
            status = subprocess.check_output(["ufw", "status"], env={**os.environ, "LC_ALL": "C"}, text=True)
            if "Status: active" in status:
                use_ufw = input("检测到 UFW 防火墙，允许自动放行上面的端口？[y/N] ").strip().lower() in ("y", "yes", "是")
        if use_ufw:
            firewall(cfg)
    elif not previous:
        raise RuntimeError("尚未安装，请先运行 sudo bash OneVPN.sh。")
    else:
        cfg = previous

    if op == "url":
        urls(cfg, cred)
    elif op == "ports":
        show_ports(cfg)
    elif op in ("status", "check", "restart"):
        if op == "restart":
            svc.ctl("restart", WEB, CORE)
        print(f"{cfg['host']}  ·  {len(cfg['nodes'])} 个节点")
        print(svc.port_summary(cfg))
        for unit in (CORE, WEB, TIMER):
            print(("运行中  " if svc.active(unit) else "未运行  ") + unit)
        print("HTTPS 证书到期  " + expiry(live_pem()["certificate"]))
        if "ovpn" in cfg["nodes"]:
            print("OpenVPN 证书到期  " + expiry(cred["ovpn"]["client.crt"]))
        if op != "status":
            svc.validate(LIVE)
            svc.health(cfg, cred["token"])
            if not svc.active(TIMER):
                raise RuntimeError("证书定时器未运行，请检查 onevpn-renew.timer。")
            print("本机检查通过，包含配置、端口归属、TLS 证书、订阅内容与无效令牌。")
    else:
        if op in ("rotate-all", "rotate-link"):
            old_pem = live_pem()
            cert, key = old_pem["certificate"], old_pem["key"]
        else:
            cert, key = certs.obtain(cfg, BIN / "lego", DATA / "acme")
            if op == "install":
                print("TLS 证书和私钥已就绪，正在生成并校验节点配置…", flush=True)
        if not cred or op == "rotate-all":
            cred = p.credentials(cfg["host"], BIN / "sing-box")
        elif op == "rotate-link":
            cred["token"] = secrets.token_urlsafe(32)
        elif previous["host"] != cfg["host"]:
            cred["ovpn"] = p.ovpn_identity(cfg["host"])
            print("域名或 IP 变更，已重新生成 OpenVPN 专用证书。")
        elif "ovpn" in cfg["nodes"] and certs.ovpn_due(cred["ovpn"]):
            cred["ovpn"] = p.ovpn_identity(cfg["host"])
            print("OpenVPN 独立证书即将到期，正在更新。请刷新订阅或重新导入 client.ovpn。")
        files = p.render(cfg, cred, cert, key)
        if op == "renew" and all((LIVE / name).is_file() and
                                 (LIVE / name).read_text(encoding="utf-8") == body
                                 for name, body in files.items()):
            print("运行配置未变，无需重启。")
            return
        activate(cfg, cred, files, install=op == "install", web_only=op == "rotate-link")
        print(f"已启用 {len(cfg['nodes'])} 个节点，本机检查通过。")
        if op == "install":
            print("请确认云安全组已放行  " + svc.port_summary(cfg))
            if previous and previous["ports"]["web"] != cfg["ports"]["web"]:
                print("订阅端口已变更，客户端请重新导入下方新地址。")
        if op != "renew":
            urls(cfg, cred, brief=op == "install")


def main():
    args = parser().parse_args()
    if args.action is None:
        parser().print_help()
        return
    if args.action == "install" and args.plan:
        execute(args)
        return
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
        execute(args)


if __name__ == "__main__":
    try:
        main()
    except (KeyboardInterrupt, EOFError):
        sys.exit("操作已取消。")
    except (ValueError, RuntimeError, OSError, subprocess.SubprocessError) as exc:
        sys.exit(f"OneVPN 执行失败：{exc}")
