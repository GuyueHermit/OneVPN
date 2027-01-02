"""Linux service lifecycle, socket ownership and local HTTPS verification."""
import contextlib
import contextvars
import errno
import http.client
import io
import json
import os
import random
import re
import socket
import ssl
import subprocess
import time
from pathlib import Path
import core
import firewall
import kernel
import portal

from profiles import NODES, PORTS, bindings, transports

APP = Path("/opt/onevpn")
BIN = APP / "bin"
DATA = Path("/var/lib/onevpn")
LIVE = DATA / "current"
CLI = Path("/usr/local/sbin/onevpn")
UNITS = Path("/etc/systemd/system")
WEB = "onevpn-web.service"
CORE = "onevpn-core.service"
DOWNLOAD_SOCKET = "onevpn-download.socket"
DOWNLOAD_SERVICE = "onevpn-download.service"
TIMER = "onevpn-renew.timer"
RENEW = "onevpn-renew.service"
MARKER = "# OneVPN managed file"
CREDENTIALS = "$" + "{CREDENTIALS_DIRECTORY}"


def service(which):
    web = which == WEB
    config = "web.json" if web else "server.json"
    cmd = (f"{BIN}/caddy run --config {CREDENTIALS}/web.json" if web else
           f"/usr/bin/python3 -IB {APP}/core.py run {CREDENTIALS}/server.json {BIN}")
    kill = "" if web else "\nKillMode=mixed"
    name = which.removesuffix(".service")
    return f"""{MARKER}
[Unit]
Description=OneVPN {"subscription (Caddy)" if web else "VPN transports"}
ConditionPathExists=!{DATA}/removal.json
ConditionPathExists=|!{DATA}/.transaction/pending.json
ConditionPathExists=|!{DATA}/.transaction/revoking
After=network-online.target{" " + DOWNLOAD_SOCKET if web else " " + WEB + " onevpn-hop.service"}
Wants=network-online.target{" " + DOWNLOAD_SOCKET if web else " onevpn-hop.service"}

[Service]
Type=simple
DynamicUser=yes
RuntimeDirectory={name}
RuntimeDirectoryMode=0700
WorkingDirectory=/run/{name}
Environment=HOME=/run/{name}
LoadCredential={config}:{LIVE}/{config}
ExecStart={cmd}{kill}
Restart=on-failure
RestartSec=5s
TimeoutStopSec=20
LimitNOFILE=1048576
LimitCORE=0
UMask=0077
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectSystem=strict
ProtectHome=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictSUIDSGID=yes
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK

[Install]
WantedBy=multi-user.target
"""


def service_files():
    return {**kernel.unit_files(), **firewall.units(), WEB: service(WEB), CORE: service(CORE),
            DOWNLOAD_SOCKET: f"""{MARKER}
[Unit]
Description=OneVPN client downloads (local socket)
ConditionPathExists=!{DATA}/removal.json
PartOf={WEB}
StopWhenUnneeded=yes

[Socket]
ListenStream=/run/onevpn-download.sock
SocketMode=0666
RemoveOnStop=yes
""",
            DOWNLOAD_SERVICE: f"""{MARKER}
[Unit]
Description=OneVPN verified client downloads
ConditionPathExists=!{DATA}/removal.json
BindsTo={DOWNLOAD_SOCKET}
After={DOWNLOAD_SOCKET}

[Service]
ExecStart=/usr/bin/python3 -I -B {APP}/downloads.py
DynamicUser=yes
CacheDirectory=onevpn-download
CacheDirectoryMode=0700
UMask=0077
NoNewPrivileges=yes
CapabilityBoundingSet=
PrivateTmp=yes
PrivateDevices=yes
ProtectSystem=strict
ProtectHome=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictSUIDSGID=yes
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
LimitCORE=0
MemoryMax=256M
TasksMax=24
TimeoutStopSec=10
""",
            "onevpn-hop.service": f"""{MARKER}
[Unit]
Description=Restore optional OneVPN Hysteria 2 UDP redirects
After=network-online.target nftables.service ufw.service
ConditionPathExists={LIVE}/hop.json
ConditionPathExists=!{DATA}/.transaction/pending.json
ConditionPathExists=!{DATA}/removal.json

[Service]
Type=oneshot
ExecStart=/usr/bin/python3 -EsB {APP}/exposure.py
CapabilityBoundingSet=CAP_NET_ADMIN
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
UMask=0077
""", RENEW: f"""{MARKER}
[Unit]
Description=Check OneVPN TLS certificate and activate renewed certificate
ConditionPathExists=!{DATA}/removal.json
After=network-online.target
Wants=network-online.target
StartLimitIntervalSec=3h
StartLimitBurst=3

[Service]
Type=oneshot
ExecStart={CLI} renew
TimeoutStartSec=10min
Restart=on-failure
RestartSec=30min
UMask=0077
""", TIMER: f"""{MARKER}
[Unit]
Description=Check OneVPN certificates every six hours
ConditionPathExists=!{DATA}/removal.json

[Timer]
OnCalendar=*-*-* 00,06,12,18:00:00
RandomizedDelaySec=15min
Persistent=true

[Install]
WantedBy=timers.target
"""}


_deadline = contextvars.ContextVar("health_deadline", default=None)


@contextlib.contextmanager
def health_budget(seconds):
    now = time.monotonic()
    end = now + seconds
    if _deadline.get() is not None:
        end = min(end, _deadline.get())
    token = _deadline.set(end)
    try:
        yield end
    finally:
        _deadline.reset(token)


def remaining(limit, stage):
    end = _deadline.get()
    if end is None:
        return limit
    left = end - time.monotonic()
    if left <= 0:
        raise TimeoutError(f"{stage} 已超过本次健康检查总时限。")
    return min(left, limit)


def ctl(*args, check=True):
    return subprocess.run(["systemctl", *args], check=check, timeout=remaining(100, "服务控制"))


def active(unit):
    return ctl("is-active", "--quiet", unit, check=False).returncode == 0


PROC = Path("/proc")
PYTHON = Path("/usr/bin/python3")
RUNTIME_ISSUES = {"unit": "服务定义被改动或尚未重新加载", "binary": "运行程序与磁盘版本不同",
                  "credential": "运行中加载的凭据与目标配置不同", "disk": "磁盘配置与候选配置不同",
                  "inactive": "服务未运行", "changed": "核对期间进程发生变化",
                  "access": "无法访问服务或进程凭据", "match": "程序、服务定义和加载的配置一致"}


# Deliberately small. Never trust Exec*, credential sources, dependencies,
# identities or environment overrides merely because the main unit matches.
LIMITS = {"MemoryMax", "MemoryHigh", "TasksMax", "CPUQuota", "CPUWeight", "IOWeight", "LimitNOFILE"}


def resource_limits(name):
    path = Path(name)
    try:
        if (not path.is_absolute() or path.suffix != ".conf" or path.is_symlink()
                or path.parent.is_symlink() or not path.is_file() or path.stat().st_size > 16384):
            return False
        if os.name == "posix" and any(p.stat().st_uid not in (0, os.geteuid()) or p.stat().st_mode & 0o022
                                      for p in (path.parent, path)):
            return False
        service_section = False
        for raw in path.read_text(encoding="utf-8").split("\n"):
            line = raw.strip()
            if not line or line.startswith(("#", ";")):
                continue
            if line == "[Service]":
                service_section = True
                continue
            key, sep, value = line.partition("=")
            if (not service_section or not sep or key.strip() not in LIMITS
                    or not re.fullmatch(r"(?:[0-9]+(?:\.[0-9]+)?[KMGT%]?|infinity)", value.strip())):
                return False
        return True
    except (ValueError, OSError):
        return False


def children(proc):
    # All engine processes are spawned from the supervisor's main thread.
    return [PROC / pid for pid in (proc / "task" / proc.name / "children").read_text().split()]


def matches_programs(proc, unit, binaries, expected):
    if unit == WEB:
        return (proc / "exe").samefile(binaries / "caddy")
    command = (proc / "cmdline").read_bytes().split(b"\0")
    if not (proc / "exe").samefile(PYTHON) or command[1:4] != [
            b"-IB", os.fsencode(APP / "core.py"), b"run"]:
        return False
    engines = children(proc)
    required = core.programs(json.loads(expected))
    return len(engines) == len(required) and all(
        any((child / "exe").samefile(binaries / name) for child in engines) for name in required)


def runtime_state(unit, candidate=None, binaries=None):
    """Use stable systemd snapshots on both sides of the process credential read."""
    document = "web.json" if unit == WEB else "server.json"
    candidate, binaries = candidate or LIVE, binaries or BIN

    def snapshot():
        info = subprocess.check_output(["systemctl", "show", unit, "-p",
                                        "MainPID,ActiveState,FragmentPath,DropInPaths,NeedDaemonReload,InvocationID"],
                                       text=True, timeout=remaining(5, "加载凭据核对"), stderr=subprocess.DEVNULL)
        return dict(line.split("=", 1) for line in info.splitlines() if "=" in line)

    for _ in range(2):
        try:
            fields = snapshot()
            pid = fields.get("MainPID", "")
            if not pid.isdigit() or not fields.get("ActiveState"):
                return "unknown", "access"
            if pid == "0" or fields["ActiveState"] != "active":
                result = ("stopped", "inactive")
            elif (fields.get("NeedDaemonReload") != "no"
                  or not all(resource_limits(n) for n in fields.get("DropInPaths", "").split())
                  or fields.get("FragmentPath") != str(UNITS / unit) or (UNITS / unit).is_symlink()
                  or (UNITS / unit).read_text(encoding="utf-8") != service(unit)):
                result = ("stale", "unit")
            else:
                proc = PROC / pid
                loaded = proc / "root/run/credentials" / unit / document
                expected = (candidate / document).read_bytes()
                if not matches_programs(proc, unit, binaries, expected):
                    result = ("stale", "binary")
                elif expected != (LIVE / document).read_bytes():
                    result = ("stale", "disk")
                elif loaded.read_bytes() != expected:
                    result = ("stale", "credential")
                else:
                    result = ("ok", "match")
            if snapshot() == fields:
                return result
        except FileNotFoundError:
            continue
        except (OSError, ValueError, subprocess.SubprocessError):
            return "unknown", "access"
    return "unknown", "changed"


def running_matches(unit, candidate, binaries):
    return runtime_state(unit, candidate, binaries)[0] == "ok"


def assert_loaded(strict=True):
    verified = True
    for unit in (CORE, WEB):
        status, reason = runtime_state(unit)
        if status == "ok":
            continue
        message = unit + " " + RUNTIME_ISSUES[reason]
        if status == "unknown":
            message += "。请在主机以 root 核对 /proc 权限后执行 sudo onevpn check。"
            if not strict:
                print("未能完整核验：" + message)
                verified = False
                continue
        else:
            message += "。请核对服务定义和程序版本，修复后执行 sudo onevpn restart。"
        raise RuntimeError(message)
    return verified


def proc_ports():
    """Map listening sockets to inodes, without parsing ss/lsof output."""
    result = {}
    for net, state in (("tcp", "0A"), ("udp", "07")):
        for suffix in ("", "6"):
            table = Path("/proc/net") / (net + suffix)
            if not table.is_file():
                continue
            for line in table.read_text().splitlines()[1:]:
                row = line.split()
                if row[3] == state:
                    port = int(row[1].split(":")[1], 16)
                    result.setdefault((net, port), set()).add(row[9])
    return result


def service_sockets(unit):
    pid = subprocess.check_output(["systemctl", "show", "-p", "MainPID", "--value", unit],
                                  text=True, timeout=remaining(5, "监听进程查询")).strip()
    if not pid.isdigit() or pid == "0":
        return set()
    inodes = set()
    main = PROC / pid
    processes = [main, *children(main)] if unit == CORE else [main]
    for fd in (item for proc in processes for item in (proc / "fd").glob("*")):
        try:
            link = os.readlink(fd)
        except FileNotFoundError:
            continue
        if link.startswith("socket:["):
            inodes.add(link[8:-1])
    return inodes


def ports_for(settings):
    return bindings(settings)


def format_ports(ports):
    return "  ".join(net.upper() + " " + ",".join(map(str, sorted(p for proto, p in ports if proto == net)))
                     for net in ("tcp", "udp") if any(n == net for n, _ in ports))


def port_summary(settings):
    return format_ports(ports_for(settings))


def bindable(net, port):
    """Check wildcard binds, including bound sockets missing from /proc/net."""
    kind = socket.SOCK_STREAM if net == "tcp" else socket.SOCK_DGRAM
    for family, address in ((socket.AF_INET, "0.0.0.0"), (socket.AF_INET6, "::")):
        try:
            with socket.socket(family, kind) as sock:
                if family == socket.AF_INET6:
                    sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
                if net == "tcp":
                    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                sock.bind((address, port))
        except OSError as exc:
            if family == socket.AF_INET6 and exc.errno in (errno.EAFNOSUPPORT, errno.EADDRNOTAVAIL,
                                                          errno.EPROTONOSUPPORT, errno.ENOPROTOOPT):
                continue
            if exc.errno == errno.EACCES and port < 1024 and os.geteuid() != 0:
                # An unprivileged --plan can inspect /proc but cannot bind a low port.
                continue
            if exc.errno in (errno.EADDRINUSE, errno.EACCES):
                return False
            raise
    return True


def reserved_ports():
    path = Path("/proc/sys/net/ipv4/ip_local_reserved_ports")
    result = set()
    if path.is_file():
        for item in path.read_text().strip().split(","):
            if item:
                bounds = item.split("-")
                result.update(range(int(bounds[0]), int(bounds[-1]) + 1))
    return result


def pending_nodes(settings, previous, fixed):
    if not previous:
        return set()
    return set(settings["nodes"]).difference(previous["nodes"], fixed)


def ephemeral():
    try:
        lo, hi = map(int, Path("/proc/sys/net/ipv4/ip_local_port_range").read_text().split())
    except (OSError, ValueError):
        lo, hi = 32768, 60999
    return range(lo, hi + 1)


def port_order():
    # Linux chooses a fresh random boot ID. Preview never writes a seed to disk.
    # Persist actual choices in state.json. Ports are public, never credentials.
    values = list(range(10000, 30000))
    try:
        seed = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    except OSError:
        seed = None
    random.Random(seed or None).shuffle(values)
    return values


def used_nodes(previous, credentials=None):
    if not previous:
        return set()
    used = set(previous["nodes"])
    if "port_history" in previous:
        return used | set(previous["port_history"]).intersection(NODES)
    # Older versions wrote every template port, even for unused protocols.
    # A saved custom number or a surviving identity is evidence of prior use.
    used.update(k for k in NODES if previous["ports"].get(k, PORTS[k]) != PORTS[k])
    cred = credentials or {}
    used.update(set(cred.get("pw", {})).union(cred.get("uuid", {})).intersection(NODES))
    used.update(k for k, field in (("ss", "ss"), ("wg", "wg_client"), ("ovpn", "ovpn")) if field in cred)
    return used


def random_nodes(settings, previous, fixed, credentials=None):
    return set(settings["nodes"]).difference(fixed, used_nodes(previous, credentials))


def random_hop(settings):
    """Pick eight adjacent ports after allocating every ordinary listener."""
    excluded = set(settings["ports"].values()) | reserved_ports() | {p for _, p in proc_ports()}
    if settings.get("naive_port"):
        excluded.add(settings["naive_port"])
    dynamic = ephemeral()
    for start in port_order():
        if start + 7 >= 30000:
            continue
        span = range(start, start + 8)
        if any(n in excluded or n in dynamic for n in span):
            continue
        if all(bindable(net, n) for n in span for net in ("udp", "tcp")):
            return [start, start + 7]
    raise RuntimeError("找不到 8 个连续可用的跳跃端口，请指定 --hy2-hop 范围或使用 --no-hy2-hop。")


def preflight(settings, previous, fixed=(), credentials=None):
    """Retain available ports and relocate only conflicts. Never stop another listener."""
    taken, own = proc_ports(), set()
    if previous:
        for unit in (WEB, CORE):
            own.update(service_sockets(unit))

    def free(net, port, allow_own=True):
        inodes = taken.get((net, port))
        if inodes:
            return allow_own and inodes.issubset(own)
        return bindable(net, port)

    ports = settings["ports"]
    if not settings.get("cert"):
        # ACME validation happens before OneVPN services are switched. The
        # challenge socket must be free even if OneVPN currently owns it.
        choices = (443, 80) if settings.get("challenge") == "tls" else (80, 443)
        required = {ports[n] for n in fixed if n != "naive" and "tcp" in transports(n)}
        if "naive" in fixed:
            required.add(settings["naive_port"])
        challenge = next((port for port in choices if port not in required
                          and free("tcp", port, allow_own=False)), None)
        if challenge is None:
            raise RuntimeError("自动签发需要 TCP 80 或 TCP 443，两个端口均已占用或与指定监听冲突。"
                               "请释放其中一个或用 --cert 和 --key 提供已有证书。现有服务未被停止。")
        if challenge == 443:
            settings["challenge"] = "tls"
        else:
            settings.pop("challenge", None)
    else:
        settings.pop("challenge", None)
        challenge = None

    # Preserve all later defaults, including TCP/UDP pairs that share a number.
    reserved = reserved_ports()
    dynamic = ephemeral()
    extras = set()
    fresh = random_nodes(settings, previous, fixed, credentials)
    pending = pending_nodes(settings, previous, fixed)
    if settings.get("hy2_hop"):
        lo, hi = settings["hy2_hop"]
        extras.update(range(lo, hi + 1))
        for port in sorted(extras):
            if (port in reserved or port in dynamic or any(
                    ports[k] == port for k in ["web", *settings["nodes"]] if k not in fresh and k not in pending)
                    or not free("udp", port, allow_own=False)):
                raise RuntimeError(f"跳跃端口 {port} 与当前服务、保留端口或临时端口范围冲突。")
    excluded = set(ports.values()) | {port for _, port in taken} | reserved | extras
    old_naive = (previous or {}).get("naive_port")
    requested = settings.get("naive_port") if "naive" in fixed else None
    if settings.get("naive") and (requested or old_naive):
        excluded.add(requested or old_naive)
    order = port_order()
    candidates = (port for port in order if port not in excluded and port not in dynamic)
    assigned = set()
    for name in ["web", *sorted(settings["nodes"], key=lambda n: (n not in fixed, n in fresh, n in pending))]:
        current = ports[name]
        nets = transports(name)
        if name not in fresh and current not in extras and current != requested and all(
                (net, current) not in assigned and not (net == "tcp" and current == challenge)
                and free(net, current) for net in nets):
            assigned.update((net, current) for net in nets)
            continue
        if name in fixed:
            raise RuntimeError(f"指定的 {name} 端口 {current} 已占用或用于证书验证。"
                               "去掉该 --port 参数即可自动选择。")
        replacement = next((port for port in candidates if all(free(net, port) for net in nets)), None)
        if replacement is None:
            raise RuntimeError(f"未找到 {name} 可用端口，请检查本机端口占用或用 --port 指定。")
        ports[name] = replacement
        assigned.update((net, replacement) for net in nets)
        print(f"{name} 随机分配 {replacement}/{'、'.join(nets)}。" if name in fresh else
              f"{name} 的 {current}/{'、'.join(nets)} 不可用，已自动改用 {replacement}。", flush=True)
    if settings.get("naive"):
        def available(port):
            return (port not in reserved and port not in extras and port != challenge
                    and all((net, port) not in assigned and free(net, port, allow_own=port == old_naive)
                            for net in ("tcp", "udp")))

        if requested is not None and not available(requested):
            raise RuntimeError(f"指定的 NaiveProxy 端口 {requested} 必须同时可用 TCP 和 UDP，且不能与跳跃范围冲突。")
        port = requested or (old_naive if old_naive and available(old_naive) else None)
        port = port or next((n for n in candidates if available(n)), None)
        if not port:
            raise RuntimeError("找不到同时可用的 NaiveProxy TCP 和 UDP 端口。")
        settings["naive_port"] = port
        print(f"NaiveProxy 使用 {port}/tcp（HTTPS）和 {port}/udp（QUIC）。")
    settings.pop("web_h3", None)  # Drop the legacy web transport on upgrade.
    bindings(settings)
    settings["port_history"] = sorted(used_nodes(previous, credentials).union(settings["nodes"]))


class ResponseStream(io.RawIOBase):
    """Recompute the budget before each raw read, even for slowly arriving headers."""
    def __init__(self, connection):
        self.connection = connection

    def makefile(self, mode):
        return io.BufferedReader(self)

    def readable(self):
        return True

    def readinto(self, data):
        self.connection.settimeout(remaining(4, "HTTPS 响应"))
        return self.connection.recv_into(data)


@contextlib.contextmanager
def local_response(settings, context, path, agent, leaf=None):
    host = settings["host"]
    target = ("127.0.0.1", settings["ports"]["web"])
    with health_budget(5), socket.create_connection(target, timeout=remaining(5, "HTTPS 建连")) as tcp:
        tcp.settimeout(remaining(5, "TLS 握手"))
        with context.wrap_socket(tcp, server_hostname=host) as conn:
            if leaf is not None and conn.getpeercert(binary_form=True) != leaf:
                raise RuntimeError("当前 HTTPS 服务证书与部署记录不一致。")
            conn.settimeout(remaining(5, "HTTPS 请求"))
            conn.sendall((f"GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: {agent}\r\n"
                          "Connection: close\r\n\r\n").encode())
            with http.client.HTTPResponse(ResponseStream(conn)) as response:
                response.begin()
                yield response
                remaining(5, "HTTPS 校验")


def verify_web(settings, token, documents, *, leaf=None, rejected=None, invalid=True, context=None):
    context = context or ssl.create_default_context()
    main = documents["clash.yaml"].encode("utf-8")
    checks = [(token, main, "OneVPN"), (token, main, "Shadowrocket")]
    if settings.get("naive_port"):
        checks.append((token, main, "FlClash/0.9.7"))
    if invalid:
        checks.append(("invalid", None, "OneVPN"))
    if rejected:
        checks.append((rejected, None, "OneVPN"))
    for identity, expected, agent in checks:
        with local_response(settings, context, f"/s/{identity}/clash.yaml", agent, leaf) as response:
            if expected is None:
                if response.status != 404:
                    raise RuntimeError("无效或已撤销的订阅令牌没有被拒绝。")
            elif (response.status != 200 or "no-store" not in response.getheader("Cache-Control", "")
                  or not response.getheader("Content-Type", "").startswith("text/yaml")
                  or response.read(len(expected) + 1) != expected):
                raise RuntimeError("HTTPS 订阅校验未通过 clash.yaml")


def verify_assets(settings):
    """Check the live responses and their cache boundary independently of private data."""
    context = ssl.create_default_context()
    for name, expected in portal.ASSETS.items():
        path = portal.ROOT / name
        if (portal.ROOT.is_symlink() or path.is_symlink() or not path.is_file()
                or path.stat().st_size != len(expected) or path.read_bytes() != expected):
            raise RuntimeError("门户资源丢失或被替换，请核对 /opt/onevpn/assets。")
        with local_response(settings, context, "/assets/" + name, "OneVPN") as response:
            if (response.status != 200 or response.getheader("Cache-Control") != "public, max-age=31536000, immutable"
                    or response.getheader("Referrer-Policy") != "no-referrer"
                    or response.getheader("Content-Type") != portal.MIME[name.split(".")[-1]]
                    or response.getheader("X-Content-Type-Options") != "nosniff"
                    or response.read(len(expected) + 1) != expected):
                raise RuntimeError("门户资源内容或响应头异常，请核对 Caddy 配置。")


def verify_naive(settings, docs):
    # Check the transport flags before trusting an equally stale HTTPS response.
    enabled = bool(settings.get("naive_port"))
    if not enabled and "type: naive" not in docs["clash.yaml"]:
        return
    import yaml
    try:
        nodes = yaml.safe_load(docs["clash.yaml"])["proxies"]
        pair = [n for n in nodes if n["type"] == "naive"]
        if enabled and len(pair) == 2 and all(
            node["protocol"] == protocol and node["quic"] is (protocol == "quic")
            and node["port"] == settings["naive_port"] and node["server"] == settings["host"]
            and node["username"] and node["password"] and not node.get("skip-cert-verify")
            for node, protocol in zip(pair, ("https", "quic"))
        ):
            return
    except (KeyError, TypeError, AttributeError, yaml.YAMLError):
        pass  # Never include parser output containing private configuration.
    raise RuntimeError("NaiveProxy 监听与主订阅的 HTTPS / QUIC 节点不一致。")


def web_evidence(settings, directory=LIVE):
    # A rollback runs the previous release's own validator in a fresh interpreter.
    # Never read or request a stray credential file as a subscription.
    if any(f.suffix in (".yaml", ".conf", ".txt") and f.name not in ("clash.yaml", "wg.conf")
           for f in directory.iterdir()):
        raise RuntimeError("检测到多余的旧订阅文件，请用当前安装包覆盖升级。")
    path = directory / "clash.yaml"
    if path.is_symlink() or not path.is_file():
        raise RuntimeError("缺少完整订阅。")
    docs = {"clash.yaml": path.read_text(encoding="utf-8")}
    verify_naive(settings, docs)
    leaf = None
    assets = False
    if (directory / "web.json").is_file():
        web = json.loads((directory / "web.json").read_text(encoding="utf-8"))
        assets = "file_server" in (directory / "web.json").read_text(encoding="utf-8")
        chain = web["apps"]["tls"]["certificates"]["load_pem"][0]["certificate"]
        _, begin, chain = chain.partition("-----BEGIN CERTIFICATE-----")
        pem, end, _ = chain.partition("-----END CERTIFICATE-----")
        leaf = ssl.PEM_cert_to_DER_cert(begin + pem + end)
    return docs, leaf, assets


def https_health(settings, token, evidence, rejected=None):
    docs, leaf, assets = evidence
    verify_web(settings, token, docs, leaf=leaf, **({"rejected": rejected} if rejected else {}))
    if assets:
        verify_assets(settings)


def health(settings, token, directory=LIVE, seconds=15, retired=(), *, strict=True, rejected=None):
    # Nonpositive seconds continues to mean a single attempt (used in tests).
    with health_budget(seconds if seconds > 0 else 15):
        result = _health(settings, token, directory, seconds, retired, strict, rejected)
        remaining(1, "运行状态核验")
        return result


def _health(settings, token, directory, seconds, retired, strict, rejected):
    deadline = min(time.monotonic() + seconds, _deadline.get())
    evidence = web_evidence(settings, directory)
    while True:
        try:
            owners = {unit: service_sockets(unit) for unit in (WEB, CORE)}
            table = proc_ports()
            missing = [f"{name} {port}/{net}" for (net, port), name in bindings(settings).items()
                       if name != "acme" and not table.get((net, port), set()).intersection(
                           owners[WEB if name == "web" else CORE])]
            if missing:
                raise RuntimeError("服务尚未监听 " + "、".join(missing))
            owned = owners[WEB] | owners[CORE]
            stale = [(net, port) for net, port in retired if table.get((net, port), set()) & owned]
            if stale:
                raise RuntimeError("OneVPN 仍在监听已停用的端口 " + format_ports(stale))
            https_health(settings, token, evidence, **({"rejected": rejected} if rejected else {}))
            break
        except (OSError, RuntimeError, http.client.HTTPException):
            # Leave enough time for another attempt. A sleep that consumes
            # the remaining budget would hide the original diagnostic.
            if deadline - time.monotonic() <= 0.5:
                raise
            time.sleep(0.5)
    if directory == LIVE:
        return assert_loaded(strict=strict)
    return True


def validate(directory, binaries=BIN, *, readonly=False):
    # Parser errors can include credentials. Keep the raw output private.
    home = os.devnull if readonly else str(DATA)
    env = {**os.environ, "HOME": home}
    if readonly:
        env.update(XDG_DATA_HOME=home, XDG_CONFIG_HOME=home, XDG_CACHE_HOME=home)
    try:
        core.run(json.loads((directory / "server.json").read_bytes()), binaries, check=True, env=env)
    except (KeyError, TypeError, ValueError) as error:
        raise RuntimeError("代理配置未通过。") from error
    cmd = [binaries / "caddy", "validate", "--config", directory / "web.json"]
    proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=30,
                          env=env, cwd=directory)
    if proc.returncode:
        if readonly:
            raise RuntimeError("Caddy 配置未通过。")
        (DATA / "check-error.log").write_bytes(proc.stdout)
        raise RuntimeError(f"Caddy 配置未通过，详见 {DATA}/check-error.log，日志可能含密钥。")
    if not readonly:
        (DATA / "check-error.log").unlink(missing_ok=True)
