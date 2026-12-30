"""Opt-in first UFW activation with a reboot-persistent SSH confirmation window."""
import contextlib
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import sys
import time

import deployment
import exposure

DATA = deployment.DATA
TRIAL = DATA / "firewall-trial.json"
OWNED = deployment.LIVE / "ufw.json"
SERVICE = "onevpn-firewall-guard.service"
APPLY = "onevpn-firewall-apply.service"
TIMER = "onevpn-firewall-guard.timer"
WINDOW = 300
PROC = Path("/proc")
SSH = {"/usr/sbin/sshd", "/usr/lib/openssh/sshd-session", "/usr/lib/openssh/sshd-auth"}
run = exposure.run


def units():
    return {SERVICE: """# OneVPN managed file
[Unit]
Description=Revert unconfirmed OneVPN firewall activation
After=local-fs.target ufw.service

[Service]
Type=oneshot
ExecStart=/usr/bin/python3 -EsB /opt/onevpn/firewall.py guard
UMask=0077
TimeoutStartSec=180
""", APPLY: f"""# OneVPN managed file
[Unit]
Description=Apply pre-approved OneVPN firewall trial
After=local-fs.target ufw.service
OnFailure={SERVICE}
ConditionPathExists={TRIAL}

[Service]
Type=oneshot
ExecStart=/usr/bin/python3 -EsB /opt/onevpn/firewall.py apply
UMask=0077
TimeoutStartSec=120
TimeoutStopSec=10
""", TIMER: """# OneVPN managed file
[Unit]
Description=Check OneVPN firewall confirmation

[Timer]
OnActiveSec=5s
OnUnitInactiveSec=10s
AccuracySec=1s

[Install]
WantedBy=timers.target
"""}


def socket_fds(pid):
    sockets = set()
    for fd in (PROC / str(pid) / "fd").glob("*"):
        with contextlib.suppress(FileNotFoundError):
            match = re.fullmatch(r"socket:\[(\d+)\]", os.readlink(fd))
            if match:
                sockets.add(match[1])
    return sockets


def tcp_table():
    listeners, connections = {}, {}
    for name in ("tcp", "tcp6"):
        table = PROC / "net" / name
        if not table.exists() and name == "tcp6":
            continue
        for row in table.read_text().splitlines()[1:]:
            fields = row.split()
            address, port = fields[1].split(":")
            # /proc/net uses native-endian 32-bit words, including for IPv6.
            host = ipaddress.ip_address(b"".join(
                int(address[i:i+8], 16).to_bytes(4, sys.byteorder) for i in range(0, len(address), 8)))
            if (getattr(host, "ipv4_mapped", None) or host).is_loopback or fields[9] == "0":
                continue
            if fields[3] == "0A":
                listeners[fields[9]] = int(port, 16)
            elif fields[3] == "01":
                connections[fields[9]] = int(port, 16)
    return listeners, connections


def parent(pid):
    return int((PROC / str(pid) / "stat").read_text().rsplit(") ", 1)[1].split()[1])


def is_sshd(pid):
    exe = PROC / str(pid) / "exe"
    try:
        return os.readlink(exe) in SSH and exe.stat().st_uid == 0
    except (PermissionError, FileNotFoundError, ProcessLookupError):
        return False


def ssh_info():
    """Use real server sockets. SSH_CONNECTION and forwarded ports are not evidence."""
    listeners, connections = tcp_table()
    ports = set()
    for process in PROC.glob("[0-9]*"):
        pid = int(process.name)
        with contextlib.suppress(FileNotFoundError, ProcessLookupError):
            if is_sshd(pid) and parent(pid) == 1:
                ports.update(listeners[i] for i in socket_fds(pid) & listeners.keys())
    # Ubuntu socket activation may leave only PID 1 holding the listener.
    if run("systemctl", "show", "ssh.socket", "-p", "ActiveState", "--value").strip() == "active":
        stream = run("systemctl", "show", "ssh.socket", "-p", "Listen", "--value")
        configured = {int(p) for p in re.findall(r"(?:^|:)(\d+) \(Stream\)", stream, re.M)}
        ports.update(listeners[i] for i in socket_fds(1) & listeners.keys() if listeners[i] in configured)
    if not ports:
        raise RuntimeError("未找到可核验的 SSH 监听端口，无法安全自动开启防火墙。")
    pid = os.getppid()
    current = set()
    while pid > 1:
        if is_sshd(pid):
            current.update(socket_fds(pid) & connections.keys())
        pid = parent(pid)
    if any(connections[i] not in ports for i in current):
        raise RuntimeError("SSH 会话和监听端口不一致，请核实 SSH 服务。")
    return (sorted(ports), sorted(i for i, p in connections.items() if p in ports), current)


def other_ports(required):
    observed = set()
    for line in run("ss", "-H", "-lntu").splitlines():
        fields = line.split()
        host, port = fields[4].rsplit(":", 1)
        host = host.strip("[]").partition("%")[0]
        if host != "*" and ipaddress.ip_address(host).is_loopback:
            continue
        observed.add(port + "/" + fields[0])
    return sorted(observed - required - {"68/udp", "546/udp"})


def policy():
    defaults = Path("/etc/default/ufw").read_text()
    for name, value in (("IPV6", "yes"), ("DEFAULT_INPUT_POLICY", "DROP"),
                        ("DEFAULT_OUTPUT_POLICY", "ACCEPT"), ("DEFAULT_FORWARD_POLICY", "DROP"),
                        ("MANAGE_BUILTINS", "no")):
        found = re.findall(r"(?m)^\s*" + name + r"""\s*=\s*["']?(\w+)["']?\s*(?:#.*)?$""", defaults)
        if found != [value]:
            raise RuntimeError("UFW 默认策略不适合自动启用，请核对 /etc/default/ufw 中的 " + name)
    for name in ("before.init", "after.init", "before.rules", "after.rules", "before6.rules", "after6.rules"):
        f = Path("/etc/ufw") / name
        if f.is_symlink() or f.read_bytes() != (Path("/usr/share/ufw") / name).read_bytes():
            raise RuntimeError("检测到自定义 UFW 文件，请先检查 " + str(f))
    if run("systemctl", "is-enabled", "ufw.service").strip() != "enabled":
        raise RuntimeError("UFW 开机服务未启用，请先核对 ufw.service。")


def empty_jump(chain, target):
    # ufw disable leaves base jumps to empty chains. The checks below reject
    # any rule in those chains, even one from a previous partial activation.
    return (chain in ("INPUT", "OUTPUT", "FORWARD") and
            re.fullmatch(r"ufw6?-(?:(?:before|after)(?:-logging)?|reject|track)-" + chain.lower(), target))


def idle_filters(dump):
    for line in dump.splitlines():
        if line.startswith("-A "):
            jump = re.fullmatch(r"-A (\w+) -j ([\w-]+)", line)
            if not jump or not empty_jump(*jump.groups()):
                return False
        if re.match(r"^:\S+ (?:DROP|REJECT)", line):
            return False
    return True


def idle_nft(obj):
    expr = [statement for statement in obj.get("expr", ()) if set(statement) != {"counter"}]
    return (obj.get("family") in ("ip", "ip6") and obj.get("table") == "filter" and
            len(expr) == 1 and set(expr[0]) == {"jump"} and
            empty_jump(obj.get("chain"), expr[0]["jump"].get("target", "")))


def check_filters():
    for name in ("firewalld", "nftables", "netfilter-persistent"):
        state = run("systemctl", "show", name + ".service", "-p", "ActiveState", "-p", "UnitFileState")
        if re.search(r"(?m)^(?:ActiveState=(?!inactive)\w|UnitFileState=enabled)", state):
            raise RuntimeError("检测到其他防火墙管理服务 " + name + "，保留现状。")
    for binary in ("iptables-save", "ip6tables-save", "iptables-legacy-save", "ip6tables-legacy-save"):
        if shutil.which(binary):
            dump = run(binary)
            if not idle_filters(dump):
                raise RuntimeError("检测到已有 iptables 策略，保留现状。")
    if shutil.which("nft"):
        rules = json.loads(run("nft", "-j", "list", "ruleset"))["nftables"]
        hop = exposure.load(deployment.LIVE).get("hop")
        for item in rules:
            obj = item.get("rule") or item.get("chain", {})
            if not obj or "rule" not in item and obj.get("policy", "accept") == "accept":
                continue
            if idle_nft(obj):
                continue
            if obj.get("family") == "inet" and obj.get("table") == exposure.NFT and exposure.nft_owned(hop):
                continue
            raise RuntimeError("检测到其他 nftables 策略，保留现状。")
    elif Path("/etc/nftables.conf").exists():
        raise RuntimeError("已存在 nftables 配置但缺少 nft 工具，请先手动核对。")


def configured():
    return [s.strip() for s in run("ufw", "--dry-run", "show", "added").splitlines()
            if s.strip().startswith("ufw ")]


def existing(required):
    keep = set()
    for line in configured():
        match = re.fullmatch(r"ufw allow (\d+/(?:tcp|udp))", line.partition(" comment ")[0])
        if not match or match[1] not in required or match[1] in keep:
            raise RuntimeError("UFW 有其他或受限的旧规则，请先检查 sudo ufw show added。未扩大放行范围。")
        keep.add(match[1])
    for suffix in ("", "6"):
        path = Path("/etc/ufw/user" + suffix + ".rules")
        if path.is_symlink():
            raise RuntimeError("拒绝使用重定向的 UFW 用户规则。")
        # UFW's CLI can miss manual edits or a grant present in one family only.
        actual = []
        for line in path.read_text().splitlines():
            if not line.startswith("-"):
                continue
            if (re.match(r"^-[AI] ufw6?-(?:user-limit|(?:after-)?logging-[\w-]+) ", line)
                    and re.search(r" -j (?:LOG|RETURN|REJECT)\b", line)
                    or re.fullmatch(r"-A ufw6?-user-limit-accept -j ACCEPT", line)):
                continue
            match = re.fullmatch(r"-A ufw" + suffix + r"-user-input -p (tcp|udp) --dport (\d+) -j ACCEPT", line)
            if not match:
                raise RuntimeError("UFW 含有自定义规则，请先检查 " + str(path))
            actual.append(match[2] + "/" + match[1])
        if sorted(actual) != sorted(keep):
            raise RuntimeError("UFW IPv4 与 IPv6 放行规则不同，保留现状。")
    return keep


def keys(ports):
    return sorted({f"{p}/{net}" for net, p in ports})


def plan(ports):
    if OWNED.exists() or OWNED.is_symlink():
        raise RuntimeError("已有 UFW 归属记录，请先手动核对。")
    if exposure.ufw_enabled():
        raise RuntimeError("UFW 已启用，请使用 sudo onevpn install --plan --ufw 核对端口。")
    ssh, _, _ = ssh_info()
    vpn = keys(ports)
    required = {f"{p}/tcp" for p in ssh} | set(vpn)
    if len(required) != len(vpn) + len(ssh):
        raise RuntimeError("OneVPN 和 SSH 端口重叠，无法安全管理。")
    check_filters()
    if shutil.which("ufw"):
        policy()
        keep = existing(required)
    else:
        if any(p.exists() or p.is_symlink() for p in (Path("/etc/ufw/ufw.conf"), Path("/etc/ufw/user.rules"),
                                                       Path("/etc/ufw/user6.rules"), Path("/etc/default/ufw"))):
            raise RuntimeError("存在旧版 UFW 配置，须先核对再安装。")
        keep = set()
    return dict(ssh=ssh, vpn=vpn, missing=sorted(required - keep), other=other_ports(required))


def describe(proposal):
    print("将保留 SSH  TCP " + ", ".join(map(str, proposal["ssh"])))
    print("OneVPN  " + ", ".join(proposal["vpn"]))
    print("默认拒绝其他入站和转发，允许出站。云安全组仍需自行设置。")
    if proposal["other"]:
        print("其他监听端口可能无法从外部访问，请先核对  " + ", ".join(proposal["other"]))
    print("请保持原 SSH 窗口，开启后 5 分钟内从新 SSH 连接执行 sudo onevpn firewall confirm。")
    print("超时或确认前重启将自动撤销此次启用。")


def offer(ports, *, interactive=False, explicit=False, preview=False):
    if exposure.ufw_enabled():
        print("主机防火墙  UFW 已启用，将核对所需端口。")
        return None
    print("主机防火墙  " + ("UFW 未启用。" if shutil.which("ufw") else "未安装 UFW，选择开启时会用 APT 安装。"))
    if not (interactive or explicit or preview):
        print("保持现状，稍后可运行 sudo onevpn firewall plan。")
        return None
    try:
        proposal = plan(ports)
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as exc:
        if explicit:
            raise
        print("无法自动启用 UFW，保留现状。", exc)
        return None
    if not shutil.which("nft"):
        print("选择开启时会用 APT 安装 nftables 工具，检查现有规则后再决定能否安全启用。")
    if preview and not explicit:
        print("以下为可选的 UFW 方案，须在安装时选择开启或指定 --enable-ufw。")
    describe(proposal)
    if explicit or (not preview and interactive and
                    input("安装成功后开启 UFW 防火墙？[y/N] ").strip().lower() in ("y", "yes", "是")):
        return proposal
    return None


def check_preseed(env):
    # The UFW post-install script reads this setting before granting SSH access.
    reply = subprocess.run(["debconf-communicate", "ufw"], input="GET ufw/enable\n", env=env,
                           text=True, capture_output=True, timeout=15)
    if not ((reply.returncode == 10 and reply.stdout.startswith("10 ")) or
            (reply.returncode == 0 and reply.stdout.strip() == "0 false")):
        raise RuntimeError("无法排除 UFW 软件包安装时自动开启的风险，请先核对 debconf 预设。")


def install_package():
    packages = [pkg for cmd, pkg in (("ufw", "ufw"), ("nft", "nftables")) if not shutil.which(cmd)]
    if not packages:
        return
    env = dict(os.environ, LC_ALL="C", DEBIAN_FRONTEND="noninteractive", NEEDRESTART_MODE="l")
    if "ufw" in packages:
        check_preseed(env)
    print("正在通过系统软件源安装 " + "、".join(packages) + "。回退时将保留已安装的软件包。", flush=True)
    opts = ["apt-get", "-o", "DPkg::Lock::Timeout=60"]
    if any(subprocess.run(["apt-cache", "show", pkg], env=env, timeout=30, capture_output=True).returncode
           for pkg in packages):
        subprocess.run([*opts, "update"], env=env, timeout=360, umask=0o022, check=True)
    subprocess.run([*opts, "--no-remove", "--no-install-recommends", "install", "-y", *packages],
                   env=env, timeout=600, umask=0o022, check=True)
    if not all(map(shutil.which, ("ufw", "nft"))) or exposure.ufw_enabled():
        raise RuntimeError("防火墙软件包状态异常，请尽快核对主机防火墙。")


def boot():
    return (PROC / "sys/kernel/random/boot_id").read_text().strip()


def now():
    return int(time.clock_gettime(time.CLOCK_BOOTTIME))


def login():
    return (PROC / "self/loginuid").read_text().strip()


def pending():
    if TRIAL.is_symlink():
        raise RuntimeError("防火墙确认记录被重定向。")
    return TRIAL.is_file()


def read_trial():
    if not pending():
        raise RuntimeError("没有待确认的防火墙更改。")
    return json.loads(TRIAL.read_text())


def remaining(record):
    return max(0, record["end"] - now()) if record["boot"] == boot() and record["phase"] == "waiting" else 0


def save(record, phase):
    record["phase"] = phase
    deployment.atomic(TRIAL, json.dumps(record, sort_keys=True), exclusive=phase == "setup")


@contextlib.contextmanager
def exclusive(wait=True):
    # Recovery must still run if the normal deployment lock is busy.
    import fcntl
    fd = os.open(DATA, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | (0 if wait else fcntl.LOCK_NB))
        yield
    finally:
        os.close(fd)


def finish():
    TRIAL.unlink(missing_ok=True)
    deployment.sync(DATA)
    run("systemctl", "disable", "--now", TIMER)


def managed(record):
    return {k: tag for k, tag in record["added"].items() if k in record["vpn"]}


def restore(record):
    # A durable ownership file is the commit point, including after SIGKILL.
    if (managed(record) and OWNED.is_file() and not OWNED.is_symlink() and
            OWNED.read_bytes() == json.dumps(managed(record), sort_keys=True).encode()):
        finish()
        return
    if record["phase"] in ("activating", "waiting"):
        run("ufw", "--force", "disable")
        if exposure.ufw_enabled():
            raise RuntimeError("UFW 尚未停用，将继续重试。")
    for key, tag in record["added"].items():
        if (not re.fullmatch(r"[0-9]{1,5}/(tcp|udp)", key) or
                not re.fullmatch("OneVPN-(?:SSH-)?[0-9a-f]{16}", tag)):
            raise RuntimeError("防火墙回退记录无效。")
        if exposure.owned(configured(), key, tag):
            run("ufw", "--force", "delete", "allow", key, "comment", tag)
            if exposure.owned(configured(), key, tag):
                raise RuntimeError("UFW 规则未移除，将继续重试。")
    finish()
    print("已撤销本次启用，保留原有 UFW 规则。")


def ready(record):
    return record["phase"] == "setup" and record["boot"] == boot() and now() < record.get("handoff", 0)


def guard():
    try:
        with exclusive(False):
            if not pending():
                finish()
                return
            record = read_trial()
            if not ready(record) and not remaining(record):
                restore(record)
    except BlockingIOError:
        return


def verify(record):
    policy()
    lines = exposure.ufw_state()
    for key in [*record["vpn"], *(f"{port}/tcp" for port in record["ssh"])]:
        if key in record["added"] and not exposure.owned(lines, key, record["added"][key]):
            raise RuntimeError("防火墙规则归属变化 " + key)
        exposure.require_loaded(lines, key)
    for binary, chain in (("iptables-save", "ufw"), ("ip6tables-save", "ufw6")):
        dump = run(binary)
        if (not all(re.search(r"(?m)^:" + policy + " ", dump) for policy in
                    ("INPUT DROP", "FORWARD DROP", "OUTPUT ACCEPT")) or
                "-A INPUT -j " + chain + "-before-input\n" not in dump):
            raise RuntimeError("UFW 默认入站策略未生效，请核对 " + binary)


def arm():
    for name, body in units().items():
        path = Path("/etc/systemd/system") / name
        info = run("systemctl", "show", name, "-p", "LoadState,FragmentPath,DropInPaths,NeedDaemonReload")
        if (path.is_symlink() or path.read_text() != body or
                not {"LoadState=loaded", "FragmentPath=" + str(path), "DropInPaths=",
                     "NeedDaemonReload=no"} <= set(info.splitlines())):
            raise RuntimeError("无法核实防火墙回退服务。")
    # Exercise the installed entry point while the setup lock prevents rollback.
    run("systemctl", "start", SERVICE)
    run("systemctl", "enable", "--now", TIMER)
    require_timer()


def require_timer():
    if (run("systemctl", "is-enabled", TIMER).strip() != "enabled" or
            run("systemctl", "is-active", TIMER).strip() != "active"):
        raise RuntimeError("自动回退定时器未启动。")

def approved(ports, proposal):
    current = plan(ports)
    # An old listener may have gone away during the upgrade. Never block an
    # additional service the operator did not see in the prompt.
    return (set(current["other"]) <= set(proposal["other"]) and
            current == dict(proposal, other=current["other"]))


def apply():
    """Run the lock-sensitive writes as a bounded systemd service, outside the user's job."""
    with exclusive():
        record = read_trial()
        if not ready(record):
            raise RuntimeError("防火墙授权已过期。")
        grants = record["added"]
        proposal = dict(ssh=record["ssh"], vpn=record["vpn"], other=record["other"], missing=sorted(grants))
        ports = [(proto, int(port)) for port, proto in (k.split("/") for k in record["vpn"])]
        require_timer()
        if not approved(ports, proposal):
            raise RuntimeError("监听端口或防火墙状态已改变。")
        save(record, "granting")
        for key, tag in grants.items():
            if exposure.matches(configured(), key) or exposure.ufw_enabled():
                raise RuntimeError("UFW 规则已改变，停止添加 " + key)
            run("ufw", "allow", key, "comment", tag)
        lines = configured()
        if not all(exposure.owned(lines, key, tag) for key, tag in grants.items()):
            raise RuntimeError("无法核验本次新增的 UFW 规则。")
        if not approved(ports, dict(proposal, missing=[])):
            raise RuntimeError("防火墙启用前状态已改变。")
        require_timer()
        save(record, "activating")
        run("ufw", "--force", "enable")
        verify(record)
        ssh, old, _ = ssh_info()
        if ssh != record["ssh"]:
            raise RuntimeError("SSH 监听已改变。")
        record.update(old=old, end=now() + WINDOW)
        save(record, "waiting")


def launch():
    subprocess.run(["systemctl", "start", APPLY], check=True, timeout=145)


def activate(ports, proposal):
    if pending() or not approved(ports, proposal):
        raise RuntimeError("防火墙或监听端口已改变，请重新运行 sudo onevpn firewall plan。")
    install_package()
    with exclusive():
        if pending() or not approved(ports, proposal):
            raise RuntimeError("防火墙预检结果已过期，请重新核对。")
        grants = {k: ("OneVPN-" if k in proposal["vpn"] else "OneVPN-SSH-") + secrets.token_hex(8)
                  for k in proposal["missing"]}
        arm()
        record = dict(ssh=proposal["ssh"], vpn=proposal["vpn"], other=proposal["other"], added=grants,
                      boot=boot(), login=login(), handoff=now() + 45)
        save(record, "setup")
    print("已设置自动回退，将先放行 SSH，再开启 UFW。", flush=True)
    try:
        launch()
    except (OSError, subprocess.SubprocessError) as exc:
        raise RuntimeError("防火墙启用失败。请检查 sudo onevpn firewall status 和 "
                           "sudo journalctl -u " + APPLY + "。") from exc
    if not pending() or not remaining(read_trial()):
        raise RuntimeError("启用过程已结束，请核对 sudo onevpn firewall status。")
    print("UFW 已临时开启。请保留原窗口，5 分钟内用同一账号建立新的 SSH 连接并执行")
    print("  sudo onevpn firewall confirm")
    print("超时自动撤销，立即撤销请运行 sudo onevpn firewall rollback。")


def confirm(ports, record):
    if record["phase"] != "waiting":
        raise RuntimeError("防火墙正在启用或回退，暂时无法确认。")
    ssh, _, current = ssh_info()
    if (ssh != record["ssh"] or keys(ports) != record["vpn"] or
            not current or current.intersection(record["old"]) or login() != record["login"]):
        raise RuntimeError("请使用原账号另开 SSH 连接，关闭连接复用后再确认。")
    verify(record)
    # Never hold the recovery lock across SSH or network diagnostics.
    with exclusive():
        if read_trial() != record:
            raise RuntimeError("防火墙状态已改变，请重新检查。")
        if not remaining(record):
            restore(record)
            raise RuntimeError("确认窗口已过期。")
        rules = managed(record)
        if rules:
            # Keep SSH independent from OneVPN rule retirement and uninstall.
            deployment.atomic(OWNED, json.dumps(rules, sort_keys=True), exclusive=True)
        finish()
    print("已通过新的 SSH 连接确认，UFW 已启用。")


def status():
    if pending():
        record = read_trial()
        if record["phase"] == "waiting":
            print("UFW 待确认，自动回退剩余", remaining(record), "秒。请在新 SSH 连接运行 sudo onevpn firewall confirm。")
        else:
            print("正在设置或恢复 UFW，请稍后再检查。")
    elif exposure.ufw_enabled():
        exposure.inspect_ufw()
        print("主机防火墙  UFW 已启用。")
    else:
        print("主机防火墙  " + ("UFW 未启用。" if shutil.which("ufw") else "未安装 UFW。"))


def command(operation, cfg, ports):
    if operation == "status":
        status()
    elif operation in ("plan", "enable"):
        if pending():
            raise RuntimeError("上一次启用尚未确认，请先运行 sudo onevpn firewall status。")
        preview = operation == "plan"
        if exposure.ufw_enabled():
            status()
            exposure.plan(cfg, ports, add=True, preview=True)
            print("如需补齐缺少的端口，请运行 sudo onevpn install --ufw。")
            return
        proposal = offer(ports, explicit=True, preview=preview)
        if not preview:
            activate(ports, proposal)
    elif operation == "confirm":
        confirm(ports, read_trial())
    elif operation == "rollback":
        with exclusive():
            record = read_trial()
            if record["phase"] == "waiting":
                record["end"] = 0
                save(record, "waiting")
            elif record["phase"] == "setup":
                finish()
                print("已取消尚未执行的防火墙更改。")
                return
        run("systemctl", "start", SERVICE)
        if pending():
            raise RuntimeError("仍在回退，请检查 sudo onevpn firewall status。")
        print("已撤销本次启用，保留原有 UFW 规则。")


if __name__ == "__main__":
    os.environ["PATH"] = "/usr/sbin:/usr/bin:/sbin:/bin"
    if sys.argv[1:] == ["guard"]:
        guard()
    elif sys.argv[1:] == ["apply"]:
        apply()
