"""Optional BBRv3 kernel on BIOS/GRUB virtio guests. Never replace the distro kernel."""
import base64
import email.utils
import gzip
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time

import bbr

GRUB = Path("/boot/grub")
CUSTOM = GRUB / "custom.cfg"
STATE = Path("/var/lib/onevpn/kernel.json")
IMAGES = Path("/boot/onevpn")
MODULES = Path("/lib/modules")
ENTRY = "onevpn-bbr3"
TIMER = "onevpn-boot-check.timer"
WINDOW = 600
MIB = 1024**2
MAX_DEB = 384 * MIB
RESERVE = 256 * MIB
KEY_ID = "D38D7D1DA1349567ADED882D86F7D09EE734E623"
KEY_SHA = "ed26eb39330fd296cd037b8229adccea0197b21989ec0a1ad4f4f74f5a41c7a7"
BASE = "https://deb.xanmod.org/"
VERSION = r"\d+\.\d+(?:\.\d+)?-x64v2-xanmod\d+"
DEFAULT = (
    'if [ -z "$boot_once" ]; then\n'
    '  if [ "$default" = "0" ]; then\n'
    '    set default=' + ENTRY + '\n'
    '  fi\n'
    'fi\n'
)
ERRORS = (OSError, RuntimeError, ValueError, subprocess.SubprocessError, EOFError)


def run(*args, timeout=30, **kwargs):
    proc = subprocess.run(args, check=True, timeout=timeout, stdin=subprocess.DEVNULL,
                          env={**os.environ, "LC_ALL": "C"}, stdout=subprocess.PIPE,
                          text=True, **kwargs)
    return proc.stdout.strip()


def checked(ok, reason):
    if not ok:
        raise RuntimeError(reason)


def optional(*args):
    try:
        return run(*args, stderr=subprocess.DEVNULL)
    except ERRORS:
        return ""


def text(path):
    try:
        return Path(path).read_text(encoding="utf-8").strip()
    except OSError:
        return ""


def version():
    # v1 often exports no version. Do not equate an absent field with v1.
    value = text("/sys/module/tcp_bbr/version")
    if not value:
        value = optional("modinfo", "-k", platform.release(), "-F", "version", "tcp_bbr")
    if value:
        return value if value in ("1", "2", "3") else "?"
    try:
        with open("/proc/kallsyms", encoding="ascii", errors="ignore") as symbols:
            if any(" bbr_lt_bw_sampling" in line for line in symbols):
                return "1"
    except OSError:
        pass
    return "?"


def read_state():
    if not STATE.exists():
        return {}
    return json.loads(STATE.read_text(encoding="utf-8"))


def atomic(path, data, mode=0o600):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
        tmp = Path(f.name)
        f.write(data.encode("utf-8"))
        os.fchmod(f.fileno(), mode)
        f.flush()
        os.fsync(f.fileno())
    try:
        tmp.replace(path)
        fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    finally:
        tmp.unlink(missing_ok=True)


def save(state):
    atomic(STATE, json.dumps(state, indent=2) + "\n")


def boot_id():
    value = text("/proc/sys/kernel/random/boot_id")
    checked(value, "无法读取启动标识")
    return value


def status():
    current = bbr.current()
    extra = ""
    if current == "bbr":
        label = version()
        extra = "（版本未确认）" if label == "?" else f"（BBRv{label}）"
    print(f"系统默认 TCP 拥塞控制  {current}{extra}")
    state = read_state()
    if state:
        phase = {"trial": "待确认", "active": "已设为长期默认", "rollback": "已恢复系统默认启动项"}
        print("OneVPN 内核  " + state["version"] + "  " + phase[state["phase"]])
        if state["phase"] == "trial":
            print("请在重启后 10 分钟内用原管理员账号从外网 SSH 登录。可执行 sudo onevpn kernel confirm。")
            print("定时器也会核验登录会话和服务。超时将回退并尝试重启。")
        if state["phase"] == "active":
            if (platform.release() != state["version"] or CUSTOM.is_symlink()
                    or text(CUSTOM) != (state["menu"] + DEFAULT).strip()):
                print("当前内核或长期启动项与已验证的记录不符，请核对 GRUB。")
            print("独立内核不随系统软件包升级，请定期检查上游安全更新。")


def entry(grub, old, new):
    """Copy only the existing default entry, retaining its root, console and device discovery."""
    checked(re.fullmatch(VERSION, new), "不支持的目标内核版本")
    first = re.search(r"^menuentry [^\n]*\{\n(.*?)^\}", grub, re.S | re.M)
    checked(first and 'set default="0"' in grub and 'set boot_once=true' in grub
            and "save_env next_entry" in grub and re.search(r"source [^\n]*/custom\.cfg", grub),
            "需要标准 GRUB 默认项、单次启动和 custom.cfg 支持")
    body = first[1]
    kernel = "/boot/vmlinuz-" + old
    initrd = "/boot/initrd.img-" + old
    checked(re.search(r"^\s*linux\s+" + re.escape(kernel) + r"\s+root=", body, re.M)
            and re.search(r"^\s*initrd\s+" + re.escape(initrd) + r"\s*$", body, re.M)
            and body.count(kernel) == body.count(initrd) == 1, "当前内核与默认启动项不匹配或引导布局特殊")
    body = re.sub(r"^[ \t]*echo[ \t].*\n", "", body, flags=re.M)
    body = body.replace(kernel, f"/boot/onevpn/{new}/vmlinuz").replace(initrd, f"/boot/onevpn/{new}/initrd.img")
    body = re.sub(r"^([ \t]*linux\s+[^\n]+)", r"\1 panic=20", body, flags=re.M)
    return (f"# OneVPN managed file\nmenuentry 'OneVPN BBRv3 {new}' --id {ENTRY} {{\n"
            + body + "}\n")


def grub_env():
    return dict(line.split("=", 1) for line in run("grub-editenv", "-", "list").splitlines() if "=" in line)


def distro():
    items = dict(x.split("=", 1) for x in text("/etc/os-release").splitlines() if "=" in x)
    system = items.get("ID", "").strip('"')
    code = items.get("VERSION_CODENAME", "").strip('"')
    supported = {"debian": ("bookworm", "trixie"), "ubuntu": ("noble", "resolute")}
    checked(code in supported.get(system, ()), "此发行版暂不支持自动换核")
    return code


def space_by_device(costs):
    """Estimate simultaneous writes once per filesystem, including bind mounts."""
    totals = {}
    for path, amount in costs:
        dev = Path(path).stat().st_dev
        group = totals.setdefault(dev, {"paths": [], "additional": 0})
        group["paths"].append(str(path))
        group["additional"] += amount
    return totals.values()


def require_space(costs, stage):
    for group in space_by_device(costs):
        paths = group["paths"]
        free = min(shutil.disk_usage(directory).free for directory in paths)
        need = group["additional"] + RESERVE
        where = "、".join(paths)
        print(f"{stage}  {where}  可用 {free // MIB} MiB，预计还需 {(need + MIB - 1) // MIB} MiB"
              f"（含 {RESERVE // MIB} MiB 余量）")
        checked(free >= need, f"{where} 空间不足，未设置新的启动项")


def package_costs(listing, previous_initrd):
    # LC_ALL=C dpkg-deb --contents reports the uncompressed bytes in field 3.
    # Reserve a block per entry for directory and allocation overhead.
    unpack = images = modules = 0
    for line in listing.splitlines():
        fields = line.split(maxsplit=5)
        checked(len(fields) == 6 and fields[2].isdigit(), "无法核算内核包解压空间")
        size = ((int(fields[2]) + 4095) // 4096 + 1) * 4096
        unpack += size
        name = fields[-1].removeprefix("./")
        if name.startswith("boot/"):
            images += size
        elif name.startswith(("lib/modules/", "usr/lib/modules/")):
            modules += size
    checked(images and modules, "未找到内核与模块大小，停止准备")
    # The compressed initrd and its staging tree temporarily coexist. These
    # figures are estimates. A failed builder leaves the original boot intact.
    initrd = max(256 * MIB, 2 * previous_initrd + 64 * MIB)
    scratch = max(512 * MIB, modules + 128 * MIB, 3 * initrd)
    return unpack + scratch, images + initrd, modules + 96 * MIB


def preflight(*, prepared=False):
    checked(sys.platform == "linux" and platform.machine() == "x86_64", "自动换核仅支持 AMD64")
    code = distro()
    checked(optional("systemd-detect-virt") in ("kvm", "qemu"), "仅在可自行引导的 KVM/QEMU 服务器上提供换核")
    checked(not Path("/sys/firmware/efi").exists(), "UEFI 或安全启动环境保留原内核")
    checked(not Path("/run/reboot-required").exists(), "系统已有待重启的更新")
    checked(not any(Path("/var/lib/dkms").glob("*/[0-9]*")), "检测到 DKMS 模块")
    checked(text("/proc/sys/kernel/modules_disabled") == "0", "系统禁止加载模块")
    tools = ("grub-probe grub-script-check grub-editenv grub-reboot gpgv curl dpkg-deb "
             "mkinitramfs lsinitramfs modinfo depmod systemctl findmnt ip").split()
    missing = [cmd for cmd in tools if not shutil.which(cmd)]
    checked(not missing, "缺少工具 " + " ".join(missing))
    flags = re.findall(r"^flags\s*:\s*(.*)$", text("/proc/cpuinfo"), re.M)
    required = set("cx16 lahf_lm popcnt pni ssse3 sse4_1 sse4_2".split())
    checked(flags and all(required <= set(f.split()) for f in flags), "CPU 未提供完整 x86-64-v2 指令集")
    checked(re.fullmatch(r"/dev/vd[a-z]\d*\s+ext4", run("findmnt", "-n", "-o", "SOURCE,FSTYPE", "/"))
            and not os.path.ismount("/boot") and not run("grub-probe", "-t", "abstraction", str(GRUB)),
            "需要 virtio 根盘、普通 ext4 分区且 /boot 位于根分区")
    require_space([("/boot", 0), ("/var/tmp", 0 if prepared else MAX_DEB + 16 * MIB),
                   (MODULES, 0), (STATE.parent if STATE.parent.is_dir() else STATE.parent.parent, 0)],
                  "启动前" if prepared else "下载前")
    checked(not IMAGES.is_symlink() and not CUSTOM.exists() and not CUSTOM.is_symlink(),
            "已有自定义启动配置，保留原设置")
    checked((GRUB / "grubenv").is_file() and not (GRUB / "grubenv").is_symlink()
            and (GRUB / "grubenv").stat().st_size == 1024, "无法确认 GRUB 环境块")
    env = grub_env()
    checked(not any(env.get(k) for k in ("next_entry", "prev_saved_entry", "env_block", "initrdfail")),
            "已有待处理的 GRUB 任务")
    route = run("ip", "-4", "route", "show", "default")
    nic = re.search(r"\bdev ([a-zA-Z0-9_.-]+)", route)
    checked(nic and (Path("/sys/class/net") / nic[1] / "device/driver").resolve().name == "virtio_net",
            "未检测到使用 virtio_net 的默认 IPv4 路由")
    checked(optional("systemctl", "is-failed", "networking.service") != "failed" and
            not (text("/proc/sys/net/ipv6/conf/all/disable_ipv6") == "1" and
                 re.search(r"^iface\s+\S+\s+inet6\s+(static|auto|dhcp)", text("/etc/network/interfaces"), re.M)),
            "存在网络配置冲突，请先核对 IPv6 和网卡启动配置")
    checked(ssh_ready(), "未检测到正常的 SSH 服务")
    for unit in ("onevpn-core.service", "onevpn-web.service", "onevpn-renew.timer"):
        checked(optional("systemctl", "is-enabled", unit) == "enabled" and
                optional("systemctl", "is-active", unit) == "active", unit + " 需要运行并启用自启动")
    checked(bbr.current() in ("cubic", "bbr"), "保留管理员配置的 TCP 算法")
    old = platform.release()
    checked((Path("/boot") / ("vmlinuz-" + old)).is_file() and
            (Path("/boot") / ("initrd.img-" + old)).is_file(), "原内核或 initrd 不完整")
    grub = text(GRUB / "grub.cfg")
    entry(grub, old, "0.0.0-x64v2-xanmod1")
    run("grub-script-check", str(GRUB / "grub.cfg"))
    return code, grub


def ssh_ready():
    return any(optional("systemctl", "is-active", unit) == "active"
               for unit in ("ssh.service", "sshd.service", "ssh.socket"))


def sha(path):
    h = hashlib.sha256()
    with path.open("rb") as f:
        for part in iter(lambda: f.read(1024*1024), b""):
            h.update(part)
    return h.hexdigest()


def fetch(url, path, limit):
    run("curl", "-q", "-fsSL", "--proto", "=https", "--proto-redir", "=https",
        "--retry", "2", "--max-filesize", str(limit), "--connect-timeout", "12",
        "--max-time", "300", url, "-o", str(path), timeout=930)
    checked(path.stat().st_size <= limit, "内核下载文件超出大小限制")


def packages(index, code, archive):
    checked(f"Codename: {code}" in index.splitlines(), "软件源发行版不符")
    stamp = re.search(r"^Date: (.+)$", index, re.M)
    checked(stamp and -86400 < time.time()-email.utils.parsedate_to_datetime(stamp[1]).timestamp() < 45*86400,
            "仓库时间不正确或元数据已过期")
    match = re.search(r"^ ([0-9a-f]{64}) (\d+) main/binary-amd64/Packages\.gz$", index, re.M)
    checked(match and archive.stat().st_size == int(match[2]) and sha(archive) == match[1],
            "内核索引摘要不符")
    with gzip.open(archive) as f:
        raw = f.read(16*1024*1024)
        checked(not f.read(1), "内核索引解压后过大")
    data = {}
    for block in raw.decode().split("\n\n"):
        fields = dict(x.split(": ", 1) for x in block.splitlines() if not x.startswith(" ") and ": " in x)
        if fields.get("Architecture") == "amd64":
            data[fields.get("Package")] = fields
    for meta in ("linux-xanmod-x64v2", "linux-xanmod-lts-x64v2"):
        deps = data.get(meta, {}).get("Depends", "")
        found = re.search(r"(?:^|, )linux-image-(" + VERSION + r")(?=,|$| \()", deps)
        if found and "linux-image-" + found[1] in data:
            return found[1], data["linux-image-" + found[1]]
    raise RuntimeError("官方源未提供可用的稳定版内核")


def download(root, code):
    # Authenticate before parsing the signed contents. Never add a global APT trust key.
    asc, key = root / "archive.asc", root / "archive.gpg"
    signed, index = root / "InRelease", root / "Packages.gz"
    fetch("https://dl.xanmod.org/archive.key", asc, 65536)
    checked(sha(asc) == KEY_SHA, "XanMod 仓库公钥已变化，请等待 OneVPN 更新")
    armor = asc.read_text(encoding="ascii").split("\n\n", 1)[1].split("\n=", 1)[0]
    key.write_bytes(base64.b64decode(armor))
    fetch(BASE + f"dists/{code}/InRelease", signed, 1024*1024)
    plain = root / "Release"
    result = run("gpgv", "--keyring", str(key), "--status-fd", "1", "--output", str(plain), str(signed))
    checked("[GNUPG:] VALIDSIG " + KEY_ID + " " in result, "无法确认内核仓库签名")
    fetch(BASE + f"dists/{code}/main/binary-amd64/Packages.gz", index, 4*1024*1024)
    ver, record = packages(plain.read_text(), code, index)
    checked(record.get("Size", "").isdigit() and 0 < int(record["Size"]) <= MAX_DEB, "内核包大小不符合限制")
    filename = record.get("Filename", "")
    checked(re.fullmatch(r"pool/[a-zA-Z0-9_./+~-]+\.deb", filename) and ".." not in filename, "内核包路径有误")
    deb = root / "linux.deb"
    print("已验证仓库签名，下载内核 " + ver, flush=True)
    fetch(BASE + filename, deb, MAX_DEB)
    checked(str(deb.stat().st_size) == record.get("Size") and sha(deb) == record.get("SHA256"),
            "内核包大小或 SHA-256 不符")
    checked(run("dpkg-deb", "-f", str(deb), "Package") == "linux-image-" + ver, "内核包名不符")
    return ver, deb


def image_hashes(image):
    return {name: sha(image / name) for name in ("vmlinuz", "config", "initrd.img", "System.map")}


def prepare(root, ver, deb):
    """Stage the package outside dpkg's boot hooks, retaining the distribution's entire boot path."""
    checked(re.fullmatch(VERSION, ver), "内核版本无效")
    modules, image = MODULES / ver, IMAGES / ver
    config = Path("/boot") / ("config-" + ver)
    # A previous rollback retains the exact signed image and its generated initrd.
    record = image / ".onevpn.json"
    if (record.is_file() and not record.is_symlink() and not image.is_symlink() and modules.is_dir()
            and not modules.is_symlink()):
        saved = json.loads(text(record))
        checked(all((image / n).is_file() and not (image / n).is_symlink()
                    for n in ("vmlinuz", "config", "initrd.img", "System.map")), "受管镜像文件不完整")
        checked(saved.get("package") == sha(deb) and saved.get("files") == image_hashes(image)
                and run("modinfo", "-k", ver, "-F", "version", "tcp_bbr") == "3",
                "试用镜像已变化，停止以免覆盖")
        print(f"已核对上次保留的受管镜像 {ver}，本次复用。")
        return image
    for path in (modules, image, config):
        checked(not path.exists() and not path.is_symlink(),
                f"{path} 已存在但无法确认整套受管镜像。请核对未完成的准备或外部文件，未覆盖。")
    old = Path("/boot") / ("initrd.img-" + platform.release())
    costs = package_costs(run("dpkg-deb", "--contents", str(deb), timeout=240), old.stat().st_size)
    require_space(zip((root, IMAGES.parent, MODULES), costs), "解包与生成 initrd 前")
    extracted = root / "unpack"
    run("dpkg-deb", "-x", str(deb), str(extracted), timeout=480)
    files = extracted / "boot"
    options = set(text(files / ("config-" + ver)).splitlines())
    for feature in ("BLK_DEV_INITRD", "EXT4_FS", "VIRTIO_BLK", "VIRTIO_PCI", "EFI_PARTITION",
                    "TCP_CONG_BBR", "DEFAULT_BBR"):
        checked("CONFIG_" + feature + "=y" in options, "新内核缺少内建支持 " + feature)
    source = extracted / "lib/modules" / ver
    if not source.is_dir():
        source = extracted / "usr/lib/modules" / ver
    checked(b"tcp_bbr.version=3" in (source / "modules.builtin.modinfo").read_bytes().split(b"\0"),
            "无法确认新内核包含 BBRv3")
    IMAGES.mkdir(mode=0o700, exist_ok=True)
    image.mkdir(mode=0o700)
    copied = False
    try:
        for prefix, dest in (("vmlinuz", "vmlinuz"), ("config", "config"), ("System.map", "System.map")):
            original = files / (prefix + "-" + ver)
            shutil.copyfile(original, image / dest)
            checked(sha(original) == sha(image / dest), "内核复制校验失败")
        modules.mkdir(mode=0o755)
        copied = True
        shutil.copytree(source, modules, symlinks=True, dirs_exist_ok=True)
        run("depmod", "-a", ver, timeout=240)
        checked(run("modinfo", "-k", ver, "-F", "version", "tcp_bbr") == "3", "模块版本校验失败")
        config.symlink_to(image / "config")
        try:
            initrd = image / "initrd.img"
            run("env", "TMPDIR=" + str(root), "mkinitramfs", "-o", str(initrd), ver, timeout=600)
        finally:
            if config.is_symlink() and config.readlink() == image / "config":
                config.unlink()
        listing = run("lsinitramfs", str(initrd), timeout=180)
        checked("init" in listing.splitlines(), "initrd 缺少 init")
        checked("CONFIG_VIRTIO_NET=y" in options or re.search(r"/virtio_net\.ko(\.\w+)?$", listing, re.M),
                "initrd 缺少 virtio_net，取消试启动")
        atomic(record, json.dumps({"package": sha(deb), "files": image_hashes(image)}))
    except BaseException:
        if copied:
            shutil.rmtree(modules)
        shutil.rmtree(image)
        raise
    return image


def unit_files():
    return {"onevpn-boot-check.service": """# OneVPN managed file
[Unit]
Description=Verify the first OneVPN kernel boot or restore the original default
After=local-fs.target

[Service]
Type=oneshot
ExecStart=/usr/bin/python3 -EsB /opt/onevpn/kernel.py guard
TimeoutStartSec=100
UMask=0077
""", TIMER: """# OneVPN managed file
[Unit]
Description=Guard the first OneVPN kernel boot

[Timer]
OnBootSec=45s
OnUnitInactiveSec=25s
AccuracySec=2s

[Install]
WantedBy=timers.target
"""}


def managed(state):
    checked(not CUSTOM.is_symlink() and CUSTOM.is_file(), "未找到受管的 GRUB 配置")
    contents = CUSTOM.read_text()
    checked(contents in (state["menu"], state["menu"] + DEFAULT),
            "GRUB 自定义配置已被修改，停止自动操作")
    return contents


def verify_menu(contents):
    with tempfile.TemporaryDirectory(dir=GRUB) as folder:
        test = Path(folder) / "menu.cfg"
        test.write_text(contents)
        run("grub-script-check", str(test))


def write_menu(contents):
    verify_menu(contents)
    atomic(CUSTOM, contents)


def arm(ver, grub):
    checked(not CUSTOM.exists() and not CUSTOM.is_symlink() and grub == text(GRUB / "grub.cfg"),
            "引导配置已变化，取消启动")
    checked(not grub_env().get("next_entry"), "已有单次启动项")
    menu = entry(grub, platform.release(), ver)
    verify_menu(menu + DEFAULT)
    pending = dict(phase="trial", version=ver, original=platform.release(), boot=boot_id(),
                   uid=os.environ.get("SUDO_UID", str(os.getuid())), menu=menu)
    run("systemctl", "enable", TIMER)
    try:
        checked(run("systemctl", "is-enabled", TIMER) == "enabled", "启动保护定时器未启用")
        save(pending)
        write_menu(menu)
        run("grub-reboot", ENTRY)
        checked(grub_env().get("next_entry") == ENTRY, "GRUB 无法写入单次启动项")
        os.sync()
    except BaseException:
        rollback(pending)
        raise


def rollback(state, reboot=False):
    # Restore the distribution default BEFORE any restart. Never retry a reboot in a loop.
    if CUSTOM.exists() or CUSTOM.is_symlink():
        managed(state)
        CUSTOM.unlink()
    if grub_env().get("next_entry") == ENTRY:
        run("grub-editenv", "-", "unset", "next_entry")
    save(dict(state, phase="rollback"))
    os.sync()
    optional("systemctl", "disable", "--now", TIMER)
    print("已恢复原系统默认启动项，保留原内核和试用镜像。", flush=True)
    if reboot:
        run("systemctl", "--no-block", "reboot")


def healthy(state):
    checked(platform.release() == state["version"] and version() == "3" and bbr.current() == "bbr",
            "运行内核、BBRv3 或默认算法不符合预期")
    with socket.socket() as probe:
        algo = probe.getsockopt(socket.IPPROTO_TCP, socket.TCP_CONGESTION, 32)
        checked(algo.rstrip(b"\0") == b"bbr", "新 TCP 连接未使用 BBR")
    checked(ssh_ready() and run("ip", "-4", "route", "show", "default"), "SSH 或默认路由未恢复")
    checked(optional("systemctl", "is-failed", "networking.service") != "failed", "网络服务启动失败")
    checked(not grub_env().get("next_entry"), "GRUB 没有清除单次启动项")
    import onevpn
    import services as svc
    settings, cred = onevpn.read_state()
    checked(settings and all(svc.active(unit) for unit in (svc.WEB, svc.CORE, svc.TIMER)), "OneVPN 未就绪")
    onevpn.check_egress(settings.get("egress", "dual"))
    svc.health(settings, cred["token"])


def trial_open(state, automatic):
    # The systemd guard and the CLI hold the same OneVPN lock. Both must
    # restore the distro default on timeout, even if the CLI won the lock.
    raw = text("/proc/uptime").split()
    checked(raw and re.fullmatch(r"\d+(?:\.\d+)?", raw[0]), "无法核实启动时限，未确认内核")
    if float(raw[0]) < WINDOW:
        return True
    print("未在时限内验证远程访问和 OneVPN，恢复原内核。", flush=True)
    rollback(state, reboot=True)
    checked(automatic, "试启动已超时，未确认新内核")
    return False


def confirm(state, *, automatic=False):
    if state.get("phase") != "trial" or state["boot"] == boot_id():
        checked(automatic, "需要先启动待验证的内核")
        return
    if platform.release() != state["version"]:
        rollback(state)
        checked(automatic, "未启动试用内核，已恢复系统默认启动项")
        return
    if not trial_open(state, automatic):
        return
    uid = state["uid"]
    if not automatic:
        checked(os.environ.get("SUDO_UID", str(os.getuid())) == uid, "请使用安装时的原管理员账号确认")
    if not remote_login(uid):
        checked(automatic, "尚未确认原管理员账号的活动 SSH 会话，请从外网重新登录后再确认")
        return
    healthy(state)
    managed(state)
    # A slow service check can outlive the session or the 600-second window.
    if not trial_open(state, automatic):
        return
    contents = state["menu"] + DEFAULT
    verify_menu(contents)
    checked(remote_login(uid), "原管理员 SSH 会话已结束，未确认新内核")
    if not trial_open(state, automatic):
        return
    managed(state)
    atomic(CUSTOM, contents)
    try:
        save(dict(state, phase="active"))
    except BaseException:
        write_menu(state["menu"])
        raise
    os.sync()
    optional("systemctl", "disable", "--now", TIMER)
    print("BBRv3 已通过验证并设为长期默认。原系统内核仍可从 GRUB 选择。")


def remote_login(uid):
    for line in optional("loginctl", "list-sessions", "--no-legend", "--no-pager").splitlines():
        parts = line.split()
        if len(parts) < 2 or parts[1] != uid or not re.fullmatch(r"[0-9a-zA-Z_-]+", parts[0]):
            continue
        info = optional("loginctl", "show-session", parts[0], "-p", "Remote", "-p", "Service",
                        "-p", "Active", "-p", "User").splitlines()
        if {"Remote=yes", "Service=sshd", "Active=yes", "User=" + uid} <= set(info):
            return True
    return False


def guard():
    confirm(read_state(), automatic=True)


def check_uninstall():
    checked(read_state().get("phase") != "trial", "有待确认的内核，请先执行 onevpn kernel confirm 或 rollback")
    if read_state().get("phase") == "active":
        print("将保留正在使用的内核和 GRUB 设置。如需恢复原启动项，请在卸载前执行 onevpn kernel rollback。")


def prompt(question):
    return input(question + " [y/N] ").strip().lower() in ("y", "yes", "是")


def install(menu):
    checked(sys.stdin.isatty(), "更换内核需交互确认。可通过 sudo onevpn kernel install 主动安装。")
    code, grub = preflight()
    print("\n当前内核未确认支持 BBRv3。安装 XanMod 后需重启整台服务器。")
    if menu:
        print("  1  BBRv3（进阶）另装内核，验证后设为长期默认")
        print("  2  保留当前内核（推荐，默认），无需重启")
        while True:
            answer = input("输入 1 或 2，回车选择 2 > ").strip() or "2"
            if answer == "2":
                print("已保留系统内核及当前 TCP 设置。")
                return
            if answer == "1":
                break
    print("原内核会保留。重启会中断 SSH 和 VPN，早期启动失败可能需要服务商控制台恢复。")
    print("首次重启后请在 10 分钟内用原管理员账号重新 SSH 登录并执行 sudo onevpn kernel confirm。")
    print("验证通过会长期使用新内核。超时将尝试回退并重启。独立内核不随系统软件包自动升级。")
    if not prompt("确认能使用服务商控制台，安装第三方内核并设置下次启动？"):
        print("保留当前内核。")
        return
    with tempfile.TemporaryDirectory(prefix="onevpn-", dir="/var/tmp") as folder:
        root = Path(folder)
        ver, deb = download(root, code)
        prepare(root, ver, deb)
    # Recheck the full boot configuration after the download and unpack tree
    # have gone. A completed, fingerprinted image is safe to reuse on retry.
    try:
        checked((code, grub) == preflight(prepared=True), "系统配置已变化，请重新预检")
    except ERRORS:
        print(f"已保留受管镜像 {ver}，未设置试启动。排除问题后可重试 sudo onevpn kernel install。",
              file=sys.stderr)
        raise
    arm(ver, grub)
    print("准备完成。重启后 10 分钟内登录，执行 sudo onevpn kernel confirm。")
    if prompt("现在重启整台服务器？"):
        run("systemctl", "--no-block", "reboot")
    else:
        print("请在维护时间手动重启。取消待启动任务可运行 sudo onevpn kernel rollback。")


def command(operation, installed):
    if operation == "status":
        status()
    elif operation == "plan":
        status()
        if version() == "3":
            print("当前内核已提供 BBRv3，无需更换。")
        else:
            print(f"{preflight()[0]} 通过下载前预检。核验签名后将按包内容、模块和 initrd 核算解包峰值。")
    elif operation == "rollback":
        state = read_state()
        checked(state.get("phase") in ("active", "trial"), "没有受管的启动项")
        rollback(state)
        print("当前内核不变，正常重启后恢复系统内核。")
    elif operation == "confirm":
        state = read_state()
        if state.get("phase") == "active":
            managed(state)
            status()
        else:
            confirm(state)
    elif operation == "install":
        checked(installed, "请先安装并自检 OneVPN")
        if version() == "3":
            bbr.enable()
            status()
        else:
            checked(read_state().get("phase") not in ("active", "trial"), "已有受管启动项，请先查看 kernel status")
            install(False)


def offer(policy, fresh):
    try:
        status()
        if policy == "system" or not (fresh or policy == "v3") or version() == "3":
            return
        if policy == "auto" and bbr.current() == "bbr" and version() == "?":
            print("无法确认已启用的 BBR 版本，保留原内核。可用 sudo onevpn kernel plan 单独预检。")
            return
        if read_state().get("phase") in ("active", "trial"):
            return
        install(policy == "auto")
    except ERRORS as exc:
        print(f"OneVPN 已安装。BBRv3 内核操作未完成，请查看 sudo onevpn kernel status。{exc}", file=sys.stderr)


if __name__ == "__main__" and sys.argv[1:] == ["guard"]:
    import fcntl
    with (STATE.parent / "lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        guard()
