"""Optional host TCP tuning. Only take ownership of the CUBIC -> BBR change."""
from pathlib import Path
import subprocess
import sys


CURRENT = Path("/proc/sys/net/ipv4/tcp_congestion_control")
AVAILABLE = CURRENT.with_name("tcp_available_congestion_control")
MODULE = Path("/etc/modules-load.d/onevpn-bbr.conf")
SYSCTL = Path("/etc/sysctl.d/99-onevpn-bbr.conf")
MARKER = "# OneVPN managed file\n"
MODULE_TEXT = MARKER + "tcp_bbr\n"
SYSCTL_TEXT = MARKER + "net.ipv4.tcp_congestion_control = bbr\n"


def current():
    try:
        return CURRENT.read_text(encoding="ascii").strip()
    except OSError:
        return "未知"


def _set(algorithm):
    CURRENT.write_text(algorithm + "\n", encoding="ascii")
    if current() != algorithm:
        raise OSError(f"内核未确认切换到 {algorithm}")


def _owned(path, content):
    return not path.is_symlink() and path.is_file() and path.read_bytes() == content.encode("ascii")


def enable():
    """Best effort, after a successful deployment. Never change the queue discipline."""
    before = current()
    if before != "cubic":
        print(f"TCP 拥塞控制  {before}（保留系统设置）")
        return

    created = []
    applied = False
    switching = False
    try:
        files = ((MODULE, MODULE_TEXT), (SYSCTL, SYSCTL_TEXT))
        for path, content in files:
            if path.is_symlink() or (path.exists() and not _owned(path, content)):
                raise OSError(f"保留已有文件 {path}")
        if "bbr" not in AVAILABLE.read_text(encoding="ascii").split():
            subprocess.run(["modprobe", "tcp_bbr"], capture_output=True, timeout=10, check=True)
            if "bbr" not in AVAILABLE.read_text(encoding="ascii").split():
                raise OSError("当前内核未提供 BBR")

        for path, content in files:
            if _owned(path, content):
                continue
            path.parent.mkdir(exist_ok=True)
            with path.open("x", encoding="ascii", newline="\n") as f:
                created.append(path)
                f.write(content)
            path.chmod(0o644)
        if current() != before:
            raise OSError("系统设置已发生变化")
        switching = True
        _set("bbr")
        applied = True
    except (OSError, subprocess.SubprocessError) as exc:
        print(f"未能启用 BBR，VPN 已安装。{exc}", file=sys.stderr)
    finally:
        if not applied:
            if switching and current() == "bbr":
                try:
                    _set(before)
                except OSError as exc:
                    print(f"请检查系统 TCP 拥塞控制。{exc}", file=sys.stderr)
            for path in reversed(created):
                try:
                    path.unlink(missing_ok=True)
                except OSError as exc:
                    print(f"请检查 {path}。{exc}", file=sys.stderr)
    print(f"TCP 拥塞控制  {current()}")


def uninstall(strict=False):
    """Leave pre-existing and subsequently edited settings in the administrator's hands."""
    try:
        if _owned(SYSCTL, SYSCTL_TEXT):
            if current() == "bbr":
                _set("cubic")
                print("已恢复安装前的 TCP 拥塞控制 cubic。")
            SYSCTL.unlink()
        if _owned(MODULE, MODULE_TEXT):
            MODULE.unlink()
    except OSError as exc:
        print(f"请检查系统 TCP 拥塞控制配置。{exc}", file=sys.stderr)
        if strict:
            raise
