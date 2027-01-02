#!/usr/bin/python3 -I
# OneVPN managed file
"""Resumable uninstall. This file also becomes the final, stdlib-only CLI."""
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys

DATA = Path("/var/lib/onevpn")
APP = Path("/opt/onevpn")
CLI = Path("/usr/local/sbin/onevpn")
UNITS = Path("/etc/systemd/system")
JOURNAL = DATA / "removal.json"
STEPS = {"ufw": "UFW 规则", "hop": "HY2 转发", "stop": "服务与定时器",
         "settings": "系统参数", "cache": "安装包缓存", "units": "服务文件", "files": "程序与命令"}


def fingerprint(path):
    if path.parent.is_symlink() or path.is_symlink():
        raise ValueError(f"卸载拒绝重定向路径 {path}。")
    if not path.exists():
        return None
    if not path.is_file():
        raise ValueError(f"卸载目标不是普通文件 {path}。")
    h = hashlib.sha256()
    with path.open("rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return [h.hexdigest(), path.stat().st_mode & 0o7777]


def sync(path):
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def remove(path, stamp):
    before = fingerprint(path)
    if before is not None:
        if before != stamp:
            raise RuntimeError(f"卸载期间 {path} 被修改，已保留。请备份并核对后重试。")
        path.unlink()
        sync(path.parent)


def pending():
    if JOURNAL.is_symlink() or DATA.is_symlink():
        raise ValueError("卸载记录或数据目录被重定向。")
    if not JOURNAL.exists():
        return None
    log = json.loads(JOURNAL.read_text(encoding="utf-8"))
    if (not isinstance(log, dict) or log.get("schema") != 1 or log.get("step") not in STEPS
            or not re.fullmatch(r"set-[a-z0-9_]{8}", str(log.get("set", "")))):
        raise ValueError("卸载记录损坏，请核对备份。")
    return log


def remaining(log):
    steps = list(STEPS)
    todo = "、".join(STEPS[k] for k in steps[steps.index(log["step"]):])
    return f"未完成的卸载步骤为 {todo}。排除问题后执行 sudo onevpn uninstall 继续。"


def program(path):
    return ((path.parent == APP and (path.suffix == ".py" or path.name == "download-quota"))
            or (path.parent == APP / "bin" and re.fullmatch(r"(caddy|sing-box|lego|hysteria|xray)(\.sha256)?", path.name))
            or (path.parent == APP / "assets" and re.fullmatch(r"[0-9a-f]{64}\.(css|js|png|webp|svg|avif)", path.name)))


def finish(log):
    """No installed imports here. The CLI is removed only after every other object."""
    if log["step"] != "files" or APP.is_symlink() or DATA.is_symlink():
        raise RuntimeError("无法确认卸载收尾条件。")
    if fingerprint(CLI) not in (log["helper"], None):
        raise RuntimeError("命令入口已被替换，已停止收尾。")
    for name, stamp in log["programs"].items():
        path = Path(name)
        if not program(path):
            raise ValueError("卸载清单中存在未知路径。")
        remove(path, stamp)
    remove(CLI, log["helper"])
    JOURNAL.unlink()
    sync(DATA)
    print(f"服务和命令已移除，密钥和证书保留在 {DATA}。请核对云安全组和手工放行的端口。")


def standalone():
    import fcntl
    if (Path(__file__) != CLI or sys.argv[1:] != ["uninstall"] or os.geteuid() != 0
            or DATA.is_symlink() or (DATA / "lock").is_symlink()):
        raise RuntimeError("卸载尚未完成，请执行 sudo onevpn uninstall。")
    with (DATA / "lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        log = pending()
        if log:
            finish(log)


def inspect_units(names):
    from deployment import GUARD
    from services import resource_limits
    for name in names:
        probe = subprocess.run(["systemctl", "show", name, "-p",
                                "LoadState,ActiveState,FragmentPath,DropInPaths,NeedDaemonReload"],
                               text=True, timeout=8, capture_output=True)
        info = dict(line.split("=", 1) for line in probe.stdout.splitlines() if "=" in line)
        path = UNITS / name
        overrides = set(info.get("DropInPaths", "").split())
        # A unit that has never been loaded can still have local overrides.
        local = {str(file) for file in (UNITS / (name + ".d")).glob("*.conf")}
        for item in sorted(overrides | local):
            if not name.endswith(".service") or not resource_limits(item):
                raise RuntimeError(f"{name} 存在无法确认的附加定义 {item}，请核对 systemctl cat {name}。")
            print("保留服务资源限制", item)
        if info.get("NeedDaemonReload") == "yes" or path.is_file() and not local <= overrides:
            raise RuntimeError(f"{name} 有待加载的配置，请先核对并运行 sudo systemctl daemon-reload。")
        if not path.exists() and not path.is_symlink() and info.get("LoadState") == "not-found":
            if info.get("ActiveState") == "inactive":
                continue
            # systemd can retain a failed result for the deleted transaction
            # helper after a successful recovery. No unit or override may remain.
            if (name == GUARD.name and info.get("ActiveState") == "failed" and not probe.returncode
                    and info.get("NeedDaemonReload") == "no" and info.get("FragmentPath") == ""
                    and info.get("DropInPaths") == "" and not local):
                continue
        if (probe.returncode or info.get("LoadState") != "loaded" or path.is_symlink()
                or info.get("FragmentPath") != str(path) or info.get("NeedDaemonReload") != "no"):
            raise RuntimeError(f"无法确认 {name} 归属或服务有自定义配置，请核对 systemctl cat 和 daemon-reload。")


def check_cache():
    import downloads
    downloads.limit()
    root = downloads.directory()
    if root.exists():
        with downloads.lease(root, exclusive=True):
            owned = {row["path"] for row in downloads.inventory(root)["files"]}
            if downloads.index(root):
                owned.add(root / downloads.INDEX)
            if downloads.read_totals(root / downloads.STATS):
                owned.add(root / downloads.STATS)
            if any(p not in owned for p in root.iterdir()):
                print("下载缓存有未确认归属的文件，将保留这些文件。")


def check_settings():
    import bbr
    import performance
    state = performance.record()
    if state:
        for key in performance.rollback_keys(state):
            if performance.limits()[key] is None:
                raise RuntimeError("无法核对 UDP 参数，请先运行 sudo onevpn performance restore --plan。")
    for path, body in ((bbr.MODULE, bbr.MODULE_TEXT), (bbr.SYSCTL, bbr.SYSCTL_TEXT)):
        if path.is_symlink() or path.exists() and not bbr._owned(path, body):
            print("保留自行修改的系统文件", path)
    if bbr._owned(bbr.SYSCTL, bbr.SYSCTL_TEXT) and bbr.current() == "未知":
        raise RuntimeError("无法读取 TCP 拥塞控制，暂缓卸载。")


def preflight(names):
    import deployment
    import downloads
    import exposure
    import services as svc
    current = deployment.current()
    if not current:
        raise ValueError("未找到受管安装。")
    manifest = DATA / "managed.json"
    if manifest.is_symlink() or not manifest.is_file():
        raise ValueError("缺少安装清单，无法确认文件归属。")
    known = json.loads(manifest.read_text(encoding="utf-8"))
    digests = known.get("_programs", {})
    if not digests or not all(str(APP / name) in digests for name in names):
        raise ValueError("安装清单缺少程序摘要，请先核对或完成升级。")
    programs = {}
    for name, expected in digests.items():
        path = Path(name)
        if not program(path) or fingerprint(path) not in (None, expected):
            raise RuntimeError(f"程序文件已定制或路径异常，请备份并核对 {path}。")
        programs[name] = expected
    units = {}
    for name in svc.service_files():
        path = UNITS / name
        if path.exists():
            if str(path) not in known or path.read_text(encoding="utf-8") != known[str(path)]:
                raise RuntimeError(f"服务文件 {name} 已改变。")
            units[name] = fingerprint(path)
    if (not CLI.exists() or CLI.read_text(encoding="utf-8") != known.get(str(CLI))
            or not os.access(CLI, os.X_OK)):
        raise RuntimeError("卸载命令入口不完整。")
    inspect_units(svc.service_files())
    check_settings()
    check_cache()
    if downloads.QUOTA.exists():
        programs[str(downloads.QUOTA)] = fingerprint(downloads.QUOTA)
    recorded = exposure.load(svc.LIVE)
    actual = exposure.current_network(svc.LIVE, {})
    review = {}
    for key, tag in recorded.get("ufw", {}).items():
        if not re.fullmatch(r"\d{1,5}/(tcp|udp)", key) or not re.fullmatch(r"OneVPN-[a-f0-9]{16}", tag):
            raise ValueError("防火墙记录受损，请先核对。")
        if key == "22/tcp":
            actual.get("ufw", {}).pop(key, None)
        if key not in actual.get("ufw", {}):
            review[key] = tag
            print("跳过缺失、已变更或受保护的 UFW 规则", key)
    if recorded.get("hop"):
        exposure.nft_body(recorded["hop"])
    exposure.redirect(recorded.get("hop"), None, preview=True)
    refs = {name: fingerprint(DATA / current / name) for name in ("hop.json", "ufw.json")}
    return dict(schema=1, step="ufw", programs=programs, units=units, refs=refs, set=current,
                cli=fingerprint(CLI), helper=[fingerprint(Path(__file__))[0], 0o755],
                rules=actual.get("ufw", {}), review=review, hop=recorded.get("hop"))


def stop(units):
    import firewall
    import kernel
    import services as svc
    enabled = (svc.TIMER, kernel.TIMER, firewall.TIMER, svc.CORE, svc.WEB)
    for name in enabled:
        if name in units:
            svc.ctl("disable", name)
    for name in (svc.TIMER, kernel.TIMER, firewall.TIMER, firewall.APPLY, firewall.SERVICE,
                 svc.RENEW, "onevpn-boot-check.service", svc.CORE, svc.WEB,
                 "onevpn-hop.service", svc.DOWNLOAD_SOCKET, svc.DOWNLOAD_SERVICE):
        if name in units:
            svc.ctl("stop", name)
    for name in units:
        if svc.active(name):
            raise RuntimeError(f"{name} 仍在运行。")


def save_review(entries):
    """Retain evidence of unresolved rules. Never use it to authorize a deletion."""
    if not entries:
        return
    import deployment
    path = DATA / "ufw-review.json"
    if path.is_symlink():
        raise RuntimeError("UFW 待核对清单被重定向。")
    prior = json.loads(path.read_text()) if path.exists() else {}
    if not isinstance(prior, dict):
        raise ValueError("UFW 待核对清单格式不符。")
    for key, tag in entries.items():
        if not re.fullmatch(r"[0-9]{1,5}/(tcp|udp)", key) or not re.fullmatch(r"OneVPN-[0-9a-f]{16}", tag):
            raise ValueError("待核对的 UFW 规则记录无效。")
        prior[tag] = key
    deployment.atomic(path, json.dumps(prior, sort_keys=True))
    print("请自行核对保留的 UFW 记录", "、".join(sorted(entries)), path)


def step(log):
    import bbr
    import deployment
    import downloads
    import exposure
    import performance
    import services as svc
    stage = log["step"]
    if deployment.current() != log["set"]:
        raise RuntimeError("卸载期间当前配置发生变化。")
    if stage in ("ufw", "hop", "stop"):
        inspect_units(svc.service_files())
        for name, stamp in log["units"].items():
            if fingerprint(UNITS / name) != stamp:
                raise RuntimeError(f"卸载期间服务定义 {name} 发生变化。")
    if stage == "ufw":
        unresolved = dict(log.get("review", {}))
        if log["rules"]:
            before = exposure.ufw_state()
            unresolved.update((key, tag) for key, tag in log["rules"].items()
                              if not exposure.owned(before, key, tag) and exposure.matches(before, key))
        save_review(unresolved)
        exposure.allow_diff(log["rules"], {})
        if log["rules"]:
            lines = exposure.ufw_state()
            if any(exposure.owned(lines, key, tag) for key, tag in log["rules"].items()):
                raise RuntimeError("仍有受管 UFW 放行规则。")
            save_review({key: tag for key, tag in log["rules"].items()
                         if any(tag in line for line in lines)})
    elif stage == "hop":
        exposure.redirect(log["hop"], None)
        if log["hop"] and exposure.nft_present():
            raise RuntimeError("无法确认 HY2 跳跃规则已移除。")
    elif stage == "stop":
        stop(log["units"])
    elif stage == "settings":
        state = performance.record()
        if state:
            performance.revert(state)
        bbr.uninstall(strict=True)
    elif stage == "cache":
        root = downloads.directory()
        if root.exists():
            with downloads.lease(root, exclusive=True):
                downloads.trim(root, 0)
                if downloads.index(root):
                    (root / downloads.INDEX).unlink()
                if downloads.read_totals(root / downloads.STATS):
                    (root / downloads.STATS).unlink()
    elif stage == "units":
        for name, stamp in log["refs"].items():
            if name not in ("hop.json", "ufw.json"):
                raise ValueError("无法识别规则记录。")
            remove(DATA / log["set"] / name, stamp)
        for name, stamp in log["units"].items():
            if name not in svc.service_files():
                raise ValueError("无法识别服务记录。")
            remove(UNITS / name, stamp)
        svc.ctl("daemon-reload")
    elif stage == "files":
        if fingerprint(CLI) == log["cli"]:
            if fingerprint(Path(__file__))[0] != log["helper"][0]:
                raise RuntimeError("卸载程序已被替换。")
            deployment.atomic(CLI, Path(__file__).read_text(encoding="utf-8"), 0o755)
        finish(log)


def run(names, verify):
    import deployment
    import kernel
    kernel.check_uninstall()
    log = pending()
    if not log:
        verify()
        log = preflight(names)
        deployment.atomic(JOURNAL, json.dumps(log), exclusive=True)
    try:
        sequence = list(STEPS)
        for current in sequence[sequence.index(log["step"]):]:
            print("卸载正在处理", STEPS[current], flush=True)
            step(log)
            if current == "files":
                return
            log = dict(log, step=sequence[sequence.index(current)+1])
            deployment.atomic(JOURNAL, json.dumps(log))
    except BaseException:
        print(remaining(pending() or log), file=sys.stderr)
        raise


if __name__ == "__main__":
    try:
        standalone()
    except (OSError, RuntimeError, ValueError, KeyError, TypeError) as exc:
        sys.exit(f"保留卸载入口，请排查后执行 sudo onevpn uninstall。{exc}")
