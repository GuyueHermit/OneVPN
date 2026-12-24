"""Durable undo log. A frozen copy runs under systemd, independent of the installed modules."""
import contextlib
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import sys
import tempfile

DATA = Path("/var/lib/onevpn")
LIVE = DATA / "current"
TX = DATA / ".transaction"
JOURNAL = TX / "pending.json"
GUARD = Path("/etc/systemd/system/onevpn-recover.service")
UNITS = ("onevpn-web.service", "onevpn-core.service", "onevpn-renew.timer")
WATCH = f"""# OneVPN managed file
[Unit]
Description=Recover interrupted OneVPN deployment
After=local-fs.target network-online.target
ConditionPathExists={JOURNAL}

[Service]
Type=simple
ExecStart=/usr/bin/python3 -EsB {TX}/deployment.py
UMask=0077

[Install]
WantedBy=multi-user.target
"""


def ctl(*args):
    subprocess.run(["systemctl", *args], check=True, timeout=100)


def sync(path):
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def atomic(path, text, mode=0o600, exclusive=False):
    fd, name = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as f:
            f.write(text)
            f.flush()
            os.fchmod(fd, mode)
            os.fsync(fd)
        if exclusive:
            # An administrator can create the path after our ownership check.
            os.link(name, path)
            os.unlink(name)
        else:
            os.replace(name, path)
        sync(path.parent)
    finally:
        Path(name).unlink(missing_ok=True)


def fingerprint(path):
    if path.is_symlink():
        raise RuntimeError(f"拒绝覆盖软链接 {path}")
    if not path.exists():
        return None
    h = hashlib.sha256()
    with path.open("rb") as f:
        for block in iter(lambda: f.read(1024*1024), b""):
            h.update(block)
    return [h.hexdigest(), path.stat().st_mode & 0o7777]


def switch_to(candidate):
    if candidate is None:
        LIVE.unlink(missing_ok=True)
    else:
        link = DATA / (".link-" + secrets.token_hex(6))
        link.symlink_to(candidate.name, target_is_directory=True)
        link.replace(LIVE)
    sync(DATA)


def current():
    if not LIVE.is_symlink() and not LIVE.exists():
        return None
    path = LIVE.resolve(strict=True)
    if not LIVE.is_symlink() or path.parent != DATA or not path.name.startswith("set-"):
        raise RuntimeError("配置目录不属于 OneVPN，已停止切换。")
    return path.name


def guard_owned():
    if GUARD.is_symlink() or (GUARD.exists() and GUARD.read_text() != WATCH):
        raise RuntimeError(f"不会覆盖其他配置 {GUARD}")
    return GUARD.exists()


def clear():
    """Only called under the installer lock and without a pending record."""
    if JOURNAL.exists():
        raise RuntimeError("升级仍在恢复中。")
    if guard_owned():
        ctl("disable", GUARD.name)
        GUARD.unlink()
        ctl("daemon-reload")
    if TX.exists():
        if (TX / "dirs").exists():
            for name in (TX / "dirs").read_text().splitlines():
                path = Path(name)
                if path.name.startswith(".onevpn-swap-") and path.exists():
                    shutil.rmtree(path)
        shutil.rmtree(TX)


def gc():
    """The latest successful configuration is the only rollback source."""
    active = current()
    for d in DATA.glob("set-*"):
        if d.name != active and re.fullmatch(r"set-[0-9a-z_]{8}", d.name) and d.is_dir() and not d.is_symlink():
            shutil.rmtree(d)


def close():
    # Durable commit point. Never resurrect an older identity after this unlink.
    JOURNAL.unlink()
    sync(TX)
    try:
        gc()
        clear()
    except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
        print(f"事务已结束，清理将在下次运行时重试。{exc}", file=sys.stderr)


def arm(log):
    for name in ("deployment.py", "performance.py", "exposure.py"):
        atomic(TX / name, Path(__file__).with_name(name).read_text(encoding="utf-8"))
    sync(DATA)
    atomic(GUARD, WATCH, 0o644)
    ctl("daemon-reload")
    ctl("enable", GUARD.name)
    atomic(JOURNAL, json.dumps(log))
    # The helper blocks on the same flock and cannot race this transaction.
    ctl("restart", GUARD.name)
    ctl("is-active", "--quiet", GUARD.name)


@contextlib.contextmanager
def challenge(rules):
    """Cover ACME and candidate preparation without restarting the old services."""
    if not rules:
        yield
        return
    import exposure
    guard_owned()
    TX.mkdir(mode=0o700)
    try:
        arm({"challenge": rules})
        exposure.allow_diff({}, rules)
        yield
    finally:
        # prepare() promotes the same journal atomically. A successful commit
        # already removed it, and a failed full rollback retains its evidence.
        if JOURNAL.exists() and "challenge" in json.loads(JOURNAL.read_text()):
            recover()
        elif not JOURNAL.exists() and TX.exists():
            clear()


def prepare(candidate, files, udp):
    guard_owned()
    early = JOURNAL.exists()
    if early:
        challenge_rules = json.loads(JOURNAL.read_text())["challenge"]
    else:
        TX.mkdir(mode=0o700)
    log = dict(old=current(), new=candidate.name, files=[], udp=udp, udp_id=secrets.token_hex(16) if udp else None,
               installed=Path("/opt/onevpn/onevpn.py").is_file())
    scratch = {}
    for target, source, mode in files:
        before = fingerprint(target)
        if target.parent not in scratch:
            d = target.parent / (".onevpn-swap-" + secrets.token_hex(10))
            scratch[target.parent] = d
            atomic(TX / "dirs", "\n".join(map(str, scratch.values())))
            d.mkdir(mode=0o700)
            sync(target.parent)
        d = scratch[target.parent]
        new, backup = d / target.name, d / (target.name + ".original")
        if isinstance(source, Path):
            os.link(source, new)
            sync(new)
        else:
            atomic(new, source, mode)
        after = fingerprint(new)
        if before == after:
            continue
        if before:
            os.link(target, backup)
        sync(d)
        log["files"].append(dict(target=str(target), staged=str(new), before=before, after=after))
    import exposure
    target_network = exposure.load(candidate)
    network = [exposure.current_network(LIVE, target_network), target_network]
    if early:
        lines = exposure.ufw_state()
        for key, tag in challenge_rules.items():
            if network[1].get("ufw", {}).get(key) != tag or not exposure.owned(lines, key, tag):
                raise RuntimeError("证书验证规则与部署目标不一致。")
            network[0].get("ufw", {}).pop(key, None)
    if any(network):
        log["network"] = network
    sync(candidate)
    if early:
        sync(DATA)
        atomic(JOURNAL, json.dumps(log))
    else:
        arm(log)
    return log


def publish(log):
    for item in log["files"]:
        target, stage = Path(item["target"]), Path(item["staged"])
        if fingerprint(target) != item["before"]:
            raise RuntimeError(f"部署期间文件被修改 {target}")
        stage.replace(target)
        sync(target.parent)
    if log["files"]:
        ctl("daemon-reload")


def old_health():
    # Import from the restored release in a clean interpreter without reacquiring the lock.
    code = """import sys
sys.path.insert(0, '/opt/onevpn')
import onevpn, services
cfg, cred = onevpn.read_state()
services.validate(services.LIVE)
services.health(cfg, cred['token'])
"""
    subprocess.run(["/usr/bin/python3", "-EsB", "-c", code], check=True, timeout=120)
    for unit in UNITS:
        ctl("is-active", "--quiet", unit)


def rollback():
    log = json.loads(JOURNAL.read_text())
    if "challenge" in log:
        import exposure
        exposure.allow_diff(log["challenge"], {})
        close()
        print("已撤销本次证书验证的临时放行。", file=sys.stderr)
        return
    if current() not in (log["new"], log["old"]):
        raise RuntimeError("current 在部署期间被外部修改。")
    restart = log["old"] and log["installed"]
    if not restart and current() == log["new"]:
        ctl("disable", "--now", *UNITS)
    for item in reversed(log["files"]):
        target = Path(item["target"])
        now = fingerprint(target)
        if now == item["before"]:
            continue
        if now != item["after"]:
            raise RuntimeError(f"检测到外部修改，保留文件 {target}")
        if item["before"]:
            backup = Path(item["staged"] + ".original")
            if fingerprint(backup) != item["before"]:
                raise RuntimeError(f"备份不完整 {target}")
            backup.replace(target)
        else:
            target.unlink()
        sync(target.parent)
    if log["udp"]:
        import performance
        performance.undo(log["udp"], log.get("udp_id"))
    if log.get("network"):
        import exposure
        exposure.transition(*reversed(log["network"]), restoring=True)
    switch_to(DATA / log["old"] if log["old"] else None)
    ctl("daemon-reload")
    if restart:
        ctl("reset-failed", *UNITS)
        ctl("enable", *UNITS)
        ctl("restart", *UNITS)
        old_health()
    close()
    print("已恢复上一套程序及配置，旧版健康检查通过。" if restart else "已撤销本次部署。", file=sys.stderr)


def recover():
    if JOURNAL.exists():
        try:
            rollback()
        except Exception as exc:
            raise RuntimeError(f"联合回滚失败，保留 {TX}。请排除故障后运行 systemctl restart {GUARD.name} 并检查日志。{exc}") from exc
        return True
    return False


if __name__ == "__main__":
    import fcntl
    with (DATA / "lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        recover()
