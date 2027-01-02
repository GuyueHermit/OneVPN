"""Durable undo log. A frozen copy runs under systemd, independent of the installed modules."""
import contextlib
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import ssl
import subprocess
import sys
import tempfile
import time

DATA = Path("/var/lib/onevpn")
LIVE = DATA / "current"
TX = DATA / ".transaction"
JOURNAL = TX / "pending.json"
GUARD = Path("/etc/systemd/system/onevpn-recover.service")
UNITS = ("onevpn-web.service", "onevpn-core.service", "onevpn-renew.timer")
EXPIRED = 75
TLS_REPAIRED = "tls-repaired"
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


def restart_managed(*units, control=None):
    """Give one validated transaction a fresh start budget, not a retry loop.

    PartOf=onevpn-web.service also restarts the download socket. A sequence of
    valid rotations can hit its limit before Caddy's, including during undo.
    Older rollback targets do not necessarily have a socket. Never reset the
    renewal service, which has its own retry cap, or invoke a global reset.
    """
    if not units or not set(units) <= {*UNITS, GUARD.name}:
        raise ValueError("仅允许重启指定的受管单元。")
    run = ctl if control is None else control
    reset = list(units)
    socket = GUARD.with_name("onevpn-download.socket")
    if UNITS[0] in units and not socket.is_symlink() and socket.is_file():
        reset.append(socket.name)
    # A newly installed inactive unit can already have been garbage collected.
    # Still require a successful real restart; there is no retry on failure.
    with contextlib.suppress(subprocess.CalledProcessError):
        run("reset-failed", *reset)
    run("restart", *units)


def sync(path):
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def atomic(path, text, mode=0o600, exclusive=False):
    fd, name = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(text.encode("utf-8") if isinstance(text, str) else text)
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


def snapshot(directory):
    """Each set contains only regular files. Never follow links during recovery."""
    if directory.is_symlink() or not directory.is_dir():
        raise RuntimeError("恢复目录缺失或被替换。")
    result = {}
    for path in directory.iterdir():
        if path.is_symlink() or not path.is_file():
            raise RuntimeError("恢复目录包含非普通文件。")
        result[path.name] = fingerprint(path)
    return result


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
    if "revocation" in log:
        # The two triggering systemd conditions are ORed. A lone marker left
        # before the commit point cannot block boot. While both files exist,
        # neither service can load the old credentials ahead of the guard.
        atomic(TX / "revoking", log["new"], 0o600, True)
    atomic(JOURNAL, json.dumps(log))
    # The helper blocks on the same flock and cannot race this transaction.
    restart_managed(GUARD.name)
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
        import performance
        arm({"challenge": rules, "boot": performance.boot_id(),
             "drift": exposure.drift({"hop": exposure.load(LIVE).get("hop")})})
        exposure.allow_diff({}, rules)
        yield
    finally:
        # prepare() promotes the same journal atomically. A successful commit
        # already removed it, and a failed full rollback retains its evidence.
        if JOURNAL.exists() and "challenge" in json.loads(JOURNAL.read_text()):
            recover()
        elif not JOURNAL.exists() and TX.exists():
            clear()


def listener_layout(folder):
    """Compare both declared ports and actual rendered listeners before a content change."""
    import profiles
    settings = json.loads((folder / "state.json").read_bytes())["settings"]
    server = json.loads((folder / "server.json").read_bytes())
    web = json.loads((folder / "web.json").read_bytes())
    keys = ("type", "tag", "network", "listen", "listen_port", "system")
    listeners = [[{k: item[k] for k in keys if k in item} for item in server.get(kind, [])]
                 for kind in ("inbounds", "endpoints")]
    sites = {name: (s.get("listen"), s.get("protocols")) for name, s in web["apps"]["http"]["servers"].items()}
    return profiles.bindings(settings), settings.get("hy2_hop"), listeners, sites


def prepare(candidate, files, udp, *, web_only=False, content_only=False, revoke=False):
    guard_owned()
    early = JOURNAL.exists()
    if early:
        challenge_rules = json.loads(JOURNAL.read_text())["challenge"]
    else:
        TX.mkdir(mode=0o700)
    log = dict(old=current(), new=candidate.name, files=[], udp=udp, udp_id=secrets.token_hex(16) if udp else None,
               installed=Path("/opt/onevpn/onevpn.py").is_file())
    if log["old"]:
        log["baseline"] = snapshot(DATA / log["old"])
    if revoke:
        if not content_only or web_only or early or files or udp or not log["old"]:
            raise RuntimeError("紧急停用只能独立更新现有设备身份。")
        # This transaction has no file publication or network/system changes.
        # Once armed, interruption must NEVER re-enable the revoked credentials.
        log["revocation"] = snapshot(candidate)
    if web_only:
        if not log["old"] or files or udp or fingerprint(candidate / "server.json") != log["baseline"].get("server.json"):
            raise RuntimeError("代理核心配置已变，不能只更新订阅。")
        log["web_only"] = True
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
        if source is None:
            if target.parent == Path("/opt/onevpn/bin") and re.fullmatch(r"(hysteria|xray)(\.sha256)?", target.name):
                owned = json.loads((DATA / "managed.json").read_bytes())["_programs"]
                if not before or owned.get(str(target)) != before:
                    raise ValueError("可选内核文件不在安装清单内或已被修改。")
            elif target.parent == Path("/opt/onevpn/assets") and re.fullmatch(r"[0-9a-f]{64}\.(css|js|webp|png)", target.name):
                if before and before[0] != target.stem:
                    raise ValueError("门户资源内容被修改，已停止。")
            else:
                raise ValueError("只允许移除已确认归属的旧门户资源和可选内核。")
        elif isinstance(source, Path):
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
    import performance
    log["boot"] = performance.boot_id()
    target_network = exposure.load(candidate)
    if content_only or web_only:
        if (early or not log["old"] or files or udp or exposure.load(LIVE) != target_network
                or listener_layout(LIVE) != listener_layout(candidate)):
            raise RuntimeError("监听或防火墙目标已变，不能只更新凭据或订阅，请先预览完整升级。")
        log["drift"] = exposure.drift(target_network)
        exposure.report_drift(log["drift"])
    else:
        if log["old"] and (LIVE / "state.json").is_file() and (candidate / "state.json").is_file():
            import profiles
            old_cfg = json.loads((LIVE / "state.json").read_bytes())["settings"]
            new_cfg = json.loads((candidate / "state.json").read_bytes())["settings"]
            if profiles.handoff(old_cfg, new_cfg):
                log["handoff"] = True
        network = [exposure.current_network(LIVE, target_network), target_network]
        if any(network):
            log["network"] = network
    if early:
        lines = exposure.ufw_state()
        for key, tag in challenge_rules.items():
            if network[1].get("ufw", {}).get(key) != tag or not exposure.owned(lines, key, tag):
                raise RuntimeError("证书验证规则与部署目标不一致。")
            network[0].get("ufw", {}).pop(key, None)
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
        if item["after"] is None:
            target.unlink()
        else:
            stage.replace(target)
        sync(target.parent)
    if log["files"]:
        ctl("daemon-reload")


def restored_check():
    """Child interpreter. Only an expired TLS chain gets a dedicated exit code."""
    sys.path.insert(0, "/opt/onevpn")
    import onevpn
    import services
    cfg, cred = onevpn.read_state()
    services.validate(LIVE)
    try:
        if hasattr(onevpn, "verify_endpoints"):
            if onevpn.verify_endpoints(cfg, cred, strict=False) is False:
                raise RuntimeError("恢复后无法核实进程加载的凭据，运行 sudo onevpn check 前请先核对 /proc 权限。")
        elif hasattr(services, "assert_loaded"):
            services.health(cfg, cred["token"], strict=False)
        else:
            services.health(cfg, cred["token"])
    except ssl.SSLCertVerificationError as exc:
        if exc.verify_code == 10:  # X509_V_ERR_CERT_HAS_EXPIRED
            return EXPIRED
        raise
    if cred.get("devices") and not hasattr(onevpn, "verify_endpoints"):
        onevpn.verify_devices(cfg, cred)
    if hasattr(services, "DOWNLOAD_SOCKET"):
        ctl("is-active", "--quiet", services.DOWNLOAD_SOCKET)
    return 0


def verify_chain(host, pem, expired=False):
    """Verify issuer, server purpose and identity offline. Live TLS always checks time."""
    import ipaddress
    try:
        ipaddress.ip_address(host)
    except ValueError:
        identity = "-verify_hostname"
    else:
        identity = "-verify_ip"
    with tempfile.TemporaryDirectory(dir=DATA) as folder:
        path = Path(folder) / "chain.pem"
        path.write_text(pem, encoding="ascii")
        args = ["openssl", "verify", "-purpose", "sslserver", identity, host, "-untrusted", str(path)]
        if expired:
            # Only classify a *leaf* expiry, never a bad name, issuer, or not-yet-valid leaf.
            end = subprocess.run(["openssl", "x509", "-in", str(path), "-noout", "-enddate"],
                                 capture_output=True, check=True, text=True, timeout=10)
            until = ssl.cert_time_to_seconds(end.stdout.strip().split("=", 1)[1])
            if until > time.time():
                raise RuntimeError("旧证书未确认过期，保留恢复记录。")
            args.extend(["-attime", str(until - 1)])
        result = subprocess.run([*args, str(path)], capture_output=True, timeout=10)
        if result.returncode:
            raise RuntimeError("TLS 证书未通过主机名、有效期或信任链校验，请检查证书完整链和服务器时间。")


def stage_certificate(candidate):
    """Use the *restored* renderer, credentials and issuer. Never reinstall under this lock."""
    sys.path.insert(0, "/opt/onevpn")
    import onevpn
    import profiles
    import services
    import certs
    import exposure
    cfg, cred = onevpn.read_state()
    pem = onevpn.live_pem()
    verify_chain(cfg["host"], pem["certificate"], expired=True)
    if hasattr(exposure, "drift"):
        exposure.report_drift(exposure.drift(exposure.load(LIVE)))
    else:
        exposure.verify()
    original = profiles.render(cfg, cred, pem["certificate"], pem["key"])
    other = {"state.json", "ufw.json", "hop.json"}
    if any(p.name not in other and p.name not in original for p in LIVE.iterdir()):
        raise RuntimeError("旧配置目录有未知文件，已停止恢复。")
    for name, text in original.items():
        if (LIVE / name).read_bytes() != text.encode("utf-8"):
            raise RuntimeError("恢复的配置与原身份不符，已停止自动修复。")
    cert, key = certs.obtain(cfg, services.BIN / "lego", DATA / "acme")
    verify_chain(cfg["host"], cert)
    updated = profiles.render(cfg, cred, cert, key)
    if updated.keys() != original.keys() or any(
            updated[n] != original[n] for n in original if n not in ("web.json", "server.json")):
        raise RuntimeError("证书修复会改变订阅，保留恢复记录。")
    for name in other:
        if (LIVE / name).exists():
            updated[name] = (LIVE / name).read_text(encoding="utf-8")
    for name, text in updated.items():
        atomic(candidate / name, text)
    services.validate(candidate)
    sync(candidate)


def helper(*args, timeout):
    # The guard may run from .transaction, the upgrade from /tmp. Import the old modules
    # only after restoring them. A stale process must never reuse its own module cache.
    frozen = TX / "deployment.py"
    return subprocess.run(["/usr/bin/python3", "-IB", str(frozen), *args], timeout=timeout)


def old_health():
    result = helper("--restored-check", timeout=150)
    if result.returncode == EXPIRED:
        return False
    result.check_returncode()
    for unit in UNITS:
        ctl("is-active", "--quiet", unit)
    return True


def repair_certificate(log):
    old = DATA / log["old"]
    before = snapshot(old)
    if before != log.get("baseline", before) or current() != log["old"]:
        raise RuntimeError("旧配置已被修改，不能自动修复证书。")
    candidate = Path(tempfile.mkdtemp(prefix="set-", dir=DATA))
    try:
        helper("--stage-certificate", str(candidate), timeout=330).check_returncode()
        if snapshot(old) != before or current() != log["old"]:
            raise RuntimeError("证书修复期间检测到外部修改。")
        sync(DATA)
        log.update(baseline=before, repair=candidate.name, repaired_files=snapshot(candidate))
        atomic(JOURNAL, json.dumps(log))
    except BaseException:
        if current() == log["old"] and not (JOURNAL.exists() and
                json.loads(JOURNAL.read_text()).get("repair") == candidate.name):
            shutil.rmtree(candidate, ignore_errors=True)
        raise
    switch_to(candidate)
    restart_managed(*UNITS)
    if not old_health():
        raise RuntimeError("替换后的证书仍然过期。")


def finish_revocation(log):
    """A durable, forward-only decision. Retry both loads after any interruption."""
    active = current()
    target = DATA / log["new"]
    if (active not in (log["old"], log["new"]) or not log["old"] or log["files"] or log["udp"]
            or "network" in log or not re.fullmatch(r"set-[a-z0-9_]{8}", log["new"])
            or snapshot(target) != log["revocation"]):
        raise RuntimeError("撤销目标与记录不符，请核对目录和文件归属。")
    if active != log["new"]:
        if snapshot(DATA / log["old"]) != log["baseline"]:
            raise RuntimeError("配置在撤销期间发生变化，请核对原配置。")
        switch_to(target)
    # Only release the boot interlock after current durably names the new set.
    # If interrupted after unlink, the next start can only load that set.
    marker = TX / "revoking"
    if marker.is_symlink() or (marker.exists() and marker.read_text() != log["new"]):
        raise RuntimeError("设备停用标记发生变化，请核对事务目录。")
    if marker.exists():
        marker.unlink()
        sync(TX)
    errors = []
    for unit in (UNITS[1], UNITS[0]):
        try:
            restart_managed(unit)
            ctl("is-active", "--quiet", unit)
        except (OSError, subprocess.SubprocessError, RuntimeError):
            errors.append(unit)
    if errors:
        raise RuntimeError("已写入停用决定，服务加载未确认 " + "、".join(errors))
    # Across a reboot the hop oneshot may have observed pending.json and
    # skipped its job. Restore it only after both services use the new set.
    if "boot" in log:
        try:
            restore_hop(log, reboot_only=True)
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
            raise RuntimeError("停用决定已写入，服务已重启。HY2 跳跃规则恢复未完成，请核对规则归属后重试。") from exc
    close()


def restore_hop(log, *, reboot_only=False):
    """Same boot restores observed state. Across boots the oneshot may have been skipped."""
    import exposure
    import performance
    if "boot" in log:
        old, now = log["boot"], performance.boot_id()
        if not old or not now:
            if exposure.load(LIVE).get("hop"):
                raise RuntimeError("无法确认本次启动，已保留 HY2 规则。")
            return
        if old == now and reboot_only:
            return
        if old == now and "hop" in log.get("drift", {}):
            issues = exposure.drift({"hop": exposure.load(LIVE).get("hop")})
            if issues.get("hop") != log["drift"]["hop"]:
                raise RuntimeError("HY2 规则与操作前现场不一致，请核对现有规则。")
            exposure.report_drift(issues)
            return
    exposure.reconcile_hop()


def rollback(repair_tls=False):
    log = json.loads(JOURNAL.read_text())
    if "revocation" in log:
        finish_revocation(log)
        print("已继续上次设备停用并重启服务。请使用 sudo onevpn check 确认运行凭据及 HTTPS。", file=sys.stderr)
        return True
    import exposure
    if "challenge" in log:
        exposure.allow_diff(log["challenge"], {})
        exposure.verify_restored({}, {"ufw": log["challenge"]})
        restore_hop(log)
        close()
        print("已撤销本次证书验证的临时放行。", file=sys.stderr)
        return
    active = current()
    if active not in (log["new"], log["old"]) and not (log.get("repair") and active == log["repair"]):
        raise RuntimeError("current 在部署期间被外部修改。")
    if "baseline" in log and snapshot(DATA / log["old"]) != log["baseline"]:
        raise RuntimeError("旧配置被外部修改，保留恢复记录。")
    repaired = bool(log.get("repair") and active == log["repair"])
    if repaired and snapshot(DATA / active) != log["repaired_files"]:
        raise RuntimeError("证书修复目录已被修改，保留恢复记录。")
    restart = log["old"] and log["installed"]
    if not restart and current() == log["new"]:
        ctl("disable", "--now", *UNITS)
    # Validate the entire restore set before replacing even one program.
    # Keep independent system settings recoverable despite unrelated failures.
    errors, progress = [], {}

    def attempt(stage, operation):
        try:
            if operation() is False:
                raise RuntimeError("归属冲突，已保留现场")
            progress[stage] = "ok"
            return True
        except (ValueError, RuntimeError, OSError, subprocess.SubprocessError) as exc:
            progress[stage] = type(exc).__name__
            errors.append((stage, exc))
            return False

    def restore_files():
        todo = []
        for item in reversed(log["files"]):
            target = Path(item["target"])
            now = fingerprint(target)
            if now == item["before"]:
                continue
            if now != item["after"]:
                raise RuntimeError(f"检测到外部修改，保留文件 {target}")
            backup = Path(item["staged"] + ".original") if item["before"] else None
            if backup and fingerprint(backup) != item["before"]:
                raise RuntimeError(f"备份不完整 {target}")
            todo.append((target, backup, item))
        for target, backup, item in todo:
            if fingerprint(target) != item["after"]:
                raise RuntimeError(f"恢复期间文件被修改，保留 {target}")
            if backup:
                backup.replace(target)
            else:
                target.unlink()
            sync(target.parent)

    files_ok = attempt("受管文件", restore_files)
    if log["udp"]:
        import performance
        attempt("UDP 参数", lambda: performance.undo(log["udp"], log.get("udp_id")))
    network = log.get("network")
    if network:
        import performance
        before, after = network
        if log["old"] and log.get("boot") and performance.boot_id() not in ("", log["boot"]):
            old_hop = exposure.load(DATA / log["old"]).get("hop")
            if old_hop:
                before = {**before, "hop": old_hop}
        attempt("网络规则", lambda: exposure.transition(after, before, restoring=True))
    switched = files_ok and (repaired or attempt("配置与身份", lambda: switch_to(DATA / log["old"] if log["old"] else None)))
    if switched:
        if network:
            attempt("网络核验", lambda: exposure.verify_restored(before, after))
        elif log.get("old") and (log.get("web_only") or "drift" in log):
            attempt("HY2 跳跃", lambda: restore_hop(log))

    def restore_services():
        nonlocal repaired
        ctl("daemon-reload")
        if not restart:
            return
        units = UNITS[:1] if log.get("web_only") and not repaired else UNITS
        if log.get("handoff"):
            ctl("stop", UNITS[1])
        if units == UNITS:
            ctl("enable", *UNITS)
        restart_managed(*units)
        if not old_health():
            if not repair_tls:
                raise RuntimeError("回滚目标证书已过期。修复验证端口或更新自备证书后运行 sudo onevpn renew。")
            if repaired:
                switch_to(DATA / log["old"])
            repair_certificate(log)
            repaired = True

    if switched:
        attempt("服务与运行凭据", restore_services)
    else:
        progress["服务与运行凭据"] = "skipped"
    if errors:
        # Keep the original undo data. Persist only stage results, not command
        # output, paths to credential files, tokens or exceptions.
        log["recovery"] = progress
        try:
            atomic(JOURNAL, json.dumps(log))
        except OSError:
            print("无法追加恢复进度，原始恢复记录仍需保留。", file=sys.stderr)
        done = "、".join(k for k, v in progress.items() if v == "ok") or "无"
        failed = "、".join(k for k, v in progress.items() if v != "ok")
        raise RuntimeError(f"已恢复或核验 {done}。待处理 {failed}。{errors[0][1]}") from errors[0][1]
    close()
    print("已恢复上一套程序及配置，旧版健康检查通过。" if restart else "已撤销本次部署。", file=sys.stderr)
    return TLS_REPAIRED if repaired else True


def recover(repair_tls=False):
    if JOURNAL.exists():
        try:
            return rollback(repair_tls=repair_tls) or True
        except Exception as exc:
            raise RuntimeError(f"联合回滚失败或停用未完成，保留 {TX}。请排除故障后运行 systemctl restart {GUARD.name} 并检查日志。{exc}") from exc
    return False


if __name__ == "__main__":
    if sys.argv[1:] == ["--restored-check"]:
        sys.exit(restored_check())
    if len(sys.argv) == 3 and sys.argv[1] == "--stage-certificate":
        stage_certificate(Path(sys.argv[2]))
        sys.exit(0)
    import fcntl
    with (DATA / "lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        recover()
