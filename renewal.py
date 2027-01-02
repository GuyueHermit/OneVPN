"""Summarize certificate checks independently from the activity of the timer."""
import contextlib
import json
import os
from pathlib import Path
import ssl
import subprocess
import sys
import time

import deployment

WARN_HOURS = 48
URGENT_HOURS = 24
DUE = 6 * 3600 + 30 * 60  # six hours + 15 min random delay + 15 min catch-up
SEVERE = 12 * 3600 + 30 * 60
CATCHUP = 15 * 60


def uptime():
    try:
        return float(Path("/proc/uptime").read_text().split()[0])
    except (OSError, ValueError, IndexError):
        return None


def timer_status(unit):
    try:
        text = subprocess.check_output(["systemctl", "show", unit, "-p",
                                        "UnitFileState,ActiveState,NextElapseUSecRealtime"],
                                       env={**os.environ, "LC_ALL": "C", "TZ": "UTC"}, text=True,
                                       stderr=subprocess.DEVNULL, timeout=5)
        info = dict(line.split("=", 1) for line in text.splitlines() if "=" in line)
        value = info["NextElapseUSecRealtime"]
        return dict(enabled=info["UnitFileState"] == "enabled", active=info["ActiveState"] == "active",
                    next=None if value in ("", "0", "n/a", "infinity") else value)
    except (OSError, ValueError, KeyError, subprocess.SubprocessError):
        return dict(enabled=None, active=None, next=None)


def start_time(data, cfg):
    try:
        value = json.loads((data / "renewal-start.json").read_text(encoding="utf-8"))
        if not isinstance(value, dict) or type(value.get("since")) is not int or value["since"] <= 0:
            raise ValueError("续期起点无效。")
        if value.get("host") == cfg["host"] and value.get("external") == bool(cfg.get("cert")):
            return value["since"]
    except FileNotFoundError:
        pass
    return None


def mark_start(data, cfg):
    """Anchor the first expected check without moving it on each install or device operation."""
    try:
        if start_time(data, cfg) is None:
            value = dict(since=int(time.time()), host=cfg["host"], external=bool(cfg.get("cert")))
            deployment.atomic(data / "renewal-start.json", json.dumps(value))
    except (OSError, ValueError):
        print("未能记录首次续期时间，请核对数据目录并执行 sudo onevpn renew。", file=sys.stderr)


def reset(data):
    """Drop inherited check records before a reinstall establishes a new baseline."""
    for name in ("renewal.json", "renewal-start.json"):
        try:
            (data / name).unlink()
        except FileNotFoundError:
            pass


def freshness(data, cfg, record):
    stamp = record.get("last") or start_time(data, cfg)
    if not stamp:
        return "unknown"
    now = time.time()
    if max(stamp, record.get("success", 0)) > now + 60:
        return "clock"
    if now - stamp <= DUE:
        return "fresh" if record else "first"
    up = uptime()
    if up is not None and 0 <= up <= CATCHUP and not record.get("failures"):
        return "catchup"
    return "severe" if now - stamp > SEVERE else "overdue"


def read(data, cfg):
    try:
        entry = json.loads((data / "renewal.json").read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {}
    if not isinstance(entry, dict) or entry.get("state") not in ("running", "failed", "ok") or not all(
            type(entry.get(k)) is int and 0 <= entry[k] <= 253402300799 for k in ("last", "success", "failures")):
        raise ValueError("续期记录格式错误。")
    if (not entry["last"] or entry["state"] == "ok" and (not entry["success"] or entry["failures"])
            or entry["state"] == "failed" and not entry["failures"]):
        raise ValueError("续期结果与时间或次数不一致。")
    if entry.get("host") != cfg["host"] or entry.get("external") != bool(cfg.get("cert")):
        return {}
    return entry


@contextlib.contextmanager
def track(data, read_state):
    """Called under the installer lock. Never persist output, certificate paths or credentials."""
    def save(state):
        try:
            cfg, _ = read_state()
            if not cfg:
                return
            try:
                prior = read(data, cfg)
            except ValueError:
                prior = {}
            now = int(time.time())
            missed = prior.get("failures", 0)
            if state == "failed" or (state == "running" and prior.get("state") == "running"):
                missed += 1
            entry = dict(host=cfg["host"], external=bool(cfg.get("cert")), state=state, last=now,
                         success=now if state == "ok" else prior.get("success", 0),
                         failures=0 if state == "ok" else missed)
            deployment.atomic(data / "renewal.json", json.dumps(entry))
            return True
        except (OSError, ValueError, RuntimeError, KeyError):
            print("无法更新续期记录，请检查数据目录及磁盘空间。", file=sys.stderr)
            return False

    save("running")
    try:
        yield
    except BaseException:
        save("failed")
        raise
    else:
        if save("ok") is False:
            raise RuntimeError("续期操作已结束，但记录未保存。请核对磁盘空间并重新运行 sudo onevpn renew。")


def service_result(unit):
    """A successful oneshot normally returns to inactive, or may have been unloaded."""
    try:
        proc = subprocess.run(["systemctl", "show", unit,
                               "-p", "LoadState,ActiveState,SubState,Result,ExecMainExitTimestampMonotonic"],
                              env={**os.environ, "LC_ALL": "C"}, capture_output=True, text=True, timeout=10)
        info = dict(line.split("=", 1) for line in proc.stdout.splitlines() if "=" in line)
        if proc.returncode or info.get("LoadState") != "loaded":
            return "unknown"
        if info.get("Result") == "start-limit-hit":
            return "limited"
        if info.get("SubState", "").startswith("auto-restart"):
            return "retrying"
        if info.get("ActiveState") in ("activating", "active"):
            return "running"
        if info.get("ActiveState") == "failed" or info.get("Result") != "success":
            return "failed"
        return "ok" if int(info.get("ExecMainExitTimestampMonotonic", "0")) else "unseen"
    except (OSError, ValueError, subprocess.SubprocessError):
        return "unknown"


def timestamp(value):
    if not value:
        return "暂无记录"
    try:
        return time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(value))
    except (OSError, ValueError, OverflowError):
        return "时间无效"


def report(data, cfg, expires, unit, *, timer=None):
    """Print status and return any failure that 'check' should report after testing live traffic."""
    left = ssl.cert_time_to_seconds(expires) - time.time()
    hours = left / 3600
    remaining = f"剩余 {hours:.1f} 小时" if left > 0 else "已过期"
    print(f"HTTPS 证书到期  {expires}  ·  {remaining}")
    if timer is not None:
        enabled = {True: "已启用", False: "未启用", None: "无法确认"}
        print("定时器  " + enabled[timer["enabled"]] + "  ·  下次计划  " + (timer["next"] or "无法确认"))
    result = service_result(unit)
    labels = {"unknown": "无法确认", "unseen": "暂无本次启动记录", "running": "正在执行",
              "retrying": "失败，等待重试", "failed": "失败", "limited": "启动次数达到上限", "ok": "成功"}
    print("定时续期服务  " + labels[result])
    try:
        record = read(data, cfg)
        age = freshness(data, cfg, record)
    except (OSError, ValueError):
        return "无法读取续期记录，请检查数据目录并重新执行 sudo onevpn renew。"
    failures = record.get("failures", 0)
    state = record.get("state")
    print("检查时效  " + {"fresh": "正常", "first": "等待首次检查", "unknown": "缺少时间基准", "overdue": "已逾期",
          "severe": "严重逾期", "catchup": "开机补跑宽限期内", "clock": "系统时钟可能回拨"}[age])
    if record:
        print("最近检查  " + timestamp(record["last"]) + "  ·  " +
              {"running": "已开始，尚未完成", "ok": "成功", "failed": "失败"}[state])
        print(f"最近成功  {timestamp(record['success'])}  ·  连续失败 {failures} 次")
    else:
        print("本版尚无续期检查记录，首次检查后显示最近成功时间和连续失败次数。")
    external = bool(cfg.get("cert"))
    if external:
        print("自备证书由外部工具续签，OneVPN 定时检查并加载文件。")
    interrupted = state == "running" and time.time() - record["last"] > 600
    failed = failures or state == "failed" or result in ("retrying", "failed", "unknown", "limited") or interrupted
    if failed or left <= 0:
        level = "严重" if hours <= URGENT_HOURS else "预警" if hours <= WARN_HOURS else "注意"
        if result == "limited":
            return (f"证书续期异常（{level}）。systemd 已限制启动频率，本次未执行检查。"
                    f"请先查看 journalctl -u {unit}。排除故障后可等待下次定时检查。"
                    f"若需立即检查，依次执行 sudo systemctl reset-failed {unit} 和 sudo systemctl start {unit}。")
        advice = "检查外部续签工具及自备证书路径" if external else (
            "检查签发机构及 TCP " + ("443" if cfg.get("challenge") == "tls" else "80") + " 验证端口")
        return (f"证书续期异常（{level}），请{advice}。查看 journalctl -u {unit}，"
                f"修复后可执行 sudo systemctl start {unit}。")
    if timer is not None and not (timer["enabled"] and timer["active"] and timer["next"]):
        return "续期定时器未启用、未运行或无法确认下次计划。请检查 systemctl status onevpn-renew.timer。"
    if age == "unknown":
        return "没有可核验的续期起点或近期记录，无法确认时效。请运行 sudo onevpn renew。"
    if age == "clock":
        return "续期记录晚于当前系统时钟，请核对时间同步，校时后执行 sudo onevpn renew。"
    if age == "severe":
        return "证书续期检查严重逾期，请核对定时器和系统时钟并执行 sudo onevpn renew。"
    if age == "overdue":
        print("检查已逾期，请查看 systemctl list-timers onevpn-renew.timer 并执行 sudo onevpn renew。")
    if hours <= WARN_HOURS:
        print("证书临近到期，请检查外部续签工具。" if external else "证书临近到期，请关注下次自动续期结果。")
    return ""
