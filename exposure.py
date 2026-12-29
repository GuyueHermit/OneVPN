"""Least-privilege host rules. Only act on known, unmodified OneVPN objects."""
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess

LIVE = Path("/var/lib/onevpn/current")
NFT = "onevpn_hy2"


def parse_range(spec):
    m = re.fullmatch(r"([1-9][0-9]{3,4})-([1-9][0-9]{3,4})", spec)
    if m:
        a, b = map(int, m.groups())
        if 1024 <= a < b <= 65535 and b - a < 64:
            return [a, b]
    raise ValueError("请指定 2–64 个连续 UDP 端口，例如 --hy2-hop 23000-23007，范围 1024–65535。")


def load(folder):
    result = {}
    for name in ("ufw", "hop"):
        path = folder / (name + ".json")
        if path.is_symlink():
            raise RuntimeError("拒绝读取重定向的防火墙记录。")
        if path.exists():
            result[name] = json.loads(path.read_text())
    return result


def run(*args, text=None):
    return subprocess.run(args, input=text, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          text=True, check=True, timeout=45, env={**os.environ, "LC_ALL": "C"}).stdout


def nft_body(hop):
    lo, hi = parse_range("%d-%d" % tuple(hop["range"]))
    dst = int(hop["port"])
    tag = hop["tag"]
    if not re.fullmatch("OneVPN-[a-f0-9]{16}", tag) or not 1 <= dst <= 65535 or lo <= dst <= hi:
        raise ValueError("跳跃配置无效。")
    return f"""create table inet {NFT}
add chain inet {NFT} inbound {{ type nat hook prerouting priority -100; policy accept; }}
add rule inet {NFT} inbound fib daddr type local udp dport {lo}-{hi} redirect to :{dst} comment "{tag}"
"""


def nft_present():
    if not shutil.which("nft"):
        raise RuntimeError("跳跃需要 nftables。请先安装 nftables 并确认允许使用网络管理权限。")
    return "table inet " + NFT in run("nft", "list", "tables").splitlines()


def nft_owned(hop):
    if not hop:
        return False
    nft_body(hop)
    text = " ".join(run("nft", "-nn", "list", "table", "inet", NFT).split())
    rule = nft_body(hop).split(" inbound fib ", 1)[1].strip()
    expected = ('table inet ' + NFT + ' { chain inbound { type nat hook prerouting priority -100; '
                'policy accept; fib ' + rule + ' } }')
    return text.replace("priority dstnat;", "priority -100;").replace("fib daddr type 2 ", "fib daddr type local ") == expected


def redirect(old, new, preview=False):
    if not (old or new):
        return
    remove = ""
    if nft_present():
        if nft_owned(new):
            return
        if not nft_owned(old):
            raise RuntimeError("同名 nft 表不属于本次安装或已被修改，保留现状。")
        remove = f"delete table inet {NFT}\n"
    text = remove + (nft_body(new) if new else "")
    if text:
        run("nft", "-c", "-f", "-", text=text)
        if not preview:
            run("nft", "-f", "-", text=text)
            if new and not nft_owned(new):
                raise RuntimeError("无法确认跳跃规则。")


def ufw_state():
    if not shutil.which("ufw"):
        raise RuntimeError("未找到 UFW，无法确认放行规则。")
    if not run("ufw", "status").startswith("Status: active"):
        raise RuntimeError("UFW 未启用，无法确认放行规则。")
    return run("ufw", "show", "added").splitlines()


def matches(lines, key):
    # Respect existing allows, denials, scoped rules and numeric port ranges.
    port, proto = key.split("/")
    matched = []
    for line in lines:
        rule = line.partition(" comment ")[0]
        if re.search(r"\bproto (?:tcp|udp)\b", rule) and f"proto {proto}" not in rule:
            continue
        for span, net in re.findall(r"(?<![\d./:,])(\d+(?::\d+)?(?:,\d+(?::\d+)?)*)"
                                    r"(?:/(tcp|udp))?(?=\s|$)", rule):
            if net and net != proto:
                continue
            if any(int(r.split(":")[0]) <= int(port) <= int(r.split(":")[-1]) for r in span.split(",")):
                matched.append(line.strip())
                break
    return matched


def owned(lines, key, tag):
    return matches(lines, key) in ([f"ufw allow {key} comment '{tag}'"], [f"ufw allow {key} comment {tag}"])


def allow_diff(before, after, *, restoring=False):
    if before == after:
        return
    for key in sorted(set(before) | set(after)):
        if before.get(key) == after.get(key):
            continue
        lines = ufw_state()
        tag = after.get(key) or before[key]
        if not re.fullmatch("[0-9]{1,5}/(tcp|udp)", key) or not re.fullmatch("OneVPN-[0-9a-f]{16}", tag):
            raise RuntimeError("无法识别 UFW 归属记录。")
        args = ("allow", key, "comment", tag)
        if key in after:
            if owned(lines, key, tag):
                continue
            if matches(lines, key):
                if restoring:
                    print("回滚时保留外部修改的 UFW 规则，请自行核对", key)
                    continue
                raise RuntimeError("UFW 规则已变化，停止添加 " + key)
            run("ufw", *args)
            if not owned(ufw_state(), key, tag):
                raise RuntimeError("无法核验新增 UFW 规则 " + key)
        elif owned(lines, key, tag):
            run("ufw", "--force", "delete", *args)
            if owned(ufw_state(), key, tag):
                raise RuntimeError("UFW 规则清理失败 " + key)
        elif matches(lines, key):
            print("保留外部修改的 UFW 规则", key)


def current_network(folder, target):
    """Only roll back rules we actually found, never stale ownership records."""
    data = load(folder)
    if data.get("hop"):
        if not nft_present():
            del data["hop"]
        elif not nft_owned(data["hop"]):
            raise RuntimeError("同名 nft 表已修改，保留现状。")
    if data.get("ufw"):
        lines = ufw_state()
        for key, tag in data["ufw"].items():
            if target.get("ufw", {}).get(key) == tag and not owned(lines, key, tag):
                raise RuntimeError("预检后 UFW 规则已变化，请重新核对 " + key)
        data["ufw"] = {k: v for k, v in data["ufw"].items() if owned(lines, k, v)}
    return data


def inspect_ufw():
    """UFW's normal status command truncates /run/ufw.lock even for a query.

    Read configured comments with its dry-run formatter, and independently check
    that its IPv4 (and, if enabled, IPv6) user chains are actually loaded.
    """
    defaults = Path("/etc/default/ufw").read_text(encoding="utf-8")
    family = re.search(r'''(?im)^\s*IPV6\s*=\s*["']?(yes|no)["']?\s*(?:#.*)?$''', defaults)
    if not family:
        raise RuntimeError("无法确认 UFW 地址族。")
    checks = [("iptables-save", "ufw-user-")]
    if family[1].lower() == "yes":
        checks.append(("ip6tables-save", "ufw6-user-"))
    records = run("ufw", "--dry-run", "show", "added").splitlines()
    allowed = []
    for binary, prefix in checks:
        lines = run(binary).splitlines()
        if not all(any(s.startswith(":" + prefix + suffix + " ") for s in lines)
                   for suffix in ("input", "output", "forward")):
            raise RuntimeError("UFW 未加载。")
        ports = set()
        for line in lines:
            match = re.fullmatch(r"-A " + prefix + r"input -p (tcp|udp) -m \1 --dport (\d+) -j ACCEPT", line)
            if match:
                ports.add(f"{match[2]}/{match[1]}")
        allowed.append(ports)
    return records, set.intersection(*allowed)


def drift(data, *, readonly=False):
    """Observation only. Absence, conflict and lack of access have distinct meanings."""
    issues = {}
    if data.get("hop"):
        try:
            if not nft_present():
                issues["hop"] = "missing"
            elif not nft_owned(data["hop"]):
                issues["hop"] = "conflict"
        except (OSError, subprocess.SubprocessError, RuntimeError):
            issues["hop"] = "unknown"
    if data.get("ufw"):
        try:
            if readonly:
                lines, loaded = inspect_ufw()
            else:
                lines, loaded = ufw_state(), None
        except (OSError, subprocess.SubprocessError, RuntimeError):
            issues["ufw"] = "unknown"
        else:
            for key, tag in data["ufw"].items():
                if loaded is not None and key not in loaded:
                    issues["ufw:" + key] = "missing"
                elif not owned(lines, key, tag):
                    issues["ufw:" + key] = "conflict" if matches(lines, key) else "missing"
    return issues


def report_drift(issues):
    if any(k.startswith("ufw") for k in issues):
        print("已有 UFW 规则存在差异或无法核实。保留原规则，请核对 ufw status 和 ufw show added，"
              "确认缺失后可用 sudo onevpn install --plan --ufw 预览修复。")
    if "hop" in issues:
        print("HY2 跳跃规则缺失、冲突或无法核实。请检查 nft list table inet onevpn_hy2。")


def reconcile_hop():
    """The boot oneshot can be skipped while any deployment journal exists."""
    hop = load(LIVE).get("hop")
    if hop:
        redirect(None, hop)


def verify_restored(before, after):
    """Verify the actual pre-transaction rules, including removal of new grants."""
    if drift(before):
        raise RuntimeError("回滚前实际存在的 UFW 或 HY2 规则未能恢复，请核对归属后重试。")
    added = {k: tag for k, tag in after.get("ufw", {}).items() if before.get("ufw", {}).get(k) != tag}
    if added:
        lines = ufw_state()
        # Even an extra external rule on the same port must not hide our own grant.
        for key, tag in added.items():
            if any(owned([line], key, tag) for line in lines):
                raise RuntimeError("本次新增的 UFW 规则仍然存在，请核对 ufw show added 后重试。")
    if not before.get("hop") and after.get("hop") and nft_present():
        raise RuntimeError("回滚后仍有同名 nft 表，请核对跳跃规则。")
    report_drift(drift(load(LIVE)))


def plan(cfg, ports, add=False, preview=False, interactive=False):
    old = load(LIVE)
    result = {}
    if cfg.get("hy2_hop"):
        result["hop"] = {"port": cfg["ports"]["hy2"], "range": cfg["hy2_hop"],
                         "tag": (old.get("hop") or {}).get("tag") or "OneVPN-" + secrets.token_hex(8)}
    redirect(old.get("hop"), result.get("hop"), preview=True)
    rules = old.get("ufw", {})
    desired = {f"{port}/{net}" for net, port in ports}
    keep = {}
    if add or rules or (desired and shutil.which("ufw") and run("ufw", "status").startswith("Status: active")):
        lines = ufw_state()
        missing = []
        conflicts = []
        for key in sorted(desired):
            existing = matches(lines, key)
            if key in rules and owned(lines, key, rules[key]):
                keep[key] = rules[key]
            elif not existing:
                missing.append(key)
                if key in rules:
                    print("缺少受管 UFW 规则", key)
            elif key in rules:
                conflicts.append(key)
                print("保留外部修改的 UFW 规则", key)
            else:
                print("保留已有 UFW 规则，请自行核对", key)
                if any(re.search(r"\b(deny|reject|limit)\b", line.partition(" comment ")[0]) for line in existing):
                    conflicts.append(key)
        if conflicts:
            raise RuntimeError("UFW 规则冲突或归属变化，请先核对 ufw show added 和 ufw status："
                               + ", ".join(conflicts))
        if missing and not add:
            names = ", ".join(missing)
            if interactive and not preview:
                add = input(f"检测到 UFW，允许放行缺少的端口 {names}？[y/N] ").strip().lower() in ("y", "yes", "是")
            if not add:
                print("未自动放行", names, "。可指定 --ufw 恢复缺失规则。")
        if not add and set(missing).intersection(rules):
            raise RuntimeError("受管 UFW 规则缺失，确认后请用 --ufw 恢复。")
        if add:
            for key in missing:
                keep[key] = "OneVPN-" + secrets.token_hex(8)
        print("UFW 新增或恢复", ", ".join(missing) if add and missing else "无",
              "，停用时核对并删除", ", ".join(sorted(rules.keys() - keep.keys())) or "无")
    if keep:
        result["ufw"] = keep
    if preview:
        return {}
    return {name + ".json": json.dumps(value, sort_keys=True) for name, value in result.items()}


def challenge_rules(ports, documents):
    rules = json.loads(documents.get("ufw.json", "{}"))
    for (net, port), name in ports.items():
        key = f"{port}/{net}"
        if name == "acme" and key in rules:
            lines = ufw_state()
            if owned(lines, key, rules[key]):
                return {}
            if matches(lines, key) or load(LIVE).get("ufw", {}).get(key) == rules[key]:
                raise RuntimeError("证书验证端口的 UFW 规则已变化，请重新预检。")
            return {key: rules[key]}
    return {}


def transition(old, new, *, restoring=False):
    redirect(old.get("hop"), new.get("hop"))
    allow_diff(old.get("ufw", {}), new.get("ufw", {}), restoring=restoring)


def verify(*, inspect_live=False):
    data = load(LIVE)
    if data.get("hop") and not (nft_present() and nft_owned(data["hop"])):
        raise RuntimeError("HY2 跳跃规则缺失或已修改，请运行安装器核对。")
    if data.get("ufw"):
        if any(k.startswith("ufw") for k in drift({"ufw": data["ufw"]}, readonly=inspect_live)):
            raise RuntimeError("UFW 受管规则不匹配，请核对 ufw show added。")


if __name__ == "__main__":
    # The dedicated oneshot owns no listener and runs only on opted-in systems.
    redirect(None, load(LIVE).get("hop"))
