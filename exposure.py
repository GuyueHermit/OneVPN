"""Least-privilege host rules. Only act on known, unmodified OneVPN objects."""
import configparser
import json
import shlex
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


class UfwSnapshot(list):
    """Persistent rules with distinct, observed unrestricted accepts per family."""
    def __init__(self, records, families):
        super().__init__(records)
        self.families = families

    def absent(self, key):
        return [family for family, ports in self.families.items() if key not in ports]


def ufw_enabled():
    if not shutil.which("ufw"):
        return False
    try:
        lines = Path("/etc/ufw/ufw.conf").read_text(encoding="utf-8")
    except OSError as exc:
        raise RuntimeError("无法读取 UFW 启用状态，请核对权限。") from exc
    state = re.search(r"(?im)^\s*ENABLED\s*=\s*[\"']?(yes|no)[\"']?\s*(?:#.*)?$", lines)
    if not state:
        raise RuntimeError("无法确认 UFW 启用状态。")
    return state[1].lower() == "yes"


def ufw_state():
    if not ufw_enabled():
        raise RuntimeError("UFW 未启用，无法确认放行规则。")
    records, loaded = inspect_ufw()
    return records if isinstance(records, UfwSnapshot) else UfwSnapshot(records, {"运行中": loaded})


def port_in(spec, key):
    port, proto = key.split("/")
    numbers, sep, net = spec.partition("/")
    if sep and net != proto:
        return False
    if not re.fullmatch(r"\d+(?::\d+)?(?:,\d+(?::\d+)?)*", numbers):
        return None
    return any(int(item.split(":")[0]) <= int(port) <= int(item.split(":")[-1]) for item in numbers.split(","))


def application(name, key):
    # Only read local UFW profile metadata. An unknown service must not be
    # mistaken for permission to create a new, unrestricted grant.
    profiles = configparser.ConfigParser(interpolation=None, strict=False)
    try:
        profiles.read(Path("/etc/ufw/applications.d").glob("*"), encoding="utf-8")
        if profiles.has_option(name, "ports"):
            return any(port_in(part.strip(), key) is not False for part in profiles.get(name, "ports").split("|"))
    except (configparser.Error, OSError, UnicodeError):
        pass
    return True


def applies(line, key):
    if not line.strip().startswith("ufw "):
        return False
    try:
        words = shlex.split(line)[1:]
    except ValueError:
        return True
    if "comment" in words:
        words = words[:words.index("comment")]
    if not words or words[0] == "route" or words[1:2] == ["out"]:
        return False
    if words[0] not in ("allow", "deny", "reject", "limit"):
        return True
    if "proto" in words:
        pos = words.index("proto")
        if words[pos+1:pos+2] not in ([key.split("/")[1]], ["any"]):
            return False
        del words[pos:pos+2]
    if "to" in words:
        # A source port is never a destination. A rule with no destination
        # port may apply to *all* ports for a limited source or interface.
        target = words[words.index("to")+1:]
        if "port" in target and target.index("port")+1 < len(target):
            return port_in(target[target.index("port")+1], key) is not False
        if "app" in target and target.index("app")+1 < len(target):
            return application(target[target.index("app")+1], key)
        return True
    if "from" in words:
        return True
    item = words[-1]
    match = port_in(item, key)
    return application(item, key) if match is None else match


def matches(lines, key):
    return [line.strip() for line in lines if applies(line, key)]


def owned(lines, key, tag):
    # UFW deletes by rule shape. A scoped, outbound or forwarded rule on
    # this number is not the same rule. Duplicate unscoped rules are ambiguous.
    same = [s.strip() for s in lines if s.strip().partition(" comment ")[0] == f"ufw allow {key}"]
    return len(same) == 1 and same[0] in (f"ufw allow {key} comment '{tag}'", f"ufw allow {key} comment {tag}")


def require_loaded(lines, key):
    if isinstance(lines, UfwSnapshot) and (missing := lines.absent(key)):
        raise RuntimeError(f"UFW 配置中有 {key}，但 {'、'.join(missing)} 未加载这条入站规则。"
                           "请先核对实际防火墙规则和 SSH 放行，手动修复后重试。未重置 UFW。")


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
                require_loaded(lines, key)
                continue
            if matches(lines, key):
                if restoring:
                    print("回滚时保留外部修改的 UFW 规则，请自行核对", key)
                    continue
                raise RuntimeError("UFW 规则已变化，停止添加 " + key)
            run("ufw", *args)
            applied = ufw_state()
            if not owned(applied, key, tag):
                raise RuntimeError("无法核验新增 UFW 规则 " + key)
            require_loaded(applied, key)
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
            if target.get("ufw", {}).get(key) == tag:
                if not owned(lines, key, tag):
                    raise RuntimeError("预检后 UFW 规则已变化，请重新核对 " + key)
                require_loaded(lines, key)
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
    allowed = {}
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
        allowed["IPv4" if binary == "iptables-save" else "IPv6"] = ports
    return UfwSnapshot(records, allowed), set.intersection(*allowed.values())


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
                if not owned(lines, key, tag):
                    issues["ufw:" + key] = "conflict" if matches(lines, key) else "missing"
                elif isinstance(lines, UfwSnapshot) and lines.absent(key):
                    issues["ufw:" + key] = "unloaded-" + "+".join(lines.absent(key))
                elif loaded is not None and key not in loaded:
                    issues["ufw:" + key] = "unloaded"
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
    if add or rules or desired and ufw_enabled():
        lines = ufw_state()
        missing = []
        conflicts = []
        for key in sorted(desired):
            existing = matches(lines, key)
            if any(re.match(r"ufw (deny|reject|limit)\b", item) for item in existing):
                conflicts.append(key)
            elif key in rules and owned(lines, key, rules[key]):
                require_loaded(lines, key)
                keep[key] = rules[key]
            elif not existing:
                missing.append(key)
                if key in rules:
                    print("缺少受管 UFW 规则", key)
            elif key in rules:
                conflicts.append(key)
                print("保留外部修改的 UFW 规则", key)
            else:
                broad = any(s.partition(" comment ")[0] in ("ufw allow " + key, "ufw allow " + key.split("/")[0])
                            for s in existing)
                if broad:
                    require_loaded(lines, key)
                    print("保留已有 UFW 规则，请自行核对", key)
                else:
                    print("UFW 涉及限定来源、接口、地址族、端口范围或未知应用，未扩大放行。请核对入站范围", key)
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
    try:
        redirect(old.get("hop"), new.get("hop"))
    except (RuntimeError, ValueError, OSError, subprocess.SubprocessError):
        if restoring:
            # A foreign nft table must never block withdrawal of unrelated grants.
            allow_diff(old.get("ufw", {}), new.get("ufw", {}), restoring=True)
        raise
    allow_diff(old.get("ufw", {}), new.get("ufw", {}), restoring=restoring)


def verify(*, inspect_live=False):
    data = load(LIVE)
    if data.get("hop") and not (nft_present() and nft_owned(data["hop"])):
        raise RuntimeError("HY2 跳跃规则缺失或已修改，请运行安装器核对。")
    if data.get("ufw"):
        issues = drift({"ufw": data["ufw"]}, readonly=inspect_live)
        if issues:
            detail = "、".join(k + " " + v for k, v in issues.items())
            raise RuntimeError("UFW 受管规则不匹配，请核对持久配置和已加载的入站规则。" + detail)


if __name__ == "__main__":
    # The dedicated oneshot owns no listener and runs only on opted-in systems.
    redirect(None, load(LIVE).get("hop"))
