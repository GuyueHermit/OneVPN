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
    # Protect unannotated and pre-existing rules, including generic allows.
    port, proto = key.split("/")
    return [line.strip() for line in lines if re.search(
        rf"(?<![\d.]){port}(?:/{proto})?(?![\d/])", line.partition(" comment ")[0])]


def owned(lines, key, tag):
    return matches(lines, key) in ([f"ufw allow {key} comment '{tag}'"], [f"ufw allow {key} comment {tag}"])


def allow_diff(before, after):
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


def plan(cfg, ports, add=False, preview=False):
    old = load(LIVE)
    result = {}
    if cfg.get("hy2_hop"):
        result["hop"] = {"port": cfg["ports"]["hy2"], "range": cfg["hy2_hop"],
                         "tag": (old.get("hop") or {}).get("tag") or "OneVPN-" + secrets.token_hex(8)}
    redirect(old.get("hop"), result.get("hop"), preview=True)
    rules = old.get("ufw", {})
    desired = {f"{port}/{net}" for net, port in ports}
    keep = {k: v for k, v in rules.items() if k in desired}
    if add or rules != keep:
        lines = ufw_state()
        if add:
            for key in sorted(desired - keep.keys()):
                if matches(lines, key):
                    print("保留已有 UFW 规则，请自行核对", key)
                else:
                    keep[key] = "OneVPN-" + secrets.token_hex(8)
        print("UFW 新增", ", ".join(sorted(keep.keys() - rules.keys())) or "无",
              "，停用时核对并删除", ", ".join(sorted(rules.keys() - keep.keys())) or "无")
    if keep:
        result["ufw"] = keep
    if preview:
        return {}
    return {name + ".json": json.dumps(value, sort_keys=True) for name, value in result.items()}


def transition(old, new):
    redirect(old.get("hop"), new.get("hop"))
    allow_diff(old.get("ufw", {}), new.get("ufw", {}))


def verify():
    data = load(LIVE)
    if data.get("hop") and not (nft_present() and nft_owned(data["hop"])):
        raise RuntimeError("HY2 跳跃规则缺失或已修改，请运行安装器核对。")
    if data.get("ufw"):
        lines = ufw_state()
        if any(not owned(lines, k, v) for k, v in data["ufw"].items()):
            raise RuntimeError("UFW 受管规则不匹配，请核对 ufw show added。")


if __name__ == "__main__":
    # The dedicated oneshot owns no listener and runs only on opted-in systems.
    redirect(None, load(LIVE).get("hop"))
