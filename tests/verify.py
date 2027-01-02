"""Local/CI gate. Print case IDs and counts only, never child output or credentials."""
import argparse
import collections
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time

import launcher

ROOT = Path(__file__).resolve().parents[1]
PY = (sys.executable, "-B")
BROWSERS = ("chromium", "firefox", "webkit")
VM_CASES = ("deployment", "network", "recovery", "patch", "naive", "upgrade", "capacity",
            "portal", "egress", "udp", "changes", "removal", "doctor", "migration", "downgrade", "identity", "ports", "soak",
            "transports", "revocation", "health", "firewall", "udp_routing", "integrity", "kernel", "measurement",
            "endurance", "priority", "application", "retry", "openvpn", "rule_host", "firewall_activation", "ipv6", "bootstrap")
STATUSES = ("passed", "failed", "blocked", "skipped", "not_run")


def cases(args):
    if args.group == "fast":
        for script in ("install.sh", "bootstrap.sh", "OneVPN.sh"):
            yield script, (launcher.shell(), "-n", script), 15, ("bash",)
        yield "bundle", (*PY, "tests/verify.py", "bundle"), 90, ("bash", "yaml")
        yield "offline", (*PY, "-m", "unittest", "discover", "-s", "tests", "-v"), 600, ("yaml", "openssl")
    elif args.group == "browser":
        for script in ("portal_browser", "portal_transfer", "portal_cache"):
            for browser in BROWSERS:
                deps = ("playwright", browser)
                if script == "portal_cache":
                    deps += ("CADDY", "openssl", "yaml")
                yield f"{script}.{browser}", (*PY, f"tests/{script}.py", browser), 420, deps
    elif args.group == "engine":
        for client in ("MIHOMO", "CONCORD"):
            flags = ["--concord"] if client == "CONCORD" else []
            for name, extra in (("smoke", ["--ip", "--recommended", "--naive", "--split-naive", "--wildcard"]),
                                ("device", ["--recommended", "--naive", "--device"]),
                                ("selection", []), ("failover", ["--quick"]),
                                ("routing", ["--snapshot", os.environ.get("RULES", "")]),
                                ("rule_mirror", ["--snapshot", os.environ.get("RULES", "")]),
                                ("cold_rules", ["--snapshot", os.environ.get("RULES", "")])):
                requires = ("yaml", "openssl", "SB", "CADDY", client)
                if name in ("routing", "cold_rules", "rule_mirror"):
                    requires += ("RULES",)
                if name in ("smoke", "cold_rules", "rule_mirror"):
                    requires += ("loopback",)
                script = "smoke" if name == "device" else name
                yield f"{name}.{client}", (*PY, f"tests/{script}.py", *flags, *extra), 420, requires
        yield "dns_failover", (*PY, "tests/dns_failover.py"), 300, ("yaml", "openssl", "SB", "MIHOMO", "loopback")
    elif args.group in ("vm", "long"):
        authorized = args.disposable_qemu or "--disposable-qemu" in args.operation
        if not (authorized and sys.platform == "linux" and not os.environ.get("GITHUB_ACTIONS")
                and os.geteuid() == 0
                and "QEMU" in Path("/sys/class/dmi/id/sys_vendor").read_text()
                and os.uname().nodename == "onevpn-lab" and Path("/root/lab.crt").is_file()):
            raise ValueError("专用 QEMU 客机及 --disposable-qemu 是必要条件")
        operation = ("--disposable-qemu", *(flag for flag in args.operation if flag != "--disposable-qemu"))
        if args.group == "long":
            yield "experiment", (*PY, "tests/experiment.py", "run", *operation), None, (
                "MIHOMO", "CONCORD", "SB", "CADDY", "yaml", "openssl", "tc", "ip", "unshare")
            return
        if not args.case:
            raise ValueError("不同虚拟机用例需要分别准备，请用 --case 指定")
        timeout = None if args.case in ("soak", "endurance") else 3600
        needs = ("yaml",)
        if args.case == "udp_routing":
            needs += ("SB", "MIHOMO", "CONCORD", "openssl", "ip", "unshare")
        if args.case == "transports":
            needs += (("ip", "wg", "wg-quick", "openvpn") if set(operation).intersection(("native", "native-ufw"))
                      else ("SB", "CADDY", "MIHOMO", "CONCORD", "RULES", "openssl", "ip", "unshare"))
        prefix = ()
        if args.case == "bootstrap":
            prefix = ("unshare", "--net", "--mount", "--propagation", "private", "--",
                      "/bin/sh", "-ec", 'ip link set lo up; exec "$@"', "onevpn-test")
            needs += ("SB", "CONCORD" if "--concord" in operation else "MIHOMO",
                      "openssl", "ip", "ss", "unshare", "nsenter", "mount", "findmnt")
        if args.case == "application":
            prefix = ("unshare", "--net", "--")
            needs += ("SB", "MIHOMO", "CONCORD", "CADDY", "openssl", "ip", "tc", "unshare", "wsproto", "h11")
        if args.case == "firewall_activation":
            needs += ("systemctl", "ss", "ip", "nft", "openssl", "ufw", "curl")
        if args.case == "priority":
            needs += ("openssl", "systemctl")
        yield args.case, (*prefix, *PY, f"tests/{args.case}_vm.py", *operation), timeout, needs
    elif args.group == "upstream":
        yield "upstream", (*PY, "tests/upstream.py", *args.operation), 7200, ()


def missing(req):
    if req == "bash":
        return not launcher.shell()
    if req == "loopback":
        import socket
        return sys.platform != "linux" or {n for _, n in socket.if_nameindex()} != {"lo"}
    if req in ("playwright", "yaml", "wsproto", "h11"):
        return importlib.util.find_spec(req) is None
    if req in BROWSERS:
        from playwright.sync_api import sync_playwright
        with sync_playwright() as pw:
            return not Path(getattr(pw, req).executable_path).is_file()
    if req == "RULES":
        base = Path(os.environ.get(req, ""))
        return any(not (base / name).is_file() or hashlib.sha256((base / name).read_bytes()).hexdigest() != digest
                   for digest, name in (line.split() for line in (ROOT / "tests/rules.sha256").read_text().splitlines()))
    return not shutil.which(os.environ.get(req, "") if req.isupper() else req)


def distribution():
    with tempfile.TemporaryDirectory() as folder:
        copy = Path(folder) / "OneVPN.sh"
        subprocess.run([*PY, "build.py", copy], check=True)
        if copy.read_bytes() != (ROOT / "OneVPN.sh").read_bytes():
            raise ValueError("bundle mismatch")
        def get(*cmd):
            return subprocess.check_output(cmd, timeout=20).strip()
        version = get(*PY, "onevpn.py", "--version")
        installed = subprocess.check_output([launcher.shell(), "install.sh", "--version"], timeout=20,
                                            env=launcher.environment(Path(folder))).strip()
        if not version or installed != version:
            raise ValueError("version mismatch")
        subprocess.run([*PY, "tests/launcher.py"], check=True, timeout=30)
        # A developer can still use fast on a dirty tree or a source ZIP.
        # The CI checkout must additionally reproduce all four committed assets.
        if os.environ.get("GITHUB_ACTIONS"):
            for trial in ("a", "b"):
                subprocess.run([*PY, "tools/distribution.py", "--output", Path(folder, trial)],
                               check=True, timeout=30)
            for name in ("install.sh", "OneVPN.sh", "OneVPN.zip", "SHA256SUMS"):
                if Path(folder, "a", name).read_bytes() != Path(folder, "b", name).read_bytes():
                    raise ValueError("release artifact mismatch")


def parse_args(argv):
    ap = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    ap.add_argument("group", choices=("fast", "browser", "engine", "vm", "long", "bundle", "upstream"))
    ap.add_argument("--json", type=Path, help="write redacted gate summary")
    ap.add_argument("--disposable-qemu", action="store_true")
    ap.add_argument("--case", choices=VM_CASES)
    # argparse can consume the separator along with the group positional.
    # Split first so the child always receives its own arguments unchanged.
    boundary = argv.index("--") if "--" in argv else len(argv)
    args, rest = ap.parse_known_args(argv[:boundary])
    if rest or (boundary < len(argv) and args.group not in ("vm", "long", "upstream")):
        ap.error("pass test arguments after -- for vm, long or upstream")
    args.operation = argv[boundary + 1:]
    return args


def main():
    args = parse_args(sys.argv[1:])
    os.chdir(ROOT)
    os.environ.update(PYTHONPATH=str(ROOT), PYTHONDONTWRITEBYTECODE="1", PYTHONUTF8="1")
    os.environ.pop("PYTHONOPTIMIZE", None)  # Integration scripts rely on assertions.
    if args.group == "bundle":
        distribution()
        return 0
    report = {"schema": 1, "group": args.group, "cases": []}
    try:
        plan = list(cases(args))
    except (ValueError, OSError) as exc:
        plan = []
        report["cases"].append(dict(id=args.case or args.group, status="blocked",
                                   reason=type(exc).__name__ + " - check prerequisites in TESTING.md"))
        print(json.dumps(report["cases"][0]), flush=True)
    for name, cmd, seconds, deps in plan:
        start = time.monotonic()
        item = {"id": name, "status": "not_run"}
        report["cases"].append(item)
        try:
            if os.name == "nt" and name == "bundle":
                item["environment"] = "Git Bash with Python interpreter mapping for --version"
            absent = next((dep for dep in deps if missing(dep)), None)
            if absent:
                item.update(status="blocked", reason=absent)
            else:
                proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=seconds)
                item.update(status="passed" if not proc.returncode else "failed", code=proc.returncode)
                if args.group in ("vm", "long", "upstream") and proc.returncode == 2:
                    item.update(status="blocked", reason="check prerequisites, arguments and selection")
                if name == "offline":
                    output = proc.stdout.decode("utf-8", "replace")
                    count = re.search(r"^Ran (\d+) tests?", output, re.M)
                    ids = re.findall(r"^(?:FAIL|ERROR): (\w+) \([\w.]+\)", output, re.M)
                    skipped = re.search(r"\bskipped=(\d+)", output)
                    n, skip = int(count[1]) if count else 0, int(skipped[1]) if skipped else 0
                    item.update(tests=n, skipped=skip, failures=ids)
                    if not n or skip and sys.platform == "linux":
                        item.update(status="failed", reason="empty suite or unexpected Linux skips")
        except subprocess.TimeoutExpired:
            item.update(status="failed", reason="timeout")
        except (OSError, ImportError, subprocess.SubprocessError, RuntimeError) as exc:
            item.update(status="blocked", reason=type(exc).__name__)
        item["seconds"] = round(time.monotonic() - start, 2)
        print(json.dumps(item, ensure_ascii=False), flush=True)
    count = collections.Counter(item["status"] for item in report["cases"])
    report["summary"] = {k: count[k] for k in STATUSES}
    print(json.dumps(report["summary"]))
    if args.json:
        args.json.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return 1 if count["failed"] else 2 if count["passed"] != len(plan) or not plan else 0


if __name__ == "__main__":
    sys.exit(main())
