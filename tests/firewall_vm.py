"""Direction, live family drift and service port handoffs with two real network stacks."""
import contextlib
import json
import os
from pathlib import Path
import subprocess
import time

from patch_vm import app, CACHE, CERT, check, cli, enable, fw, rules, run, safety, svc

NS = "ov271-ufw"
WEB, CORE = 17443, 25410
ADDRESSES = ("10.97.28.1", "fd72:28::1")
TOOLS = (("iptables", "ufw-user-input"), ("ip6tables", "ufw6-user-input"))


@contextlib.contextmanager
def peer():
    run("ip", "netns", "add", NS)
    try:
        run("ip", "link", "add", "testin", "type", "veth", "peer", "name", "testout", "netns", NS)
        run("ip", "link", "set", "testin", "up")
        run("ip", "-n", NS, "link", "set", "testout", "up")
        run("ip", "-n", NS, "link", "set", "lo", "up")
        for side, dev, last in (([], "testin", "1"), (["-n", NS], "testout", "2")):
            run("ip", *side, "addr", "add", "10.97.28." + last + "/24", "dev", dev)
            run("ip", *side, "-6", "addr", "add", "fd72:28::" + last + "/64", "dev", dev, "nodad")
        yield
    finally:
        run("ip", "netns", "del", NS)


def reachable(port, missing=()):
    for i, ip in enumerate(ADDRESSES):
        address = "[" + ip + "]" if i else ip
        result = subprocess.run(["ip", "netns", "exec", NS, "curl", "-q", "-sS", "--noproxy", "*",
                                 "--resolve", f"onevpn.test:{port}:{address}", "--max-time", "2",
                                 "-o", "/dev/null", "-w", "%{http_code}", f"https://onevpn.test:{port}/"],
                                capture_output=True, timeout=5)
        if i in missing:
            assert result.returncode in (7, 28) and result.stdout == b"000", (i, result.returncode, result.stdout)
        else:
            assert result.returncode == 0 and result.stdout == b"404", (i, result.returncode, result.stdout)


def install(web, core, *args, ok=True):
    return run("bash", "OneVPN.sh", *CERT, *CACHE, "--ufw", "--only", "trojan",
               "--port", f"web={web}", "--port", f"trojan={core}", *args, ok=ok)


def state():
    return (Path("/run/ufw.lock").stat().st_mtime_ns, rules(),
            run("systemctl", "show", svc.CORE, svc.WEB, "-p", "MainPID"),
            {p.name: p.read_bytes() for p in svc.LIVE.glob("*") if p.is_file()})


def exercise_drift():
    key = f"{WEB}/tcp"
    before = state()
    install(WEB, CORE, "--plan")
    assert state() == before
    print("PASS plan preserved lock timestamp, rules, installed files and running PIDs", flush=True)
    for missing in ((0,), (1,), (0, 1)):
        before = state()
        for i in missing:
            tool, chain = TOOLS[i]
            run(tool, "-D", chain, "-p", "tcp", "--dport", str(WEB), "-j", "ACCEPT")
        try:
            reachable(WEB, missing)
            assert key in fw.load(svc.LIVE)["ufw"]
            for entry in (lambda: run("onevpn", "check", ok=False),
                          lambda: install(WEB, CORE, "--plan", ok=False), lambda: install(WEB, CORE, ok=False)):
                message = entry()
                assert all(("IPv4", "IPv6")[i] in message for i in missing)
            result = json.loads(run("onevpn", "doctor", "--json", ok=False))
            assert any(row["object"] == "ufw" and row["status"] == "fail" for row in result["checks"])
            assert before[1:] == state()[1:]
            cli("device", "add", "drift")
            cli("device", "remove", "drift")
            reachable(WEB, missing)
        finally:
            for i in missing:
                tool, chain = TOOLS[i]
                run(tool, "-A", chain, "-p", "tcp", "--dport", str(WEB), "-j", "ACCEPT")
        reachable(WEB)
        check()
        print("PASS persistent rule with missing active families", missing, flush=True)


def main():
    safety()
    os.umask(0o077)
    assert not svc.LIVE.exists()
    enable()
    run("ufw", "allow", "out", f"{WEB}/tcp")
    run("ufw", "deny", "out", f"{CORE}/tcp")
    run("ufw", "allow", "proto", "tcp", "from", "192.0.2.55", "port", str(WEB), "to", "any", "port", "5000")
    run("ufw", "route", "allow", f"{WEB}/tcp")
    run("ufw", "allow", "17450:17460/tcp")
    deny = ("deny", "in", "proto", "tcp", "from", "10.97.28.2", "to", "any", "port", str(WEB))
    run("ufw", *deny)
    assert "冲突" in install(WEB, CORE, "--plan", ok=False)
    run("ufw", "--force", "delete", *deny)
    external = rules()
    assert fw.matches(external, "5000/tcp") and fw.matches(external, "17454/tcp")
    assert not fw.matches(external, f"{WEB}/tcp") and not fw.matches(external, f"{CORE}/tcp")
    with peer():
        install(WEB, CORE)
        check()
        reachable(WEB)
        exercise_drift()
        for web, core in ((CORE, WEB), (WEB, 25411), (17444, WEB), (WEB, CORE)):
            assert "交接端口" in install(web, core, "--plan")
            begin = time.monotonic()
            install(web, core)
            elapsed = time.monotonic() - begin
            check()
            reachable(web)
            for name in (svc.WEB, svc.CORE):
                assert run("systemctl", "show", name, "-p", "NRestarts", "--value").strip() == "0"
            print("PASS port handoff", web, core, round(elapsed, 3), "s, no systemd retry", flush=True)
        run("ufw", "allow", "in", "on", "testin", "proto", "tcp", "from", "10.97.28.2",
            "to", "any", "port", str(WEB), "comment", "lab-scoped")
        scoped = [r for r in rules() if "lab-scoped" in r]
        assert len(scoped) == 1
        message = run("onevpn", "uninstall")
        assert "重装" in message
        assert rules() == sorted([*external, *scoped]) and "lab-ssh" in str(rules())
        print("PASS unique managed grants removed, external scoped and SSH rules retained")


if __name__ == "__main__":
    main()
