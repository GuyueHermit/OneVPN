"""Real PTY and noninteractive upgrade guard, only in deployment_vm's isolated guest."""
from pathlib import Path
import subprocess as sp
import time

from deployment_vm import app, check, cli, d, perf, require_lab, snapshot, svc


def fingerprint():
    pids = sp.check_output(["systemctl", "show", "-p", "MainPID", svc.CORE, svc.WEB])
    extra = [d.fingerprint(p) for p in (Path("/etc/ufw/user.rules"), Path("/etc/ufw/user6.rules"))]
    return snapshot(), app.read_state(), pids, extra, app.bbr.current()


def single(family, *flags, keys=None):
    # Temporary namespace isolates the address and routes from SSH and running services.
    setup = "ip link set lo up; ip link add test0 type dummy; ip link set test0 up; "
    if family == "ipv4":
        setup += "ip addr add 192.0.2.8/24 dev test0; ip -4 route add default dev test0; "
    if family == "ipv6":
        setup += "ip addr add 2001:db8::8/64 dev test0 nodad; ip -6 route add default dev test0; "
    target = "bash OneVPN.sh --cache /root/cache --no-bbr --ufw --udp-tuning " + " ".join(flags)
    if keys is not None:
        target = f"script -qec '{target}' /dev/null"
    result = sp.run(["unshare", "-n", "sh", "-ec", setup+"exec "+target],
                    input=keys or "", text=True, capture_output=True, timeout=30)
    msg = result.stdout+result.stderr
    assert bool(result.returncode) == ("--plan" not in flags)
    assert "本次不能继续" in msg and "保留原配置" in msg
    if keys is not None and family:
        assert "回车取消升级" in msg
    assert not d.TX.exists() and not list(svc.APP.glob(".incoming-*"))


def suite():
    require_lab()
    assert not perf.saved()
    initial, identities = app.read_state()
    for strict, other in (("ipv4", "ipv6"), ("ipv6", "ipv4")):
        if app.read_state()[0]["egress"] != strict:
            cli("egress", strict)
        before = fingerprint()
        single(other, "--plan")
        single(other, keys="\n\n")
        single(other, "--only", "hy2,ss", keys="1\n")
        single(other, "--only", "hy2,ss")
        single(other, "--egress", strict)
        single(None, "--plan")
        single(None, keys="\n")
        single(None, "--mode", "full")
        assert fingerprint() == before
        assert app.read_state()[1] == identities
        check()
        print("PASS", strict, "opposite and absent routes, PTY, custom, plan, unattended, unchanged state")
        time.sleep(3)
    if initial["egress"] != "ipv6":
        cli("egress", initial["egress"])


if __name__ == "__main__":
    suite()
