"""Real UFW in a disposable lab. Invoke stages separately over fresh SSH transports."""
import json
import os
from pathlib import Path
import pty
import signal
import socket
import subprocess
import sys
import time

from firewall_vm import peer, reachable
from patch_vm import app, CACHE, CERT, run, safety, svc
import firewall as fw


def install(answer):
    master, slave = pty.openpty()
    try:
        os.write(master, answer + b"\n")
        result = subprocess.run(["bash", "OneVPN.sh", *CACHE, *CERT, "--mode", "recommended"],
                                stdin=slave, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=180)
        assert result.returncode == 0, result.returncode
        assert "开启 UFW 防火墙？[y/N]" in result.stdout.decode()
    finally:
        os.close(slave)
        os.close(master)


def control():
    assert not fw.pending() and not fw.exposure.ufw_enabled() and not fw.OWNED.exists()
    return fw.configured()


def start():
    baseline = control()
    lock = Path("/run/ufw.lock")
    snapshot = lambda: (control(), lock.stat().st_mtime_ns if lock.exists() else 0)
    before = snapshot()
    run("bash", "OneVPN.sh", *CACHE, *CERT, "--mode", "recommended", "--enable-ufw", "--plan")
    assert snapshot() == before
    install(b"")
    assert control() == baseline
    print("PASS preview and Enter leave UFW unchanged", flush=True)
    limited = ["allow", "from", "192.0.2.77", "to", "any", "port", "443", "proto", "tcp"]
    run("ufw", *limited)
    try:
        assert "旧规则" in run("onevpn", "firewall", "enable", ok=False)
        assert control() != baseline
    finally:
        run("ufw", "--force", "delete", *limited)
    assert control() == baseline
    run("nft", "add", "table", "inet", "onevpn_lab_filter")
    try:
        run("nft", "add", "chain", "inet", "onevpn_lab_filter", "input",
            "{ type filter hook input priority 20; policy accept; }")
        run("nft", "add", "rule", "inet", "onevpn_lab_filter", "input", "tcp", "dport", "65031", "drop")
        assert "nftables" in run("onevpn", "firewall", "enable", ok=False)
        assert control() == baseline
    finally:
        run("nft", "delete", "table", "inet", "onevpn_lab_filter")
    print("PASS source restriction and independent nftables policy preserved", flush=True)
    install(b"y")
    verify_trial()
    run("onevpn", "firewall", "rollback")
    assert control() == baseline
    print("PASS interactive activation and rollback", flush=True)


def verify_trial():
    assert fw.pending() and fw.exposure.ufw_enabled()
    record = fw.read_trial()
    assert set(record["ssh"]) == set(fw.ssh_info()[0])
    assert fw.remaining(record) > 0
    assert "另开 SSH" in run("onevpn", "firewall", "confirm", ok=False)
    assert "防火墙待确认" in run("onevpn", "uninstall", ok=False)
    assert "防火墙待确认" in run("onevpn", "install", *CACHE, "--plan", ok=False)
    assert "防火墙待确认" in run("onevpn", "kernel", "install", ok=False)
    result = subprocess.run(["onevpn", "doctor", "--json"], capture_output=True, timeout=30)
    assert result.returncode == 2  # expected warning until the second login
    diagnosis = json.loads(result.stdout)
    assert any(r["object"] == "ufw" and r["status"] == "warn" for r in diagnosis["checks"])
    assert not fw.OWNED.exists()
    print("PASS same SSH transport, unsafe upgrades and uninstall refused", flush=True)


def interrupt():
    baseline = control()
    script = """import os, signal
import firewall, onevpn
def stop(record):
    assert firewall.exposure.ufw_enabled()
    os.kill(os.getpid(), signal.SIGKILL)
# Inject at the exact enable/verify boundary instead of racing systemctl.
firewall.launch = firewall.apply
firewall.verify = stop
onevpn.main()
"""
    result = subprocess.run([sys.executable, "-B", "-c", script, "firewall", "enable"],
                            capture_output=True, timeout=120)
    assert result.returncode == -signal.SIGKILL, result.returncode
    expired(60)
    assert control() == baseline
    print("PASS SIGKILL during first activation recovered", flush=True)


def suspend():
    # Stop the interactive client as soon as the service starts mutating UFW.
    # The service and the timer must remain independent of terminal job control.
    baseline = control()
    with subprocess.Popen(["onevpn", "firewall", "enable"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT) as cli:
        try:
            deadline = time.monotonic() + 60
            while not fw.pending() or fw.read_trial()["phase"] != "granting":
                assert time.monotonic() < deadline and cli.poll() is None
                time.sleep(.02)
            cli.send_signal(signal.SIGSTOP)
            while fw.read_trial()["phase"] != "waiting":
                assert time.monotonic() < deadline and cli.poll() is None
                time.sleep(.05)
            assert fw.exposure.ufw_enabled() and fw.remaining(fw.read_trial()) > 0
            assert svc.active(fw.TIMER)
        finally:
            cli.send_signal(signal.SIGCONT)
            cli.communicate(timeout=60)
    assert cli.returncode == 0
    run("onevpn", "firewall", "rollback")
    assert control() == baseline
    print("PASS suspended terminal cannot block the supervised UFW worker", flush=True)


def timeout():
    """Pause exactly the isolated apply unit after UFW becomes active."""
    baseline = control()
    start = time.monotonic()
    with subprocess.Popen(["onevpn", "firewall", "enable"], stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT) as cli:
        while not fw.pending() or fw.read_trial()["phase"] != "granting":
            assert time.monotonic() - start < 40 and cli.poll() is None
            time.sleep(.01)
        pid = int(run("systemctl", "show", fw.APPLY, "--property=MainPID", "--value"))
        assert pid > 1
        fd = os.pidfd_open(pid)
        stopped = False
        try:
            cmd = (Path("/proc") / str(pid) / "cmdline").read_bytes().split(b"\x00")
            assert cmd[-3:-1] == [b"/opt/onevpn/firewall.py", b"apply"]
            while not fw.exposure.ufw_enabled():
                assert cli.poll() is None and time.monotonic() - start < 60
                time.sleep(.005)
            signal.pidfd_send_signal(fd, signal.SIGSTOP)
            stopped = True
            assert fw.read_trial()["phase"] == "activating"
            cli.communicate(timeout=155)
            assert cli.returncode != 0
        finally:
            if stopped:
                try:
                    signal.pidfd_send_signal(fd, signal.SIGCONT)
                except ProcessLookupError:
                    pass
            os.close(fd)
    assert run("systemctl", "show", fw.APPLY, "-p", "Result", "--value").strip() == "timeout"
    expired(45)
    assert control() == baseline
    print("PASS supervised activation timeout", round(time.monotonic() - start, 2))


def expired(seconds=335):
    end = time.monotonic() + seconds
    # The journal is unlinked before systemd finishes disabling the timer.
    while (fw.pending() or svc.active(fw.TIMER)) and time.monotonic() < end:
        time.sleep(1)
    control()
    assert not svc.active(fw.TIMER)
    run("onevpn", "check")
    print("PASS automatic rollback, services and subscription intact", flush=True)


def open_trial():
    control()
    run("onevpn", "firewall", "enable")
    verify_trial()


def confirm():
    record = fw.read_trial()
    run("onevpn", "firewall", "confirm")
    assert not fw.pending() and not svc.active(fw.TIMER)
    assert json.loads(fw.OWNED.read_text()) == fw.managed(record)
    assert not any(f"{p}/tcp" in fw.managed(record) for p in record["ssh"])
    run("onevpn", "check")
    print("PASS new SSH transport confirmed, SSH excluded from uninstall", flush=True)


def filter_live():
    assert fw.exposure.ufw_enabled() and not fw.pending()
    web = app.read_state()[0]["ports"]["web"]
    with peer(), socket.socket(socket.AF_INET6) as unrelated:
        unrelated.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
        unrelated.bind(("::", 0))
        unrelated.listen()
        blocked = unrelated.getsockname()[1]
        reachable(web)
        reachable(blocked, missing=(0, 1))
    print("PASS IPv4/IPv6 HTTPS open, unrelated listener blocked", flush=True)


def remove():
    assert not fw.pending() and fw.exposure.ufw_enabled() and fw.OWNED.is_file()
    ssh = fw.ssh_info()[0]
    registered = json.loads(fw.OWNED.read_text())
    assert registered
    run("onevpn", "uninstall")
    assert fw.exposure.ufw_enabled()
    saved = fw.exposure.ufw_state()
    for port in ssh:
        fw.exposure.require_loaded(saved, f"{port}/tcp")
    assert all(not fw.exposure.matches(saved, k) for k in registered)
    assert not any((svc.UNITS / n).exists() for n in fw.units())
    print("PASS UFW and SSH survive uninstall, owned OneVPN rules removed", flush=True)


if __name__ == "__main__":
    safety()
    os.umask(0o077)
    if not __debug__ or not Path("/root/.onevpn-lab").is_file() or os.getenv("GITHUB_ACTIONS"):
        sys.exit("Requires an isolated lab with assertions enabled")
    assert len(sys.argv) == 3 and fw.ssh_info()[2]
    actions = {"start": start, "interrupt": interrupt, "suspend": suspend, "open": open_trial,
               "confirm": confirm, "timeout": timeout,
               "filter": filter_live, "expired": expired, "remove": remove}
    actions[sys.argv[2]]()
