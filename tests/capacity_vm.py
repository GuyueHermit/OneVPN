"""Exercise all device slots and real systemd credentials in a disposable onevpn.test guest."""
import copy
import fcntl
import os
from pathlib import Path
import subprocess as sp
import tempfile

from deployment_vm import app, check, require_lab, snapshot, svc
from subscription_paths import check_links
from upgrade_vm import install


def replace_devices(devices):
    with (svc.DATA / "lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        cfg, cred = app.read_state()
        cred["devices"] = devices
        app.p.credentials(cfg["host"], svc.BIN / "sing-box", nodes=app.p.protocols(cfg), existing=cred)
        pem = app.live_pem()
        app.activate(cfg, cred, app.p.render(cfg, cred, pem["certificate"], pem["key"]))


def reject_oversize():
    # The single subscription now fits even at 32 peers with a long hostname.
    # Add an oversized lab CA bundle to exercise the real web credential budget.
    # Use one TLS inbound to keep the core credential within its separate budget.
    host = ("a" * 60 + ".") * 3 + "b" * 51 + ".example"
    cfg, identities = app.read_state()
    previous = snapshot()
    def pids():
        return sp.check_output(["systemctl", "show", "-p", "MainPID", "--value", svc.CORE, svc.WEB])
    running = pids()
    with tempfile.TemporaryDirectory() as folder:
        root = Path(folder)
        hosts, cert, key, csr = (root / name for name in ("hosts", "leaf.crt", "leaf.key", "leaf.csr"))
        hosts.write_bytes(Path("/etc/hosts").read_bytes() + f"\n127.0.0.1 {host}\n".encode())
        sp.run(["openssl", "req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
                "-subj", "/CN=onevpn.test", "-addext", "subjectAltName=DNS:" + host, "-keyout", key,
                "-out", csr], check=True, capture_output=True, timeout=10)
        sp.run(["openssl", "x509", "-req", "-in", csr, "-days", "7", "-CA", "/root/ca.crt",
                "-CAkey", "/root/ca.key", "-copy_extensions", "copy", "-set_serial", "27002",
                "-out", cert], check=True, capture_output=True, timeout=10)
        baseline = {**cfg, "host": host}
        assert app.p.estimate(baseline, identities, app.live_pem())[0]["web.json"] < app.p.budget("web.json")
        ca = Path("/root/ca.crt").read_bytes()
        assert ca
        with cert.open("ab") as stream:
            stream.write(ca * (640 * 1024 // len(ca) + 1))
        cmd = ["unshare", "--mount", "--propagation", "private", "--", "bash", "-ec",
               'mount --bind "$1" /etc/hosts; shift; exec "$@"', "bash", hosts, "bash", "OneVPN.sh",
               "--no-bbr", "--cache", "/root/cache", "--only", "hy2", "--host", host, "--cert", cert, "--key", key]
        for flags in (["--plan"], []):
            result = sp.run([*cmd, *flags], capture_output=True, text=True, timeout=150, stdin=sp.DEVNULL)
            assert result.returncode and "web.json" in result.stderr and "凭据预算" in result.stderr
            assert identities["token"] not in result.stdout + result.stderr
            assert app.read_state() == (cfg, identities) and running == pids()
            check(previous)
    print("PASS oversize preview and actual deployment refused, original units, identities and HTTPS retained")


def main():
    require_lab()
    os.umask(0o077)
    check()
    cfg, cred = app.read_state()
    assert not (svc.LIVE / "ufw.json").exists() and not cfg.get("hy2_hop")
    original = cred.get("devices", {})
    devices = copy.deepcopy(original)
    taken = {d["slot"] for d in devices.values()}
    for i in range(3, 35):
        if i not in taken:
            devices[f"test-{i:02d}"] = app.p.new_device(i)
    try:
        install("--mode", "lite")
        replace_devices(devices)
        for mode in ("lite", "recommended", "full"):
            flags = ("--mode", mode)
            assert "还可添加约 0 台" in install("--plan", *flags)
            install(*flags)
            check()  # Includes every document and token, mobile negotiation and invalid-token denial.
            check_links()
            cfg2, cred2 = app.read_state()
            assert cred2["token"] == cred["token"]
            assert bool(cfg2.get("naive_port")) == (mode != "lite")
            assert len(cred2["devices"]) == 32
            assert all(cred2["devices"][k]["token"] == v["token"] for k, v in devices.items())
            sizes, room = app.p.estimate(cfg2, cred2, app.live_pem())
            assert not room
            assert sizes == {k: (svc.LIVE / k).stat().st_size for k in sizes}
            print("PASS", mode, "32 independent devices and primary", sizes, flush=True)
        reject_oversize()
        result = sp.run([svc.CLI, "device", "add", "extra"], capture_output=True)
        assert result.returncode and b"32" in result.stderr
    finally:
        replace_devices(original)
        install("--only", ",".join(app.p.protocols(cfg)))
        check()


if __name__ == "__main__":
    main()
