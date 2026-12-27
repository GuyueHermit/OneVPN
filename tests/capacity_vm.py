"""Exercise all device slots and real systemd credentials in a disposable onevpn.test guest."""
import copy
import fcntl
import os
import subprocess as sp

from deployment_vm import app, check, cli, require_lab, svc
from upgrade_vm import install


def replace_devices(devices):
    with (svc.DATA / "lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        cfg, cred = app.read_state()
        cred["devices"] = devices
        app.p.credentials(cfg["host"], svc.BIN / "sing-box", nodes=app.p.protocols(cfg), existing=cred)
        pem = app.live_pem()
        app.activate(cfg, cred, app.p.render(cfg, cred, pem["certificate"], pem["key"]))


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
            cfg2, cred2 = app.read_state()
            assert cred2["token"] == cred["token"]
            assert bool(cfg2.get("naive_port")) == (mode != "lite")
            assert len(cred2["devices"]) == 32
            assert all(cred2["devices"][k]["token"] == v["token"] for k, v in devices.items())
            sizes, room = app.p.estimate(cfg2, cred2, app.live_pem())
            assert not room
            assert sizes == {k: (svc.LIVE / k).stat().st_size for k in sizes}
            print("PASS", mode, "32 independent devices and primary", sizes, flush=True)
        result = sp.run([svc.CLI, "device", "add", "extra"], capture_output=True)
        assert result.returncode and b"32" in result.stderr
    finally:
        replace_devices(original)
        install("--only", ",".join(app.p.protocols(cfg)))
        check()


if __name__ == "__main__":
    main()
