"""Expired HTTPS and interrupted revocation. Disposable guest, two independent WireGuard peers."""
import fcntl
import os
from pathlib import Path
import signal
import subprocess as sp
import sys
import tempfile
import time

from deployment_vm import app, check, cli, d, require_lab, svc
from identity_vm import profiles, verify
from network_vm import fetch
from recovery_vm import expired


def wireguard(nodes):
    return next(n for n in nodes if n["type"] == "wireguard")


def wait_for_commit():
    for _ in range(120):
        if not d.JOURNAL.exists():
            return
        time.sleep(.5)
    raise RuntimeError("forward recovery did not finish")


def expire(path, cfg, cred):
    # Replace only this lab's leaf. The expired identity still chains to its
    # original trusted root. Do not disable verification on either side.
    expired(path)
    data = path.read_text()
    d.verify_chain(cfg["host"], data, expired=True)
    with (d.DATA / "lock").open("rb") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        pem = app.live_pem()
        for name, body in app.p.render(cfg, cred, data, pem["key"]).items():
            d.atomic(d.LIVE / name, body)
        svc.validate(d.LIVE)
        svc.ctl("restart", svc.CORE, svc.WEB)


def interrupted():
    # An already armed decision is durable. Kill before/after switching to
    # exercise the independent systemd recovery helper.
    def stop(log):
        assert "revocation" in log and d.JOURNAL.is_file()
        if "--after" in sys.argv:
            d.switch_to(d.DATA / log["new"])
        os.kill(os.getpid(), signal.SIGKILL)
    d.finish_revocation = stop
    sys.argv = ["onevpn", "device", "remove", "withdrawn"]
    app.main()
    raise AssertionError("revocation was not interrupted")


def main():
    require_lab()
    os.umask(0o077)
    cfg, original = app.read_state()
    assert "wg" in cfg["nodes"] and cfg["cert"] == "/root/lab.crt"
    assert cfg["key"] == "/root/lab.key" and not d.JOURNAL.exists()
    assert not ({"withdrawn", "retained"} & set(original.get("devices", {})))
    for name in ("withdrawn", "retained"):
        cli("device", "add", name)
    cfg, cred = app.read_state()
    stored = profiles()
    a, b = (wireguard(stored[k]) for k in ("withdrawn", "retained"))
    verify([a, b])
    print("PASS both WireGuard peers connected before expiry", flush=True)
    cert = Path(cfg["cert"])
    valid = cert.read_bytes()
    with tempfile.TemporaryDirectory() as td:
        path = Path(td) / "expired.crt"
        expire(path, cfg, cred)
        try:
            cert.write_bytes(path.read_bytes())
            failed = sp.run([svc.CLI, "renew"], capture_output=True, timeout=90)
            assert failed.returncode and not d.JOURNAL.exists()
            verify([a, b])
            if "--interrupt" in sys.argv:
                args = ["--after"] if "--after" in sys.argv else []
                result = sp.run([sys.executable, "-B", __file__, "--disposable-qemu", "--kill", *args],
                                capture_output=True, timeout=90)
                assert result.returncode == -signal.SIGKILL
                wait_for_commit()
            else:
                result = sp.run([svc.CLI, "device", "remove", "withdrawn"], capture_output=True, timeout=90)
                assert result.returncode == 0 and "过期" in result.stdout.decode()
                assert "本机检查通过" not in result.stdout.decode()
            after = app.read_state()[1]["devices"]
            assert "withdrawn" not in after and after["retained"] == cred["devices"]["retained"]
            assert not d.JOURNAL.exists()
            svc.assert_loaded()
            verify([b], [a])
            print("PASS expired TLS, failed renewal, fresh WireGuard A rejected / B served", flush=True)
        finally:
            cert.write_bytes(valid)
    cli("renew")
    cli("restart")
    check()
    fetch(cred["devices"]["withdrawn"]["token"], "clash.yaml", 404)
    fetch(cred["devices"]["retained"]["token"], "clash.yaml")
    verify([b], [a])
    cli("device", "remove", "retained")
    assert app.read_state() == (cfg, original)
    print("PASS after renewal and restart, A still rejected, B unchanged, A URL 404, B URL 200")


if __name__ == "__main__":
    require_lab()
    if "--kill" in sys.argv:
        interrupted()
    main()
