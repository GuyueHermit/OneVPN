"""Expired rollback and renew under real systemd, only in a disposable onevpn.test QEMU guest."""
import json
import os
from pathlib import Path
import signal
import subprocess as sp
import sys
import tempfile
import time

from deployment_vm import app, check, cli, d, require_lab, svc


def expired(path):
    # The lab CA must already be valid at notAfter - 1 second.
    root = path.parent
    config = root / "ca.cnf"
    (root / "serial").write_text("0201\n")
    (root / "index").touch()
    config.write_text(f"""[ca]
default_ca=lab
[lab]
certificate=/root/ca.crt
private_key=/root/ca.key
default_md=sha256
database={root}/index
new_certs_dir={root}
serial={root}/serial
policy=policy
x509_extensions=ext
[policy]
commonName=supplied
[ext]
subjectAltName=DNS:onevpn.test
basicConstraints=critical,CA:FALSE
extendedKeyUsage=serverAuth
""")
    cmd = ["openssl", "req", "-new", "-key", "/root/lab.key", "-subj", "/CN=onevpn.test",
           "-out", root / "leaf.csr"]
    sp.run(cmd, check=True, capture_output=True)
    now = time.time()
    start, end = [time.strftime("%Y%m%d%H%M%SZ", time.gmtime(now - n)) for n in (90, 5)]
    sp.run(["openssl", "ca", "-batch", "-notext", "-config", config, "-startdate", start,
            "-enddate", end, "-in", root / "leaf.csr", "-out", path], check=True, capture_output=True)


# Use the old installation's renderer, lock and real frozen guard, even when testing an upgrade.
INJECT = """
import fcntl, sys, shutil, tempfile
from pathlib import Path
sys.path.insert(0, '/opt/onevpn')
import deployment as d, onevpn as app, profiles as p, services as svc
with (d.DATA / 'lock').open('a') as f:
    fcntl.flock(f, fcntl.LOCK_EX)
    cfg, cred = app.read_state()
    candidate = Path(tempfile.mkdtemp(dir=d.DATA, prefix='set-'))
    shutil.copytree(d.LIVE, candidate, dirs_exist_ok=True)
    for name, body in p.render(cfg, cred, Path(sys.argv[1]).read_text(), app.live_pem()['key']).items():
        d.atomic(d.LIVE / name, body)
    svc.validate(d.LIVE)
    log = d.prepare(candidate, [], {})
    d.switch_to(candidate)
    # Simulate loss of the installer after switching.
"""


def main():
    require_lab()
    os.umask(0o077)
    original = app.read_state()
    cfg, cred = original
    assert cfg["cert"] == "/root/lab.crt" and cfg["key"] == "/root/lab.key"
    assert not d.JOURNAL.exists()
    previous = sp.check_output([svc.CLI, "--version"], text=True).strip()
    docs = {p.name: p.read_bytes() for p in svc.LIVE.glob("*.yaml")}
    with tempfile.TemporaryDirectory() as td:
        path = Path(td) / "expired.crt"
        expired(path)
        sp.run([sys.executable, "-IB", "-c", INJECT, str(path)], check=True, timeout=80)
    for _ in range(150):
        if sp.run(["systemctl", "is-failed", "--quiet", d.GUARD.name]).returncode == 0:
            break
        time.sleep(0.5)
    else:
        raise AssertionError("guard did not detect the expired leaf")
    assert d.JOURNAL.exists() and d.current() == json.loads(d.JOURNAL.read_text())["old"]
    print("PASS", previous, "expired rollback kept pending record", flush=True)
    if "--upgrade" in sys.argv:
        result = sp.run([svc.CLI, "renew"], capture_output=True, timeout=120)
        assert result.returncode and d.JOURNAL.exists()
        print("PASS previous renew is blocked", flush=True)
        sp.run(["bash", "OneVPN.sh", "--cache", "/root/cache", "--no-bbr"], stdin=sp.DEVNULL,
               stdout=sp.DEVNULL, check=True, timeout=250)
    elif "--interrupt" in sys.argv:
        # A valid JSON edit by a third party must block both retry and cleanup.
        state = svc.LIVE / "state.json"
        before = state.read_bytes()
        try:
            state.write_bytes(before + b"\n")
            failed = sp.run([svc.CLI, "renew"], capture_output=True, timeout=90)
            assert failed.returncode and d.JOURNAL.exists() and state.read_bytes() == before + b"\n"
            assert "外部修改" in failed.stderr.decode()
        finally:
            state.write_bytes(before)
        print("PASS external edit preserved and recovery blocked", flush=True)
        # Use a valid key, valid chain and wrong hostname for the replacement.
        with tempfile.TemporaryDirectory() as td:
            path = Path(td)
            crt = Path(cfg["cert"])
            valid = crt.read_bytes()
            (path / "ext").write_text("subjectAltName=DNS:wrong.onevpn.test\nextendedKeyUsage=serverAuth\n")
            sp.run(["openssl", "req", "-new", "-key", cfg["key"], "-subj", "/CN=wrong.onevpn.test",
                    "-out", path / "wrong.csr"], check=True, capture_output=True)
            try:
                sp.run(["openssl", "x509", "-req", "-in", path / "wrong.csr", "-days", "1",
                        "-CA", "/root/ca.crt", "-CAkey", "/root/ca.key", "-set_serial", "513",
                        "-extfile", path / "ext", "-out", crt], check=True, capture_output=True)
                bad = sp.run([svc.CLI, "renew"], capture_output=True, timeout=90)
                assert bad.returncode and d.JOURNAL.exists() and "主机名" in bad.stderr.decode()
                assert d.current() == json.loads(d.JOURNAL.read_text())["old"]
            finally:
                crt.write_bytes(valid)
        print("PASS mismatched replacement rejected", flush=True)
        child = sp.run([sys.executable, "-B", __file__, "--disposable-qemu", "--kill-after-repair"],
                       timeout=120, capture_output=True)
        assert child.returncode == -signal.SIGKILL
        assert d.current() == json.loads(d.JOURNAL.read_text())["repair"]
        cli("renew")
        print("PASS interrupted after certificate switch, recovered on next renewal", flush=True)
    else:
        cli("renew")
    assert app.read_state() == original
    assert all((svc.LIVE / k).read_bytes() == body for k, body in docs.items())
    assert app.live_pem()["certificate"] == Path(cfg["cert"]).read_text()
    check()
    print("PASS automatic repair, same subscriptions and device identities, valid TLS, journal closed")


def kill_after_repair():
    require_lab()
    assert d.JOURNAL.exists()
    original = d.switch_to

    def stop(path):
        original(path)
        if path and path.name == json.loads(d.JOURNAL.read_text()).get("repair"):
            os.kill(os.getpid(), signal.SIGKILL)

    d.switch_to = stop
    sys.argv = ["onevpn", "renew"]
    app.main()


def renewal_status():
    require_lab()
    cert = Path("/root/lab.crt")
    assert app.read_state()[0]["cert"] == str(cert)
    body = cert.read_bytes()
    sp.run(["systemctl", "reset-failed", svc.RENEW], capture_output=True)
    try:
        # The runtime TLS credential remains valid. Only the external source is bad.
        cert.write_bytes(b"invalid\n")
        failed = sp.run(["systemctl", "start", svc.RENEW], timeout=40, capture_output=True)
        assert failed.returncode
        result = sp.run([svc.CLI, "check"], capture_output=True, text=True, timeout=45)
        assert result.returncode and "证书续期异常" in result.stdout and "本机检查通过" not in result.stdout
        assert "当前本机 TLS 和订阅可用" in result.stderr
        assert json.loads((svc.DATA / "renewal.json").read_text())["failures"] >= 1
        print("PASS current TLS works, failed renewal detected", flush=True)
    finally:
        cert.write_bytes(body)
        sp.run(["systemctl", "stop", svc.RENEW], check=True)
        sp.run(["systemctl", "reset-failed", svc.RENEW], capture_output=True)
        sp.run(["systemctl", "start", svc.RENEW], check=True, timeout=60)
    assert json.loads((svc.DATA / "renewal.json").read_text())["failures"] == 0
    check()
    try:
        sp.run(["systemctl", "stop", svc.DOWNLOAD_SOCKET], check=True)
        blocked = sp.run([svc.CLI, "check"], capture_output=True, text=True, timeout=45)
        assert blocked.returncode and svc.DOWNLOAD_SOCKET in blocked.stderr
    finally:
        sp.run(["systemctl", "start", svc.DOWNLOAD_SOCKET], check=True)
    check()
    print("PASS oneshot recovery, download socket failure detected and restored")


if __name__ == "__main__":
    if sys.argv[2:] == ["--kill-after-repair"]:
        kill_after_repair()
    elif sys.argv[2:] == ["--status"]:
        renewal_status()
    else:
        main()
