"""OpenVPN renewal with a real 24-hour test certificate and an unavailable issuer."""
from contextlib import redirect_stderr, redirect_stdout
import io
import json
import os
from pathlib import Path
import ssl
import subprocess as sp
import sys
import time
from unittest.mock import patch

from deployment_vm import app, check, require_lab, snapshot, svc
from identity_vm import profiles, verify
from patch_vm import safety

CERTS = ("ca.crt", "server.crt", "client.crt")


def node():
    return next(n for n in profiles()["main"] if n["type"] == "openvpn")


def call(*args):
    result = sp.run([svc.CLI, *args], capture_output=True, text=True, timeout=120)
    assert not result.returncode, (args[0], result.returncode)
    return result.stdout


def detail(status):
    result = sp.run([svc.CLI, "doctor", "--json"], capture_output=True, timeout=90)
    report = json.loads(result.stdout)
    row, = [v for v in report["checks"] if v["object"] == "openvpn"]
    assert row["status"] == status and result.returncode == report["exit_code"]
    message = call("status")
    assert all(w in message for w in ("OpenVPN 证书到期", "CA", "服务端", "客户端", "最近轮换", "client.ovpn"))
    assert ("7 天内到期" in message) == (status == "warn")


def rotate(which):
    # Keep the complete original generation and verification procedure. Limit
    # only the chosen certificate's -days flag for the temporary guest.
    original, invoke = app.p.ovpn_identity, sp.run

    def changed(host, openssl="openssl"):
        def run(cmd, **kwargs):
            if "-out" in cmd and cmd[cmd.index("-out")+1] == which and "-days" in cmd:
                cmd = list(cmd)
                cmd[cmd.index("-days")+1] = "1"
            return invoke(cmd, **kwargs)
        with patch.object(sp, "run", run):
            return original(host, openssl)

    with patch.object(app.p, "ovpn_identity", changed), patch.object(
            sys, "argv", ["onevpn", "rotate-node", "ovpn"]), redirect_stdout(io.StringIO()):
        app.main()
    cfg, cred = app.read_state()
    cert = cred["ovpn"]
    times = {name: ssl.cert_time_to_seconds(app.expiry(cert[name])) for name in CERTS}
    assert min(times, key=times.get) == which
    assert 0 < times[which]-time.time() < 86401
    assert all(times[k]-time.time() > 86400*30 for k in CERTS if k != which)
    time.sleep(1.2)
    assert app.certs.ovpn_due(cert)
    detail("warn")
    return cfg, cred


def fail_issuer():
    # The fixture uses an external HTTPS certificate. Simulate a failed ACME
    # provider at the issuer boundary without contacting a public CA.
    initial = snapshot()
    output = io.StringIO()
    with patch.object(app.certs, "obtain", app.certs.acquire), patch.object(app.certs, "run_lego",
            return_value=(1, "ERROR 429 lab issuance failed")) as issuer, patch.object(
            sys, "argv", ["onevpn", "renew"]), redirect_stdout(output), redirect_stderr(output):
        try:
            app.main()
        except RuntimeError as err:
            assert "429" in str(err)
        else:
            raise AssertionError("issuance unexpectedly succeeded")
        assert issuer.call_count == 1
    assert "7 天内到期" in output.getvalue() and "client.ovpn" in output.getvalue()
    assert initial == snapshot()
    detail("warn")


def unrelated(identity):
    return {k: v for k, v in identity.items() if k != "ovpn"}


def renewal(which):
    start, before = app.read_state()
    cfg, near = rotate(which)
    assert start == cfg and unrelated(near) == unrelated(before)
    old = node()
    verify([old])
    leaf = app.live_pem()["certificate"]
    fail_issuer()
    assert app.read_state() == (cfg, near)
    verify([old])

    message = call("renew")
    assert "重新导入 client.ovpn" in message
    after, fresh = app.read_state()
    assert app.live_pem()["certificate"] == leaf and after == cfg
    assert unrelated(near) == unrelated(fresh) and fresh["ovpn"] != near["ovpn"]
    assert fresh["ovpn"]["rotated"] >= near["ovpn"]["rotated"]
    assert not app.certs.ovpn_due(fresh["ovpn"])
    detail("pass")
    verify([node()], [old])
    assert (svc.LIVE / "client.ovpn").read_text() == app.p.native_files(cfg, fresh)["client.ovpn"]
    call("renew")
    assert app.read_state() == (cfg, fresh)
    check()
    print("PASS", which, "ACME failure visible, external leaf unchanged, original OpenVPN identity rejected", flush=True)


def change_name():
    _, before = app.read_state()
    previous = [node()]
    for host in ("alt.onevpn.test", "onevpn.test"):
        result = sp.run(["bash", "OneVPN.sh", "--cache", "/root/cache", "--no-bbr", "--host", host,
                         "--cert", "/root/lab.crt", "--key", "/root/lab.key"], stdin=sp.DEVNULL,
                        capture_output=True, text=True, timeout=180)
        assert result.returncode == 0 and "重新生成 OpenVPN 专用证书" in result.stdout
        cfg, after = app.read_state()
        assert cfg["host"] == host and unrelated(before) == unrelated(after)
        assert before["ovpn"] != after["ovpn"] and "rotated" in after["ovpn"]
        server = after["ovpn"]["server.crt"]
        san = sp.check_output(["openssl", "x509", "-noout", "-ext", "subjectAltName"], text=True, input=server)
        assert san.strip().endswith("DNS:"+host)
        check()
        detail("pass")
        current = node()
        assert current["server"] == host
        if host == "alt.onevpn.test":
            # The connection harness requires onevpn.test. Keep the alternate
            # profile and check both old credentials once we return to it.
            previous.append(current)
        else:
            verify([current], previous)
        before = after
    print("PASS two hostname changes, other credentials unchanged, both old profiles rejected on return", flush=True)


if __name__ == "__main__":
    require_lab()
    safety()
    os.umask(0o077)
    if not __debug__ or not Path("/root/.onevpn-lab").is_file():
        sys.exit("isolated guest with assertions required")
    config, credentials = app.read_state()
    assert "ovpn" in config["nodes"] and credentials.get("devices") and config["cert"] == "/root/lab.crt"
    check()
    for case in sys.argv[2:] or (*CERTS, "host"):
        assert case in (*CERTS, "host")
        if case == "host":
            change_name()
        else:
            renewal(case)
