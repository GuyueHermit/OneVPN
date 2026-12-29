"""O04. Real units and CLI. Every fault is confined to a prepared disposable guest."""
import json
import os
import ssl
import sys
from pathlib import Path
import subprocess as sp
import tempfile
import time

from deployment_vm import app, check, d, require_lab, snapshot, svc

MARKER = "never-emit-this-device-identity"
LABELS = {"fail": "失败", "unknown": "无法确认", "pass": "通过", "warn": "警告", "na": "不适用"}


def run(code, expected, *args, limited=False):
    cmd = (["runuser", "-u", "nobody", "--"] if limited else []) + [svc.CLI, "doctor", *args]
    cfg, cred = app.read_state()
    sensitive = [cfg["host"], cred["token"], *cred["pw"].values(), MARKER, "/s/", "PRIVATE KEY",
                 "127.0.0.1", "192.0.2.", "2001:db8", *cred.get("devices", {}).keys()]
    for as_json in (True, False):
        proc = sp.run([*cmd, *(["--json"] if as_json else [])], capture_output=True, text=True, timeout=75)
        assert proc.returncode == code, (proc.returncode, code)
        assert not proc.stderr, "unexpected diagnostic stderr"
        assert not any(x in proc.stdout for x in sensitive)
        if as_json:
            result = json.loads(proc.stdout)
            assert result["exit_code"] == code and result["schema"] == 1
            rows = {item["object"]: item for item in result["checks"]}
            assert rows["cloud"]["status"] == "unknown"
            for key, status in expected.items():
                assert rows[key]["status"] == status, (key, rows[key]["status"], status)
            if code == 1:
                assert result["checks"][0]["status"] == "fail"
        else:
            assert result["summary"] in proc.stdout
            for key, status in expected.items():
                assert LABELS[status] + "  " + rows[key]["name"] in proc.stdout


def runtime():
    require_lab()
    check()
    before = snapshot()

    def verify_stale(unit, reason):
        assert svc.runtime_state(unit) == ("stale", reason)
        report = sp.run([svc.CLI, "check"], capture_output=True, text=True, timeout=90)
        assert report.returncode and svc.RUNTIME_ISSUES[reason] in report.stdout + report.stderr
        assert app.read_state()[1]["token"] not in report.stdout + report.stderr

    for unit, program, name in ((svc.CORE, "sing-box", "core"), (svc.WEB, "caddy", "web")):
        # The process keeps its original executable inode. Put identical bytes in
        # a different inode on disk to test identity separately from file hashes.
        live = svc.BIN / program
        old = live.with_name("lab-saved-" + program)
        assert not live.is_symlink() and live.is_file() and not old.exists()
        os.link(live, old)
        try:
            d.atomic(live, old.read_bytes(), old.stat().st_mode & 0o7777)
            verify_stale(unit, "binary")
            run(1, {name: "fail", "programs": "pass"})
        finally:
            os.replace(old, live)
        check(before)
        print("PASS", name, "running executable differs from disk despite equal bytes", flush=True)
        drop = Path("/run/systemd/system") / (unit + ".d")
        drop.mkdir()
        file = drop / "lab-test.conf"
        try:
            file.write_text("[Service]\nEnvironment=ONEVPN_TEST=1\n")
            d.ctl("daemon-reload")
            verify_stale(unit, "unit")
            run(1, {name: "fail"})
        finally:
            file.unlink(missing_ok=True)
            drop.rmdir()
            d.ctl("daemon-reload")
        check(before)
        print("PASS", name, "systemd drop-in detected", flush=True)
    cfg, cred = app.read_state()
    with tempfile.TemporaryDirectory() as folder:
        cert, key = Path(folder, "leaf.crt"), Path(folder, "leaf.key")
        sp.run(["openssl", "req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
                "-x509", "-days", "7", "-subj", "/CN=onevpn.test", "-addext", "subjectAltName=DNS:onevpn.test",
                "-keyout", key, "-out", cert], check=True, capture_output=True, timeout=10)
        assert ssl.PEM_cert_to_DER_cert(cert.read_text()) != ssl.PEM_cert_to_DER_cert(app.live_pem()["certificate"])
        files = app.p.render(cfg, cred, cert.read_text(), key.read_text())
        old = {path: path.read_bytes() for path in (svc.LIVE / "web.json", svc.LIVE / "server.json")}
        try:
            for path in old:
                d.atomic(path, files[path.name])
            svc.validate(svc.LIVE, readonly=True)
            assert svc.runtime_state(svc.WEB) == ("stale", "credential")
            assert svc.runtime_state(svc.CORE) == ("stale", "credential")
            run(1, dict(core="fail", web="fail", validate="pass", candidate="pass", https="unknown"))
        finally:
            for path, data in old.items():
                d.atomic(path, data)
        check(before)
    print("PASS parsable certificate replacement detected in both services, disk restored and HTTPS healthy")


def network():
    require_lab()
    # Keep real ports and a verified TLS connection. Replace just the two host
    # names and resolution inside a fresh, loopback-only network namespace.
    import contextlib
    import http.server
    import socket
    import threading
    from unittest.mock import patch
    import doctor
    if os.path.samefile("/proc/self/ns/net", "/proc/1/ns/net"):
        os.execvp("unshare", ["unshare", "--net", "--", sys.executable, "-B", *sys.argv])
    if {name for _, name in socket.if_nameindex()} != {"lo"}:
        sys.exit("requires an isolated loopback")
    sp.run(["ip", "link", "set", "lo", "up"], check=True, timeout=5)
    first, second = "onevpn.test", "alt.onevpn.test"
    targets = [(name, "https://" + host + "/generate_204", "", "")
               for name, host in (("A", first), ("B", second))]
    addresses = {socket.AF_INET: ("127.0.0.1", 443), socket.AF_INET6: ("::1", 443)}
    sni, requests = [], []
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain("/root/lab.crt", "/root/lab.key")
    context.set_servername_callback(lambda sock, name, ctx: sni.append(name))

    class IPv6(http.server.ThreadingHTTPServer):
        address_family = socket.AF_INET6

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_HEAD(self):
            name = self.headers["Host"]
            requests.append((self.command, self.path, name))
            status = response[name, self.server.address_family]
            self.send_response(status if status != "large" else 204)
            if status == 302:
                self.send_header("Location", "https://" + first + "/redirect")
            self.send_header("X-Private", MARKER * (400 if status == "large" else 1))
            self.end_headers()

        do_GET = do_HEAD

        def log_message(self, *args):
            pass

    with contextlib.ExitStack() as stack:
        for family, addr in addresses.items():
            kind = IPv6 if family == socket.AF_INET6 else http.server.ThreadingHTTPServer
            server = stack.enter_context(kind(addr, Handler))
            server.socket = context.wrap_socket(server.socket, server_side=True)
            threading.Thread(target=server.serve_forever, args=(.05,), daemon=True).start()
            stack.callback(server.shutdown)
        stack.enter_context(patch.object(doctor.performance, "SPEED_TARGETS", targets))
        stack.enter_context(patch.dict(os.environ, HTTPS_PROXY="https://127.0.0.1:1"))
        for codes, dns, expected, exit_code in (
                ((204, 204, 204, 204), (first, second), ("pass", "pass", "pass", "pass", "pass"), 0),
                ((204, 503, 204, 302), (first, second), ("pass", "pass", "pass", "pass", "warn"), 2),
                ((503, 302, "large", 503), (first, second), ("fail", "fail", "pass", "warn", "warn"), 1),
                ((204, 204, 204, 204), (first,), ("pass", "unknown", "warn", "pass", "pass"), 3)):
            response = dict(zip(((host, f) for host in (first, second) for f in addresses), codes))
            report = doctor.Report()
            requests.clear()
            sni.clear()
            with patch.object(doctor, "resolve", lambda host: addresses if host in dns else {}):
                report.section(3, "network", doctor.NETWORK_SECONDS, lambda: doctor.network(report))
            hosts = [host for host in dns for _ in addresses]
            assert sni == hosts
            assert requests == [("HEAD", "/generate_204", host) for host in hosts]
            assert tuple(row["status"] for row in report.rows) == expected
            data = report.result("test")
            assert data["exit_code"] == exit_code
            assert not any(private in str(data) for private in (MARKER, first, "127.0.0.1", "::1", "/generate"))
    print("PASS direct TLS IPv4/IPv6, SNI, only HEAD, 204/503/redirect/header limit and missing resolver")


def main():
    require_lab()
    check()
    before = snapshot()
    assert app.read_state()[1].get("devices")
    run(0, dict(programs="pass", candidate="pass", core="pass", web="pass", https="pass",
                devices="pass", client="unknown", inbound="unknown", network="na"))
    run(3, dict(access="unknown"), limited=True)
    with tempfile.TemporaryDirectory() as folder:
        file = Path(folder) / MARKER
        sample = dict(schema=1, client="oneclash-windows", scope="lab", subscription="pass",
                      selection="pass", transport="pass", request="pass")
        for status, code in (("pass", 0), ("warn", 2), ("unknown", 3), ("fail", 1)):
            file.write_text(json.dumps(dict(sample, selection=status)))
            run(code, {"client.selection": status, "inbound": "unknown"}, "--client", file)
        file.write_text(json.dumps(dict(sample, device=MARKER)))
        run(1, {"client.format": "fail"}, "--client", file)
    print("PASS healthy, restricted access, missing, complete, partial and rejected client evidence", flush=True)
    check(before)
    for unit, key in ((svc.CORE, "core"), (svc.WEB, "web"), (svc.TIMER, "timer"),
                      (svc.DOWNLOAD_SOCKET, "download")):
        try:
            d.ctl("stop", unit)
            run(1, {key: "fail"})
        finally:
            d.ctl("start", unit)
        check(before)
        print("PASS single unavailable service", key, flush=True)
    path = svc.LIVE / "server.json"
    old = path.read_bytes()
    try:
        # Syntactically valid but differs from the credential read by the process.
        d.atomic(path, old + b"\n")
        run(1, dict(core="fail", candidate="fail", validate="unknown"))
    finally:
        d.atomic(path, old)
    data = svc.DATA / "renewal.json"
    old = data.read_bytes() if data.exists() else None
    try:
        cfg = app.read_state()[0]
        stamp = int(time.time()) - 50000
        d.atomic(data, json.dumps(dict(host=cfg["host"], external=bool(cfg.get("cert")),
                                      state="ok", last=stamp, success=stamp, failures=0)))
        import renewal
        if renewal.uptime() > renewal.CATCHUP:
            run(1, dict(renewal="fail"))
        d.atomic(data, MARKER)
        run(1, dict(renewal="fail"))
    finally:
        if old is None:
            data.unlink()
        else:
            d.atomic(data, old)
    check(before)
    print("PASS stale, malformed and restored states, stdout and JSON redaction, unchanged deployment")


if __name__ == "__main__":
    if sys.argv[2:] == ["runtime"]:
        runtime()
    elif sys.argv[2:] == ["network"]:
        network()
    elif not sys.argv[2:]:
        main()
    else:
        sys.exit("usage: --disposable-qemu [runtime|network]")
