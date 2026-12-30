"""v2.2.1 end-to-end regression tests for an isolated, disposable QEMU guest."""
import contextlib
import json
import os
from pathlib import Path
import signal
import socket
import ssl
import subprocess as sp
import sys
import tempfile
import time
from unittest.mock import patch
import urllib.request

import deployment_vm as fixture
from deployment_vm import app, check, cli, d, svc

fw = app.exposure
NS = "ov221-ca"
PEER = "10.97.22.2"
LOCAL = "10.97.22.1"
CACHE = ["--cache", "/root/cache", "--no-bbr", "--no-udp-tuning"]
CERT = ["--host", "onevpn.test", "--cert", "/root/lab.crt", "--key", "/root/lab.key", "--egress", "ipv4"]


def run(*cmd, ok=True, keys=None, timeout=150):
    result = sp.run(cmd, input=keys or "", capture_output=True, text=True, timeout=timeout)
    if (result.returncode == 0) != ok:
        raise AssertionError((cmd[0], result.returncode, "unexpected result"))
    return result.stdout + result.stderr


def safety():
    if (sys.argv[1:2] != ["--disposable-qemu"] or os.geteuid() or socket.gethostname() != "onevpn-lab"
            or "QEMU" not in Path("/sys/class/dmi/id/sys_vendor").read_text()
            or not Path("/root/lab.crt").is_file() or not Path("/root/cache").is_dir()):
        sys.exit("Only for a disposable onevpn-lab QEMU fixture")
    if svc.LIVE.exists():
        assert app.read_state()[0]["host"] in ("onevpn.test", "tls.onevpn.test")


def rules():
    return sorted(fw.ufw_state())


def enable():
    if "Status: inactive" in run("ufw", "status"):
        run("ufw", "allow", "22/tcp", "comment", "lab-ssh")
        run("ufw", "allow", "31001/tcp", "comment", "lab-manual")
        run("ufw", "default", "deny", "incoming")
        run("ufw", "--force", "enable")
    assert "lab-ssh" in str(rules()) and "lab-manual" in str(rules())


def failed_issue(case):
    def fail(cfg, *unused):
        assert d.JOURNAL.exists()
        record = json.loads(d.JOURNAL.read_text())["challenge"]
        assert list(record) == ["80/tcp"] and fw.owned(rules(), "80/tcp", record["80/tcp"])
        assert sum("OneVPN-" in line for line in rules()) == 1
        print("entered ACME with only challenge rule", flush=True)
        if case == "kill":
            os.kill(os.getpid(), signal.SIGKILL)
        if case == "edited":
            run("ufw", "allow", "80/tcp", "comment", "lab-edited")
        raise RuntimeError("ACME failure")

    with patch.object(app.certs, "obtain", fail), patch.object(sys, "argv", [
            "onevpn", "install", "--host", "onevpn.test", "--accept-tos", "--ufw", *CACHE]):
        app.main()


def interruption():
    assert not svc.LIVE.exists()
    enable()
    initial = rules()
    for case in ("failure", "kill", "edited"):
        result = sp.run([sys.executable, "-Bu", __file__, "--disposable-qemu", case],
                        capture_output=True, text=True, timeout=80)
        assert result.returncode == (-signal.SIGKILL if case == "kill" else 1)
        assert "entered ACME" in result.stdout
        for _ in range(200):
            if not d.JOURNAL.exists() and not d.TX.exists():
                break
            time.sleep(.1)
        assert not d.TX.exists() and not svc.LIVE.exists()
        if case == "edited":
            assert "lab-edited" in str(rules())
            run("ufw", "--force", "delete", "allow", "80/tcp", "comment", "lab-edited")
        assert initial == rules()
        print("PASS pre-ACME recovery", case, flush=True)


@contextlib.contextmanager
def authority(host):
    """Local CA with its own network stack. The validation connection must cross UFW."""
    with contextlib.ExitStack() as stack:
        tmp = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        hosts = Path("/etc/netns") / NS
        hosts.mkdir(parents=True)
        stack.callback(hosts.rmdir)
        (hosts / "hosts").write_text(f"127.0.0.1 localhost\n{LOCAL} {host}\n")
        stack.callback((hosts / "hosts").unlink)
        run("ip", "netns", "add", NS)
        stack.callback(run, "ip", "netns", "del", NS)
        run("ip", "link", "add", "ov221s", "type", "veth", "peer", "name", "ov221c", "netns", NS)
        run("ip", "addr", "add", LOCAL + "/30", "dev", "ov221s")
        run("ip", "link", "set", "ov221s", "up")
        run("ip", "-n", NS, "addr", "add", PEER + "/30", "dev", "ov221c")
        for device in ("lo", "ov221c"):
            run("ip", "-n", NS, "link", "set", device, "up")
        assert not run("ip", "-n", NS, "route", "show", "default")
        cert = tmp / "cert.pem"
        key = tmp / "key.pem"
        run("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
            "-nodes", "-days", "1", "-subj", "/CN=onevpn.test", "-addext", "basicConstraints=CA:TRUE",
            "-addext", "subjectAltName=IP:" + PEER, "-keyout", key, "-out", cert)
        settings = {"pebble": {"listenAddress": PEER + ":14000", "managementListenAddress": PEER + ":15000",
                              "certificate": str(cert), "privateKey": str(key), "httpPort": 80, "tlsPort": 443,
                              "keyAlgorithm": "ecdsa"}}
        cfg = tmp / "pebble.json"
        cfg.write_text(json.dumps(settings))
        env = dict(os.environ, PEBBLE_VA_NOSLEEP="1", PEBBLE_WFE_NONCEREJECT="0")
        ca = sp.Popen(["ip", "netns", "exec", NS, "pebble", "-config", str(cfg)],
                      env=env, stdout=sp.DEVNULL, stderr=sp.DEVNULL)
        stack.callback(ca.wait, timeout=6)
        stack.callback(ca.terminate)
        ctx = ssl.create_default_context(cafile=str(cert))
        for _ in range(60):
            assert ca.poll() is None
            try:
                with urllib.request.urlopen("https://" + PEER + ":15000/roots/0", context=ctx, timeout=3) as r:
                    root = r.read()
                break
            except OSError:
                time.sleep(.1)
        else:
            raise AssertionError("local Pebble did not start")
        assert root.startswith(b"-----BEGIN CERTIFICATE")
        bundle = tmp / "roots.pem"
        bundle.write_bytes(Path("/etc/ssl/certs/ca-certificates.crt").read_bytes() + b"\n" + root)
        real_args = app.certs.acme_args
        real_env = app.certs.acme_env
        seen = []

        def local_args(config, binary, folder):
            cmd = real_args(config, binary, folder)
            cmd[cmd.index("letsencrypt")] = "https://" + PEER + ":14000/dir"
            required = "443/tcp" if "--tls" in cmd else "80/tcp"
            assert fw.owned(rules(), required, json.loads(d.JOURNAL.read_text())["challenge"][required])
            seen.append(required)
            return cmd

        with patch.dict(os.environ, SSL_CERT_FILE=str(bundle)), \
                patch.object(app.certs, "acme_args", local_args), \
                patch.object(app.certs, "acme_env", lambda: dict(real_env(), LEGO_CA_CERTIFICATES=str(cert))):
            yield seen


def issue(tls=False):
    enable()
    assert not svc.LIVE.exists()
    host = "onevpn.test"
    with contextlib.ExitStack() as stack:
        if tls:
            sock = stack.enter_context(socket.socket())
            sock.bind(("0.0.0.0", 80))
            sock.listen()
        seen = stack.enter_context(authority(host))
        command = [str(svc.CLI), "install", "--mode", "recommended", "--host", host,
                   "--egress", "ipv4", "--accept-tos", "--ufw", *CACHE]
        quiet = stack.enter_context(open(os.devnull, "w"))
        with patch.object(sys, "argv", command), contextlib.redirect_stdout(quiet):
            app.main()
        assert seen == ["443/tcp" if tls else "80/tcp"]
        fw.verify()
        cli("check")
        print("PASS isolated ACME validation via UFW", seen[0], flush=True)
        if tls:
            # B05. A process occupying :80 must stay up until its owner releases it.
            initial, account = app.read_state()
            assert initial["challenge"] == "tls" and initial["ports"]["web"] != 443
            previous = fixture.snapshot()
            before = rules()
            move = command + ["--port", "web=443"]
            assert "两个端口" in run(*move, "--plan", ok=False)
            assert sock.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN)
            sock.close()
            assert "TLS-ALPN-01" in run(*command, "--plan")
            plan = run(*move, "--plan")
            assert all(word in plan for word in ("HTTP-01", "TCP 80", "网页端口 TCP 443", "重新导入"))
            assert account["token"] not in plan and before == rules()
            check(previous)
            def failed(*unused):
                assert fw.owned(rules(), "80/tcp", json.loads(d.JOURNAL.read_text())["challenge"]["80/tcp"])
                raise RuntimeError("synthetic challenge refusal")
            with patch.object(sys, "argv", move), contextlib.redirect_stdout(quiet), \
                    patch.object(app.certs, "obtain", failed):
                try:
                    app.main()
                except RuntimeError as exc:
                    assert str(exc) == "synthetic challenge refusal"
                else:
                    raise AssertionError("failed verification must not commit")
            assert before == rules()
            check(previous)
            with patch.object(sys, "argv", move), contextlib.redirect_stdout(quiet):
                app.main()
            current, kept = app.read_state()
            assert current["ports"]["web"] == 443 and "challenge" not in current
            assert seen == ["443/tcp", "80/tcp"] and kept == account
            assert not fw.matches(rules(), str(initial["ports"]["web"]) + "/tcp")
            check()
            print("PASS TLS-ALPN-01 to HTTP-01 preview, refusal, rollback and move to TCP 443", flush=True)
    cli("uninstall")
    assert "OneVPN-" not in str(rules()) and "lab-manual" in str(rules())


def cycle():
    enable()
    assert not app.CLI.exists()
    initial = rules()
    install = ["bash", "OneVPN.sh", *CERT, *CACHE, "--only", "hy2,reality,snell,ss"]
    run(*install, "--ufw", "--port", "snell=17889", "--port", "ss=17888")
    first, account = app.read_state()
    check()
    cli("uninstall")
    assert rules() == initial and not app.CLI.exists()
    result = run("script", "-qec", " ".join(install), "/dev/null", keys="y\n")
    assert "允许放行缺少的端口" in result
    assert app.read_state() == (first, account)
    check()
    cfg = fw.load(svc.LIVE)["ufw"]
    key = "17889/tcp"
    assert fw.owned(rules(), key, cfg[key])
    run("ufw", "--force", "delete", "allow", key, "comment", cfg[key])
    before = rules()
    run("onevpn", "check", ok=False)
    msg = run(*install, "--plan", ok=False)
    assert "缺少" in msg and "可以继续" not in msg
    assert "恢复" in run(*install, "--plan", "--ufw")
    assert before == rules()
    run(*install, "--ufw")
    check()
    new_tag = fw.load(svc.LIVE)["ufw"][key]
    assert new_tag != cfg[key] and fw.owned(rules(), key, new_tag)
    print("PASS uninstall, PTY reinstall, repair and read-only plan", flush=True)
    run(*install[:-2], "--only", "reality,hy2", "--ufw")
    assert not fw.matches(rules(), key)
    run(*install, "--ufw")
    check()
    assert app.read_state() == (first, account)
    for action in ("allow", "deny"):
        run("ufw", action, key, "comment", "lab-changed")
        before = rules()
        for flags in (["--plan"], []):
            msg = run(*install, "--ufw", *flags, ok=False)
            assert "UFW 规则冲突或归属变化" in msg and key in msg and rules() == before
            if action == "allow":
                assert "保留外部修改的 UFW 规则" in msg
        failure = run("onevpn", "check", ok=False)
        assert key in failure and rules() == before
    cli("uninstall")
    assert "lab-changed" in str(rules()) and "OneVPN-" not in str(rules())
    print("PASS fixed port restore and modified allow/deny preservation", flush=True)


def upgrade():
    initial, cred = app.read_state()
    assert initial["nodes"] == ["reality", "hy2", "trojan", "anytls", "tuic", "snell", "ss"]
    assert initial["hy2_hop"] == [23000, 23007] and initial["egress"] == "ipv4"
    before = rules(), fw.load(svc.LIVE), run("nft", "-nn", "list", "table", "inet", fw.NFT)
    plan = run("bash", "OneVPN.sh", *CACHE, "--plan")
    assert all(x in plan for x in ("停用协议 无", "新增协议 无", "新增端口 无", "停用端口 无"))
    run("bash", "OneVPN.sh", *CACHE)
    check()
    current, after = app.read_state()
    assert after == cred and current.pop("port_history") == sorted(initial["nodes"])
    assert current == initial
    assert before == (rules(), fw.load(svc.LIVE), run("nft", "-nn", "list", "table", "inet", fw.NFT))
    assert app.VERSION in run("onevpn", "--version")
    cli("device", "add", "phone")
    before = fixture.snapshot()
    msg = run("bash", "OneVPN.sh", "--plan", "--only", "ss,snell", ok=False)
    assert "全部失效" in msg and "可以继续" not in msg
    check(before)
    listing = run("onevpn", "device", "list")
    assert "1 / 32" in listing and "订阅配置容量" in listing and "服务配置容量" in listing
    print("PASS v2.2.0 upgrade, seven ports, hop, credentials, UFW, plan and devices")


def capacity():
    cfg, cred = app.read_state()
    assert cfg["host"] == "onevpn.test" and cfg["nodes"] == list(app.p.RECOMMENDED)
    pem = app.live_pem()
    assert not cred.get("devices")
    count = 32
    cred["devices"] = {f"d{i}": app.p.new_device(i+3) for i in range(count)}
    app.p.credentials(cfg["host"], svc.BIN / "sing-box", nodes=app.p.protocols(cfg), existing=cred)
    files = app.p.render(cfg, cred, pem["certificate"], pem["key"])
    import fcntl
    with (svc.DATA / "lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        app.activate(cfg, cred, files)
    check()
    sizes = [(svc.LIVE / name).stat().st_size for name in ("web.json", "server.json")]
    assert f"{count} / 32" in run("onevpn", "device", "list")
    print("PASS", count, "extra devices, web and core bytes", sizes, flush=True)
    before = fixture.snapshot()
    pids = run("systemctl", "show", "-p", "MainPID", svc.WEB, svc.CORE)
    assert "32 台" in run("onevpn", "device", "add", "extra", ok=False)
    # The real slot limit now comes first. Lower only this test process's
    # budget to exercise the independent byte guard during a device edit.
    with patch.object(app.p, "CREDENTIAL_LIMIT", sizes[0]), \
            patch.object(sys, "argv", ["onevpn", "device", "rotate", "d0"]):
        try:
            app.main()
        except ValueError as exc:
            assert "web.json" in str(exc) and "8 KiB" in str(exc)
        else:
            raise AssertionError("oversize accepted")
    assert pids == run("systemctl", "show", "-p", "MainPID", svc.WEB, svc.CORE)
    check(before)
    print("PASS oversize blocked with active service unchanged")


if __name__ == "__main__":
    safety()
    case = sys.argv[2]
    if case in ("failure", "kill", "edited"):
        failed_issue(case)
    else:
        {"interruption": interruption, "http": issue, "tls": lambda: issue(True), "cycle": cycle,
         "upgrade": upgrade, "capacity": capacity}[case]()
