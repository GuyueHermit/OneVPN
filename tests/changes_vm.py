"""B01/B02/B04/B06. Only for the onevpn.test disposable QEMU lab."""
import contextlib
import fcntl
import json
import os
from pathlib import Path
import secrets
import signal
import socket
import ssl
import subprocess as sp
import sys
import tempfile
import time
from unittest.mock import patch

from deployment_vm import app, check, cli, d, require_lab, snapshot, svc
from network_vm import fetch, peer, run, transfer
import identity_vm as identity
from patch_vm import CACHE, rules, safety, fw, run as command

LAB = Path("/root/changes-test.json")
ORDER = svc.UNITS / (d.GUARD.name + ".d") / "lab-order.conf"
GATE = svc.UNITS / "onevpn-lab-gate.service"
HOP = "onevpn-hop.service"
CHANGES = {"policy": ["subscription", "--ads", "off"], "ipv6": ["subscription", "--client-ipv6", "dual"],
           "link": ["rotate-link"], "challenge": None}


def interrupted(kind):
    def die(*unused, **kwargs):
        assert d.JOURNAL.exists()
        record = json.loads(d.JOURNAL.read_text())
        assert record.get("web_only") if kind != "challenge" else "challenge" in record
        d.ctl("stop", d.GUARD.name)
        os.kill(os.getpid(), signal.SIGKILL)

    if kind == "challenge":
        assert not fw.matches(rules(), "80/tcp")
        with (svc.DATA / "lock").open() as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            with d.challenge({"80/tcp": "OneVPN-" + secrets.token_hex(8)}):
                assert fw.matches(rules(), "80/tcp")
                die()
    else:
        with patch.object(sys, "argv", ["onevpn", *CHANGES[kind]]), patch.object(svc, "health", die):
            app.main()


def stage(kind, order):
    assert kind in CHANGES and order in ("hop-first", "recover-first")
    check()
    assert "lab-ssh" in str(rules()) and not GATE.exists() and not ORDER.exists() and not LAB.exists()
    before = snapshot()
    assert fw.nft_owned(fw.load(svc.LIVE)["hop"])
    proc = sp.run([sys.executable, "-B", __file__, "--disposable-qemu", "interrupt", kind],
                  timeout=120, capture_output=True)
    assert proc.returncode == -signal.SIGKILL and d.JOURNAL.exists()
    d.ctl("is-enabled", "--quiet", d.GUARD.name)
    if order == "hop-first":
        # Keep the production units intact. Let the hop condition see the journal first.
        ORDER.parent.mkdir()
        ORDER.write_text("[Unit]\nAfter=" + HOP + "\n")
    else:
        # Delay hop processing until recovery has restored the table. Do not block
        # the core waiting for the final health check, which itself requires the core.
        GATE.write_text("[Unit]\nBefore=" + HOP + "\nAfter=" + d.GUARD.name +
                        "\n[Service]\nType=oneshot\nRemainAfterExit=yes\n"
                        "ExecStart=/bin/sh -ec 'for i in $(seq 1 300); do "
                        "nft list table inet onevpn_hy2 >/dev/null 2>&1 && exit 0; sleep 0.1; done; exit 1'\n"
                        "[Install]\nWantedBy=multi-user.target\n")
        d.ctl("enable", GATE.name)
    d.atomic(LAB, json.dumps(dict(kind=kind, order=order, before=before,
                                  boot=Path("/proc/sys/kernel/random/boot_id").read_text())))
    print("Armed", kind, order)


def verify():
    data = json.loads(LAB.read_bytes())
    assert data["boot"] != Path("/proc/sys/kernel/random/boot_id").read_text()
    for _ in range(450):
        if not d.TX.exists():
            break
        time.sleep(.2)
    assert not d.TX.exists() and not fw.matches(rules(), "80/tcp")
    if data["order"] == "hop-first":
        assert run("systemctl", "show", "-p", "ConditionResult", "--value", HOP).strip() == "no"
        ORDER.unlink()
        ORDER.parent.rmdir()
    else:
        d.ctl("is-active", "--quiet", GATE.name)
        d.ctl("disable", "--now", GATE.name)
        GATE.unlink()
    d.ctl("daemon-reload")
    check(tuple(data["before"]))
    assert fw.nft_owned(fw.load(svc.LIVE)["hop"])
    state = lambda: (run("nft", "-nn", "list", "table", "inet", fw.NFT),
                     run("systemctl", "show", svc.CORE, svc.WEB, "-p", "MainPID"))
    previous = state()
    assert d.recover() is False
    d.ctl("start", HOP)
    assert previous == state()
    LAB.unlink()
    print("PASS pending transaction across boot, verified twice", data["kind"], data["order"], flush=True)
    transfer(sweep=True)


def collision():
    check()
    current = fw.load(svc.LIVE)["hop"]
    assert fw.nft_owned(current)
    before = snapshot()
    with (svc.DATA / "lock").open() as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        d.TX.mkdir(mode=0o700)
        d.arm({"challenge": {}})
        d.ctl("stop", d.GUARD.name)
        fw.redirect(current, None)
        run("nft", "create", "table", "inet", fw.NFT)
        try:
            try:
                d.recover()
            except RuntimeError as exc:
                assert "同名" in str(exc)
            else:
                raise AssertionError("conflicting redirect accepted")
            assert d.JOURNAL.exists() and fw.nft_present() and not fw.nft_owned(current)
        finally:
            # This fixture alone created an empty table. Leave anything else untouched.
            assert " ".join(run("nft", "list", "table", "inet", fw.NFT).split()) == "table inet " + fw.NFT + " { }"
            run("nft", "delete", "table", "inet", fw.NFT)
        assert d.recover() and fw.nft_owned(current)
    check(before)
    print("PASS preserved unrelated table and journal, retried after conflict resolved")


def processes():
    return run("systemctl", "show", svc.CORE, svc.WEB, "-p", "MainPID,InvocationID")


def egress():
    check()
    old_cfg, old_cred = app.read_state()
    for family in ("ipv4", "ipv6", "dual"):
        cli("egress", family)
        cfg, cred = app.read_state()
        assert cfg["egress"] == family and cred == old_cred
        baseline = snapshot(), processes()
        node = identity.hy2(identity.profiles()["main"])
        with identity.sessions([node], ipv6=family == "ipv6") as clients:
            conn = clients[0]
            assert identity.send(conn)
            sock = conn.sock
            for _ in range(2):
                cli("egress", family)
                assert identity.send(conn) and conn.sock is sock
                assert (snapshot(), processes()) == baseline
        print("PASS egress same connection, credentials, paths, web and core", family, flush=True)
    cli("egress", old_cfg["egress"])
    before = snapshot()
    try:
        d.ctl("stop", svc.CORE)
        for args in (["check"], ["egress", old_cfg["egress"]]):
            assert "无需" not in command(svc.CLI, *args, ok=False)
    finally:
        d.ctl("start", svc.CORE)
    check(before)
    print("PASS repeated egress refused with stopped core")


def loaded():
    check()
    cfg, cred = app.read_state()
    old = identity.hy2(identity.profiles()["main"])
    with (svc.DATA / "lock").open() as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        app.p.forget_node(cred, "hy2")
        app.p.credentials(cfg["host"], svc.BIN / "sing-box", nodes=app.p.protocols(cfg), existing=cred)
        pem = app.live_pem()
        for name, body in app.p.render(cfg, cred, pem["certificate"], pem["key"]).items():
            d.atomic(svc.LIVE / name, body)
        d.atomic(svc.LIVE / "state.json", json.dumps(dict(settings=cfg, credentials=cred, schema=1), indent=2))
        svc.validate(svc.LIVE)
        d.ctl("restart", svc.WEB)
    assert svc.runtime_state(svc.CORE) == ("stale", "credential")
    assert svc.runtime_state(svc.WEB) == ("ok", "match")
    for _ in range(100):
        try:
            socket.create_connection(("127.0.0.1", cfg["ports"]["web"]), timeout=.2).close()
            break
        except OSError:
            time.sleep(.05)
    live = identity.hy2(identity.profiles()["main"])
    identity.verify([old], [live])
    original = processes()
    for args in (["check"], ["renew"], ["egress", cfg["egress"]]):
        report = command(svc.CLI, *args, ok=False)
        assert "凭据" in report and "无需重启" not in report
        assert all(x not in report for x in (old["password"], live["password"], cred["token"]))
        assert processes() == original
    d.ctl("restart", svc.CORE)
    cli("renew")
    check()
    identity.verify([live], [old])
    print("PASS same ports, stale loaded credentials rejected by check, renew and egress, new connections reversed")


def fresh_certificate(*, expect_ufw=True):
    cfg = app.read_state()[0]
    assert cfg["cert"] == "/root/lab.crt" and cfg["key"] == "/root/lab.key"
    with tempfile.TemporaryDirectory() as folder:
        csr, cert, key = (Path(folder, n) for n in ("request.csr", "issued.crt", "new.key"))
        command("openssl", "req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
                "-subj", "/CN=onevpn.test", "-addext", "subjectAltName=DNS:onevpn.test,DNS:alt.onevpn.test,"
                "DNS:tls.onevpn.test,IP:192.0.2.18", "-out", csr, "-keyout", key)
        command("openssl", "x509", "-req", "-in", csr, "-days", "8", "-CA", "/root/ca.crt", "-CAkey",
                "/root/ca.key", "-copy_extensions", "copy", "-set_serial", str(secrets.randbits(120)), "-out", cert)
        leaf = ssl.PEM_cert_to_DER_cert(cert.read_text())
        assert leaf != ssl.PEM_cert_to_DER_cert(app.live_pem()["certificate"])
        d.atomic(Path(cfg["key"]), key.read_text())
        d.atomic(Path(cfg["cert"]), cert.read_text())
    report = command(svc.CLI, "renew")
    if expect_ufw:
        assert "UFW" in report
    with socket.create_connection(("127.0.0.1", cfg["ports"]["web"]), timeout=5) as tcp:
        with ssl.create_default_context().wrap_socket(tcp, server_hostname=cfg["host"]) as conn:
            assert conn.getpeercert(binary_form=True) == leaf


def drift(kind):
    assert kind in ("edited", "disabled")
    check()
    cfg, cred = app.read_state()
    old = identity.profiles()
    assert set(old) == {"main", "phone", "laptop"}
    key = str(cfg["ports"]["anytls" if "anytls" in cfg["nodes"] else "trojan"]) + "/tcp"
    tag = fw.load(svc.LIVE)["ufw"][key]
    assert fw.owned(rules(), key, tag)
    if kind == "edited":
        command("ufw", "allow", key, "comment", "lab-changed")
    else:
        command("ufw", "--force", "disable")
    def state():
        return sorted(run("ufw", "show", "added").splitlines()), run("ufw", "status").splitlines()[0]
    before = state()
    try:
        fresh_certificate()
        assert app.read_state() == (cfg, cred)
        identity.verify(old["main"] + old["phone"] + old["laptop"])
        print("PASS UFW", kind, "renewed verified HTTPS leaf, original identities", flush=True)
        phone, laptop = peer("phone"), peer("laptop")
        cli("device", "rotate", "phone")
        fetch(phone, "clash.yaml", 404)
        current = identity.profiles()
        assert current["laptop"] == old["laptop"] and peer("laptop") == laptop
        assert current["main"] == old["main"]
        identity.verify(current["phone"] + old["laptop"], old["phone"])
        cli("device", "remove", "laptop")
        fetch(laptop, "clash.yaml", 404)
        identity.verify(current["phone"] + current["main"], old["laptop"])
        print("PASS UFW", kind, "revoked links and all old device transports, unaffected peer alive", flush=True)
        first = app.read_state()[1]["token"]
        cli("rotate-link")
        fetch(first, "clash.yaml", 404)
        after_link = identity.profiles()
        assert after_link["main"] == current["main"] and after_link["phone"] == current["phone"]
        identity.verify(after_link["main"])
        cli("rotate-node", "hy2")
        rotated = identity.profiles()
        identity.verify([identity.hy2(v) for v in rotated.values()],
                        [identity.hy2(v) for v in after_link.values()])
        for name in rotated:
            other = lambda nodes: [n for n in nodes if n["type"] != "hysteria2"]
            assert other(rotated[name]) == other(after_link[name])
        last_tokens = (app.read_state()[1]["token"], peer("phone"))
        cli("rotate-all")
        for token in last_tokens:
            fetch(token, "clash.yaml", 404)
        final = identity.profiles()
        identity.verify(final["main"] + final["phone"], rotated["main"] + rotated["phone"])
        assert state() == before and not d.JOURNAL.exists()
        assert "UFW" in command(svc.CLI, "check", ok=False)
        print("PASS UFW", kind, "link-only, HY2, rotate-all and drift still reported", flush=True)
    finally:
        if kind == "edited":
            command("ufw", "allow", key, "comment", tag)
        else:
            command("ufw", "--force", "enable")
    check()
    cli("device", "add", "laptop")
    check()


def missing():
    check()
    cfg, _ = app.read_state()
    key = str(cfg["ports"]["anytls" if "anytls" in cfg["nodes"] else "trojan"]) + "/tcp"
    tag = fw.load(svc.LIVE)["ufw"][key]
    assert fw.owned(rules(), key, tag)
    command("ufw", "--force", "delete", "allow", key, "comment", tag)
    before = rules(), snapshot()
    assert not fw.matches(before[0], key)
    def fail(*unused, **kwargs):
        new = fw.load(svc.LIVE)["ufw"][key]
        assert new != tag and fw.owned(rules(), key, new)
        raise RuntimeError("after repair")
    args = [str(svc.CLI), "install", "--ufw", *CACHE]
    with patch.object(sys, "argv", args), patch.object(svc, "health", fail), patch.dict(os.environ):
        try:
            app.main()
        except RuntimeError as exc:
            assert str(exc) == "after repair"
        else:
            raise AssertionError("bad candidate committed")
    assert not d.JOURNAL.exists() and (rules(), snapshot()) == before
    assert "UFW" in command(svc.CLI, "check", ok=False)
    cli("device", "list")
    command(*args)
    check()
    assert fw.owned(rules(), key, fw.load(svc.LIVE)["ufw"][key])
    print("PASS repaired UFW rollback restored prior gap, closed transaction and second install healthy")


def main():
    require_lab()
    safety()
    action, *opts = sys.argv[2:]
    {"stage": stage, "verify": verify, "interrupt": interrupted, "collision": collision,
     "egress": egress, "loaded": loaded, "drift": drift, "missing": missing}[action](*opts)


if __name__ == "__main__":
    main()
