"""B07–B09. Verify live UDP observations and HTTPS endpoint migration in the disposable guest."""
import http.client
from pathlib import Path
import re
import socket
import ssl
import subprocess as sp
import sys
import tempfile

from deployment_vm import app, check, perf, require_lab, snapshot, svc
from patch_vm import CACHE, run, safety


def stats():
    check()
    for flags in (["--only", "reality,naive"], ["--only", "reality"], ["--mode", "full"],
                  ["--mode", "recommended", "--hy2-hop", "auto"]):
        run("bash", "OneVPN.sh", *CACHE, *flags, "--ufw")
        check()
        cfg, _ = app.read_state()
        sockets = svc.service_sockets(svc.CORE)
        table = svc.proc_ports()
        udp = {p: name for (net, p), name in svc.ports_for(cfg).items() if net == "udp"}
        rows = perf.udp_observations(cfg)
        assert {r["port"] for r in rows} == set(udp)
        assert all(r["owner"] == "owned" for r in rows)
        for r in rows:
            assert sockets.intersection(table["udp", r["port"]])
            # Compare the memory counters with an independently filtered ss query.
            lines = run("ss", "-HulnmeO", "-" + str(r["family"]), "sport", "=", str(r["port"]))
            match = re.search(r"skmem:\(r(\d+),rb(\d+),t(\d+),tb(\d+),[^)]*?,d(\d+)\)", lines)
            assert match and [int(v) for v in match.groups()] == [r[k] for k in
                                                                 ("rx", "rx_limit", "tx", "tx_limit", "drops")]
        status = perf.transports(cfg)
        assert status["client_transport"] == "unknown" and not status["web_h3"]
        if cfg.get("naive_port"):
            assert status["naive_https"] == status["naive_quic"] == "owned"
            assert "Naive QUIC" in status["quic"] and "Naive QUIC" in run(svc.CLI, "performance")
        else:
            assert not rows and not status["quic"]
        print("PASS", flags[1], "UDP limits, queue and drops", sorted(udp.values()), flush=True)


def migrate():
    check()
    initial, ids = app.read_state()
    assert ids["devices"] and initial.get("cert")
    tokens = [ids["token"], *[obj["token"] for obj in ids["devices"].values()]]
    # These two anycast addresses pass Python's public IPv4 input validation.
    # They exist here only as certificate SANs. Every TLS connection below is
    # explicitly made to 127.0.0.1, never to the named IP or an external service.
    web = initial["ports"]["web"]
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        cert, key, csr = [root / n for n in ("example.crt", "example.key", "example.csr")]
        run("openssl", "req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
            "-subj", "/CN=onevpn.test", "-addext",
            "subjectAltName=DNS:onevpn.test,DNS:alt.onevpn.test,IP:192.0.0.9,IP:192.0.0.10",
            "-out", csr, "-keyout", key)
        run("openssl", "x509", "-req", "-in", csr, "-days", "7", "-CA", "/root/ca.crt", "-CAkey",
            "/root/ca.key", "-copy_extensions", "copy", "-set_serial", "31009", "-out", cert)
        port = next(n for n in range(20000, 22000) if svc.bindable("tcp", n) and n not in app.hop_ports(initial))
        cases = [("alt.onevpn.test", web), ("alt.onevpn.test", port), ("192.0.0.9", port),
                 ("192.0.0.10", port), ("onevpn.test", web)]
        previous_host = initial["host"]
        for host, number in cases:
            old = snapshot()
            crt, private = (initial["cert"], initial["key"]) if host == initial["host"] else (cert, key)
            command = ["bash", "OneVPN.sh", *CACHE, "--host", host, "--port", f"web={number}", "--ufw",
                       "--cert", crt, "--key", private]
            plan = run(*command, "--plan")
            assert snapshot() == old and not any(t in plan for t in tokens)
            output = run(*command)
            for text in (plan, output):
                assert "设备名" in text and "重新导入" in text and "链接保持不变" not in text
            cfg, creds = app.read_state()
            assert cfg["host"] == host and cfg["ports"]["web"] == number
            if previous_host != host:
                # OpenVPN identities belong to a single host, including a dormant
                # identity left by a previously enabled full installation.
                old_vpn = ids.pop("ovpn", None)
                if "ovpn" in initial["nodes"]:
                    current = creds["ovpn"]
                    assert current["server.crt"] != old_vpn["server.crt"]
                    assert current["client.crt"] != old_vpn["client.crt"]
                    names = sp.run(["openssl", "x509", "-noout", "-ext", "subjectAltName"],
                                   text=True, input=current["server.crt"], capture_output=True,
                                   timeout=5, check=True).stdout
                    assert names.splitlines()[-1].strip() == ("IP Address:" if app.p.is_ip(host) else "DNS:") + host
                    assert all("重新导入 client.ovpn" in text for text in (plan, output))
                    ids["ovpn"] = current
                elif old_vpn:
                    assert "ovpn" not in creds and not (svc.LIVE / "client.ovpn").exists()
                    print("PASS retired dormant OpenVPN identity on host change", flush=True)
            else:
                assert all("重新导入 client.ovpn" not in text for text in (plan, output))
            assert creds == ids
            previous_host = host
            assert all(cfg["ports"][n] == initial["ports"][n] for n in cfg["nodes"])
            check()
            for token in tokens:
                with socket.create_connection(("127.0.0.1", number), timeout=5) as tcp:
                    with ssl.create_default_context().wrap_socket(tcp, server_hostname=host) as tls:
                        tls.sendall(f"GET /s/{token}/clash.yaml HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode())
                        reply = http.client.HTTPResponse(tls)
                        reply.begin()
                        assert reply.status == 200 and host.encode() in reply.read()
            print("PASS address and port migration", cases.index((host, number)) + 1, flush=True)
    assert app.read_state() == (initial, ids)
    check()


if __name__ == "__main__":
    require_lab()
    safety()
    {"stats": stats, "migrate": migrate}[sys.argv[2]]()
