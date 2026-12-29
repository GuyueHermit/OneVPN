"""Local-only HY2, device and UFW validation for a disposable onevpn.test guest."""
import contextlib
import hashlib
import http.client
import http.server
import json
from pathlib import Path
import socket
import ssl
import subprocess as sp
import sys
import tempfile
import threading
import time
from unittest.mock import patch

import yaml
from deployment_vm import app, check, cli, require_lab, snapshot, svc

NS = "onevpn-test22"
HOST = "10.88.18.1"
CLIENT = "10.88.18.2"
TARGET = "192.0.2.99"


def run(*args):
    return sp.check_output(args, text=True, timeout=35)


def fetch(token, path, status=200):
    cfg = app.read_state()[0]
    conn = http.client.HTTPSConnection("onevpn.test", cfg["ports"]["web"], timeout=6)
    try:
        conn.request("GET", f"/s/{token}/{path}")
        response = conn.getresponse()
        assert response.status == status, (status, response.status)
        return response.read()
    finally:
        conn.close()


def peer(name):
    return app.read_state()[1]["devices"][name]["token"]


class Echo(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"ok")

    def log_message(self, *args):
        pass


def ready(mihomo, listeners):
    for _ in range(50):
        assert mihomo.poll() is None, "Mihomo rejected config"
        try:
            for listener in listeners:
                with socket.create_connection((listener["listen"], listener["port"]), timeout=.5) as sock:
                    sock.sendall(b"\x05\x01\x00")
                    if sock.recv(2, socket.MSG_WAITALL) != b"\x05\x00":
                        raise ConnectionError("SOCKS not ready")
            break
        except OSError:
            time.sleep(.1)
    else:
        raise RuntimeError("not all mixed listeners ready")
    # The mixed socket opens while the provider is still being initialized.
    # Never retry a data request, including the first one after reboot.
    time.sleep(.5)


def check_policy(conn, original):
    """Keep sending on one TCP connection while Caddy changes underneath it."""
    cfg, cred = original
    assert not set(cfg).intersection({"health_check", "ads", "probe", "allow_domains", "hy2_client"})
    pid = lambda service: run("systemctl", "show", "-p", "MainPID", "--value", service).strip()
    core, sock = pid(svc.CORE), conn.sock
    before = (svc.LIVE / "server.json").read_bytes()
    filenames = ["clash.yaml"] + (["mihomo-bdp.yaml"] if "hy2" in cfg["nodes"] else [])
    docs = {(t, name): fetch(t, name) for t in (cred["token"], peer("phone")) for name in filenames}
    hop = (svc.LIVE / "hop.json").read_bytes()
    redirect = run("nft", "-nn", "list", "table", "inet", app.exposure.NFT)

    def still_connected():
        conn.request("GET", "/")
        response = conn.getresponse()
        assert response.status == 200 and response.read() == b"ok"
        assert conn.sock is sock and pid(svc.CORE) == core
        assert (svc.LIVE / "server.json").read_bytes() == before

    try:
        cli("subscription", "--hy2-client", "fixed")
        still_connected()
        assert (svc.LIVE / "hop.json").read_bytes() == hop
        assert run("nft", "-nn", "list", "table", "inet", app.exposure.NFT) == redirect
        for (token, filename), before_doc in docs.items():
            expected = yaml.safe_load(before_doc)
            hy = next(x for x in expected["proxies"] if x["type"] == "hysteria2")
            assert hy.pop("hop-interval") == 30
            assert hy.pop("ports")
            assert yaml.safe_load(fetch(token, filename)) == expected
        web = pid(svc.WEB)
        cli("subscription", "--hy2-client", "fixed")
        assert pid(svc.WEB) == web
        cli("subscription", "--hy2-client", "auto")
        assert all(fetch(*key) == body for key, body in docs.items())
        still_connected()
        cli("install", "--health-check", "off")
        still_connected()
        for key in docs:
            assert len(yaml.safe_load(fetch(*key))["proxy-groups"]) == 1
        web = pid(svc.WEB)
        cli("subscription", "--health-check", "off")
        assert pid(svc.WEB) == web
        cli("subscription", "--health-check", "all", "--ads", "off", "--probe", "cloudflare")
        still_connected()
        for key in docs:
            data = yaml.safe_load(fetch(*key))
            assert "onevpn-ads" not in data["rule-providers"]
            assert data["proxy-groups"][1]["url"] == app.p.CHECK_URLS["cloudflare"]
    finally:
        cli("subscription", "--ads", "on", "--probe", "google", "--health-check", "default",
            "--hy2-client", "auto")
    still_connected()
    assert app.read_state() == original
    assert all(fetch(*key) == body for key, body in docs.items())
    print("PASS policy changes, same socket and core, unchanged retry, original main and phone restored", flush=True)


def transfer(policy=False, sweep=False):
    """The netns has only one connected route. No public DNS, probes or traffic."""
    check()
    cfg, cred = app.read_state()
    lo, hi = cfg["hy2_hop"]
    assert hi == lo + 7 and cfg["egress"] == "ipv4"
    span = f"{lo}-{hi}"
    with tempfile.TemporaryDirectory() as tmp, contextlib.ExitStack() as stack:
        run("ip", "netns", "add", NS)
        stack.callback(run, "ip", "netns", "del", NS)
        run("ip", "link", "add", "ov22s", "type", "veth", "peer", "name", "ov22c", "netns", NS)
        run("ip", "addr", "add", HOST + "/24", "dev", "ov22s")
        run("ip", "link", "set", "ov22s", "up")
        run("ip", "addr", "add", TARGET + "/32", "dev", "lo")
        stack.callback(run, "ip", "addr", "del", TARGET + "/32", "dev", "lo")
        run("ip", "-n", NS, "addr", "add", CLIENT + "/24", "dev", "ov22c")
        for dev in ("ov22c", "lo"):
            run("ip", "-n", NS, "link", "set", dev, "up")
        assert not run("ip", "-n", NS, "route", "show", "default")
        httpd = http.server.ThreadingHTTPServer((TARGET, 0), Echo)
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        stack.callback(httpd.server_close)
        stack.callback(httpd.shutdown)
        fingerprint = hashlib.sha256(ssl.PEM_cert_to_DER_cert(Path("/root/lab.crt").read_text())).hexdigest()
        nodes, listeners = [], []
        filename = "clash.yaml"
        for label, token in (("primary", cred["token"]), ("phone", peer("phone"))):
            for node in yaml.safe_load(fetch(token, filename))["proxies"]:
                if node["type"] == "naive":
                    node.update(sni="onevpn.test", ca=Path("/root/ca.crt").read_text())
                if node["type"] == "hysteria2":
                    assert node["ports"] == f"{node['port']},{span}"
                    assert node["hop-interval"] == 30
                    if label == "phone":
                        # Exclude the fixed port to make accidental direct success impossible.
                        node.update({"ports": span, "hop-interval": 30 if sweep else 5})
                if node["type"] in ("hysteria2", "tuic", "http"):
                    node["fingerprint"] = fingerprint
                node.update(server=HOST, name=label+"-"+str(len(nodes)))
                nodes.append(node)
                listeners.append({"name": "test-"+str(len(nodes)), "type": "mixed", "listen": CLIENT,
                                  "port": 15000+len(nodes), "proxy": node["name"]})
        if sweep:
            # B02. A working primary or lucky hop must not mask a hole in the range.
            hy2 = next(n for n in nodes if n["type"] == "hysteria2")
            for port in (hy2["port"], *range(lo, hi+1)):
                fixed = dict(hy2, name="fixed-" + str(port), port=port)
                del fixed["ports"], fixed["hop-interval"]
                nodes.append(fixed)
                listeners.append(dict(name="test-" + str(len(nodes)), type="mixed", listen=CLIENT,
                                      port=15000 + len(nodes), proxy=fixed["name"]))
        settings = {"proxies": nodes, "listeners": listeners, "rules": ["MATCH,REJECT"],
                    "tls": {"custom-certifactes": [Path("/root/lab.crt").read_text()]}}
        Path(tmp, "config.yaml").write_text(yaml.safe_dump(settings))
        mihomo = sp.Popen(["ip", "netns", "exec", NS, "mihomo", "-d", tmp],
                          stdout=sp.DEVNULL, stderr=sp.DEVNULL)
        stack.callback(mihomo.wait, timeout=6)
        stack.callback(mihomo.terminate)
        ready(mihomo, listeners)
        for node, listener in zip(nodes, listeners):
            conn = http.client.HTTPConnection(CLIENT, listener["port"], timeout=6)
            conn.set_tunnel(TARGET, httpd.server_port)
            with contextlib.closing(conn):
                hopping = node["name"].startswith("phone-") and node["type"] == "hysteria2"
                first = None
                for i in range(2 * node["hop-interval"] + 3 if hopping else 1):
                    if i:
                        time.sleep(1)
                    conn.request("GET", "/")
                    res = conn.getresponse()
                    assert res.status == 200 and res.read() == b"ok", node["name"]
                    if i == 0:
                        first = conn.sock
                        if policy and node is nodes[0]:
                            check_policy(conn, (cfg, cred))
                    assert first and conn.sock is first
                print("PASS", node["name"], node["type"], node.get("protocol", ""),
                      "two hop intervals" if hopping else "tunnel", flush=True)


def devices():
    token = peer("phone")
    same = fetch(peer("laptop"), "clash.yaml")
    before = fetch(token, "clash.yaml")
    cli("device", "rotate", "phone")
    assert peer("phone") != token and fetch(peer("phone"), "clash.yaml") != before
    fetch(token, "clash.yaml", 404)
    assert same == fetch(peer("laptop"), "clash.yaml")
    # Old seven-node installations include SS. Fresh installs can use HY2.
    current, original = app.read_state()
    target = "ss" if "ss" in current["nodes"] else "hy2"
    cli("rotate-node", target)
    cfg, creds = app.read_state()
    assert cfg == current
    if target == "ss":
        assert creds["ss"] != original["ss"]
        assert creds["devices"] == original["devices"]
    else:
        assert creds["pw"]["hy2"] != original["pw"]["hy2"]
        for name, previous in original["devices"].items():
            assert creds["devices"][name]["pw"]["hy2"] != previous["pw"]["hy2"]
            assert creds["devices"][name]["token"] == previous["token"]
    assert creds["token"] == original["token"] and creds["uuid"] == original["uuid"]
    for name in ("phone", "laptop"):
        token = peer(name)
        cli("device", "remove", name)
        fetch(token, "clash.yaml", 404)
    check()
    print("PASS isolated device rotation, removal and one-node rotation")


def rollback():
    check()
    before = snapshot()
    active = sorted(run("ufw", "show", "added").splitlines())
    nft = run("nft", "-nn", "list", "table", "inet", "onevpn_hy2")
    assert "lab-manual" in str(active) and "OneVPN-" in str(active)

    def fault(*args, **kwargs):
        assert "onevpn_hy2" not in run("nft", "list", "tables")
        assert len(run("ufw", "show", "added").splitlines()) < len(active)
        raise RuntimeError("after firewall change")

    with patch.object(sys, "argv", ["onevpn", "install", "--mode", "lite", "--no-hy2-hop",
                                     "--no-bbr", "--cache", "/root/cache"]), patch.object(svc, "health", fault):
        try:
            app.main()
        except RuntimeError as exc:
            assert "after firewall change" in str(exc), str(exc)
        else:
            raise AssertionError("candidate committed")
    check(before)
    assert active == sorted(run("ufw", "show", "added").splitlines())
    assert nft == run("nft", "-nn", "list", "table", "inet", "onevpn_hy2")
    print("PASS UFW and nft rollback")


if __name__ == "__main__":
    require_lab()
    if sys.argv[2:] == ["rollback"]:
        rollback()
    elif sys.argv[2:] == ["devices"]:
        devices()
    else:
        if sys.argv[2:] not in ([], ["policy"], ["sweep"]):
            sys.exit("unknown network test")
        transfer(policy=sys.argv[2:] == ["policy"], sweep=sys.argv[2:] == ["sweep"])
