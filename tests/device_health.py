"""Local multi-device / URLTest regression. No host DNS or real subscriptions."""
import concurrent.futures
import contextlib
import hashlib
import http.client
import http.server
import json
import os
import secrets
import ssl
import subprocess
import tempfile
import threading
import time
import urllib.parse
from pathlib import Path

import yaml

from dns_failover import DoH, IP, M, SB, TEST4, p, pick, test_certificates, wait_ready
from smoke import C, OPENSSL

NAME = "health.onevpn.example"
DEVICES, ROUNDS = 3, 10


class WebServer(http.server.ThreadingHTTPServer):
    request_queue_size = 32


class Origin(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_HEAD(self):
        if self.path == "/closed":
            self.close_connection = True
            return
        # A zero-millisecond response is considered a failure by the delay API.
        time.sleep(0.010)
        self.send_response(204 if self.path == "/generate_204" else 404)
        self.end_headers()

    def log_message(self, *args):
        pass


def delay(api, token, name, query, closed=False):
    conn = http.client.HTTPConnection(IP, api, timeout=6)
    base = "/proxies/" + urllib.parse.quote(name, safe="")
    headers = {"Authorization": "Bearer " + token}
    try:
        conn.request("GET", base + "/delay?" + query, headers=headers)
        r = conn.getresponse()
        result = json.loads(r.read())
        if closed:
            assert r.status == 503, (name, r.status)
        else:
            assert r.status == 200 and result["delay"] > 0, (name, r.status)
        conn.request("GET", base, headers=headers)
        last = json.loads(conn.getresponse().read())["history"][-1]
        assert (last["delay"] == 0) == closed, name
    finally:
        conn.close()


def run(root, stack):
    env = dict(os.environ, XDG_CONFIG_HOME=str(root), XDG_DATA_HOME=str(root), APPDATA=str(root))
    used = set()
    ports = {"web": pick(used), **{k: pick(used, v[1]) for k, v in p.NODES.items()}}
    settings = {"host": IP, "nodes": ["hy2", "reality", "snell", "ss"], "ports": ports,
                "egress": "ipv4", "health_check": "all"}
    test_certificates(root, IP)
    ext = root / "leaf.ext"
    ext.write_text(ext.read_text().rstrip() + ",DNS:" + NAME + "\n")
    subprocess.run([OPENSSL, "x509", "-req", "-in", "leaf.csr", "-CA", "root.pem", "-CAkey", "root.key",
                    "-set_serial", "6", "-days", "1", "-extfile", "leaf.ext", "-out", "cert.pem"],
                   cwd=root, check=True, stderr=subprocess.PIPE)
    cert = (root / "cert.pem").read_text()
    files = p.render(settings, p.credentials(IP, SB, OPENSSL, nodes=settings["nodes"]),
                     cert, (root / "key.pem").read_text())
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(root / "cert.pem", root / "key.pem")
    state = {"seen": set(), "down": set(), "stalled": set()}

    def https(handler, tag):
        httpd = WebServer((IP, pick(used)), handler)
        httpd.tag, httpd.state = tag, state
        httpd.socket = context.wrap_socket(httpd.socket, server_side=True)
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        stack.callback(httpd.server_close)
        stack.callback(httpd.shutdown)
        return httpd.server_port

    def start(folder, command, port):
        proc = subprocess.Popen(command, cwd=folder, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        stack.callback(proc.wait, timeout=6)
        stack.callback(proc.terminate)
        wait_ready(port, [proc])

    origin = https(Origin, "origin")
    doh, client_doh = https(DoH, "server"), https(DoH, "client")
    # Keep Caddy for REALITY. Resolve via the loopback DoH stub, then map
    # only the documentation address to our origin.
    web = json.loads(files["web.json"])
    web["apps"]["http"]["servers"]["subscription"]["listen"] = [f"{IP}:{ports['web']}"]
    (root / "web.json").write_text(json.dumps(web))
    start(root, [C, "run", "--config", "web.json"], ports["web"])
    cfg = json.loads(files["server.json"])
    for entry in cfg["inbounds"]:
        entry["listen"] = IP
    for s in cfg["dns"]["servers"]:
        s.update(server=IP, server_port=doh, tls={"enabled": True, "certificate_path": str(root / "root.pem")})
    cfg["route"]["rules"].extend([{"ip_cidr": [TEST4 + "/32"], "port": [origin],
                                   "action": "route", "outbound": "direct", "override_address": IP},
                                  {"action": "reject"}])
    (root / "local.json").write_text(json.dumps(cfg))
    start(root, [SB, "run", "-c", "local.json"], ports["reality"])
    profile = yaml.safe_load(files["clash.yaml"])
    assert not profile["ipv6"] and not profile["dns"]["ipv6"]
    nodes = profile["proxies"]
    assert {n["type"] for n in nodes} == {"hysteria2", "snell", "ss", "vless"}
    for n in nodes:
        if n["type"] == "hysteria2":
            n["fingerprint"] = hashlib.sha256(ssl.PEM_cert_to_DER_cert(cert)).hexdigest()
    check = profile["proxy-groups"][1]
    query = urllib.parse.urlencode({"url": f"https://{NAME}:{origin}/generate_204",
                                    "expected": check["expected-status"], "timeout": check["timeout"]})
    for overlay in (False, True):
        clients = []
        for i in range(DEVICES):
            folder = root / f"{overlay}-{i}"
            folder.mkdir()
            api, token = pick(used), secrets.token_hex(16)
            client = {"external-controller": f"{IP}:{api}", "secret": token, "unified-delay": True,
                      "ipv6": overlay, "proxies": nodes, "rules": ["MATCH,REJECT"],
                      "tls": {"custom-certifactes": [(root / "root.pem").read_text()]},
                      "dns": {"enable": True, "ipv6": overlay, "enhanced-mode": "fake-ip",
                              "nameserver": [f"https://{IP}:{client_doh}/dns-query"]}}
            (folder / "config.yaml").write_text(p.yaml_text(client), encoding="utf-8")
            start(folder, [M, "-d", str(folder)], api)
            clients.append((api, token))
        with concurrent.futures.ThreadPoolExecutor(DEVICES * len(nodes)) as pool:
            for i in range(ROUNDS + 1):
                closed = i == ROUNDS // 2
                test = query.replace("generate_204", "closed") if closed else query
                jobs = [pool.submit(delay, api, token, node["name"], test, closed)
                        for api, token in clients for node in nodes]
                for job in jobs:
                    job.result()
        assert state["seen"] == {"server"}, state["seen"]
        print("client IPv6", overlay, "devices", DEVICES, "URLTest OK", DEVICES * ROUNDS * len(nodes),
              "forced disconnects detected", DEVICES * len(nodes))


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp, contextlib.ExitStack() as stack:
        run(Path(tmp).resolve(), stack)
