"""Verify the default fallback policy using real local proxy transports.

SB, CADDY and MIHOMO (or CONCORD with --concord) are executable paths.
Use --quick for a shorter check interval. No network namespaces or root needed.
"""
import contextlib
import hashlib
import http.client
import http.server
import json
import os
from pathlib import Path
import ssl
import subprocess
import sys
import tempfile
import threading
import time

import yaml

import smoke
import profiles as p

IP, TARGET = smoke.IP, smoke.TARGET


class Origin(http.server.BaseHTTPRequestHandler):
    """Each listener reaches a different loopback port, identifying the real route."""

    def do_GET(self):
        self.send_response(204)
        self.send_header("X-Route", self.server.route)
        self.end_headers()

    do_HEAD = do_GET

    def log_message(self, *args):
        pass


def main(root, stack, render=None):
    env = dict(os.environ, XDG_CONFIG_HOME=str(root), XDG_DATA_HOME=str(root), APPDATA=str(root))
    log = stack.enter_context((root / "engines.log").open("wb"))

    def start(*cmd):
        proc = subprocess.Popen(cmd, env=env, cwd=root, stdout=log, stderr=log)
        stack.callback(stop, proc)
        return proc

    def stop(proc):
        if proc.poll() is None:
            proc.terminate()
            proc.wait(timeout=8)

    used = set()
    ports = {**p.PORTS, "web": smoke.pick(used)}
    for key in p.RECOMMENDED:
        ports[key] = smoke.pick(used, p.NODES[key][1])
    cfg = dict(host=IP, ports=ports, nodes=list(p.RECOMMENDED), naive=True,
               naive_port=smoke.pick(used, "tcp udp"))
    smoke.test_certificates(root, IP)
    cert, key = [(root / name).read_text() for name in ("cert.pem", "key.pem")]
    cred = p.credentials(IP, smoke.SB, smoke.OPENSSL, nodes=p.protocols(cfg))
    files = p.render(cfg, cred, cert, key)
    web = json.loads(files["web.json"])
    smoke.local_assets(web, root / "assets")
    web["apps"]["http"]["servers"]["subscription"]["listen"] = [f"{IP}:{ports['web']}"]
    (root / "web.json").write_text(json.dumps(web), encoding="utf-8")
    caddy = start(smoke.C, "run", "--config", "web.json")
    smoke.wait_ready(ports["web"], [caddy])
    server = json.loads(files["server.json"])
    entries = {v["tag"]: dict(v, listen=IP) for v in server.pop("inbounds")}
    naive = entries.pop("naive")
    # Split one port between different processes, so either transport can fail alone.
    entries["naive-https"] = dict(naive, network="tcp")
    entries["naive-quic"] = dict(naive, network="udp")
    processes = {}
    target_port = smoke.pick(used)

    def up(name):
        assert name not in processes
        processes[name] = start(smoke.SB, "run", "-c", name + ".json")

    def down(name):
        proc = processes.pop(name)
        assert proc.poll() is None
        stop(proc)

    for name, entry in entries.items():
        receiver = http.server.ThreadingHTTPServer((IP, 0), Origin)
        receiver.route = name
        threading.Thread(target=receiver.serve_forever, daemon=True).start()
        stack.callback(receiver.server_close)
        stack.callback(receiver.shutdown)
        local = {"ip_cidr": [TARGET + "/32"], "port": [target_port], "action": "route",
                 "outbound": "direct", "override_address": IP, "override_port": receiver.server_port}
        route = dict(server["route"], rules=[local, *server["route"]["rules"]])
        (root / (name + ".json")).write_text(json.dumps(dict(server, route=route, inbounds=[entry])),
                                           encoding="utf-8")
        up(name)
    smoke.wait_ready(ports["reality"], list(processes.values()))
    concord = "--concord" in sys.argv
    doc = (render(root, ports["web"], cred["token"], files["clash.yaml"])
           if render else yaml.safe_load(files["clash.yaml"]))
    ca = (root / "root.pem").read_text()
    pin = hashlib.sha256(ssl.PEM_cert_to_DER_cert(cert)).hexdigest()
    for node in doc["proxies"]:
        if node["type"] == "naive" and not concord:
            node["ca"] = ca
        elif node["type"] in ("hysteria2", "naive"):
            node["fingerprint"] = pin
    groups = doc["proxy-groups"]
    assert groups[0]["proxies"][0] == groups[1]["name"] and groups[1]["type"] == "fallback"
    assert all("DIRECT" not in g["proxies"] for g in groups[1:])
    for group in groups[1:]:
        group["url"] = f"http://{TARGET}:{target_port}/generate_204"
        if "--quick" in sys.argv:
            group["interval"] = 3
    mixed = smoke.pick(used)
    test = {"proxies": doc["proxies"], "proxy-groups": groups, "mixed-port": mixed,
            "bind-address": IP, "allow-lan": False, "rules": ["MATCH,OneVPN"],
            "tls": {"custom-certifactes": [ca]}, "log-level": "warning"}
    (root / "client.yaml").write_text(p.yaml_text(test), encoding="utf-8")
    cmd = [os.environ["CONCORD"], "run"] if concord else [smoke.M]
    client = start(*cmd, "-d", str(root), "-f", "client.yaml")
    smoke.wait_ready(mixed, [client, caddy, *processes.values()])

    def observe(expected):
        assert expected in processes
        before = time.monotonic()
        deadline = before + groups[1]["interval"] * 2 + 18
        last = None
        while time.monotonic() < deadline:
            assert all(proc.poll() is None for proc in [client, caddy, *processes.values()])
            conn = http.client.HTTPConnection(IP, mixed, timeout=3)
            try:
                conn.request("GET", f"http://{TARGET}:{target_port}/probe", headers={"Connection": "close"})
                response = conn.getresponse()
                last = response.getheader("X-Route")
                if response.status == 204 and last == expected:
                    print("PASS routed via", expected, "after", round(time.monotonic() - before, 1), "s", flush=True)
                    return
            except (OSError, http.client.HTTPException):
                pass
            finally:
                conn.close()
            time.sleep(.8)
        raise AssertionError((expected, last))

    # Probe both transports independently, including failback and a UDP outage.
    observe("naive-https")
    down("naive-https")
    observe("naive-quic")
    down("naive-quic")
    observe("reality")
    down("reality")
    observe("trojan")
    down("trojan")
    observe("hy2")
    up("reality")
    observe("reality")
    up("naive-quic")
    observe("naive-quic")
    up("naive-https")
    observe("naive-https")
    down("naive-quic")
    down("hy2")
    observe("naive-https")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as folder, contextlib.ExitStack() as cleanup:
        main(Path(folder).resolve(), cleanup)
