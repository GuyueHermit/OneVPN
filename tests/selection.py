"""Exercise automatic failover and check that manual nodes stay idle."""
import contextlib
import http.client
import http.server
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import profiles

IP = "127.0.0.1"


class Handler(http.server.BaseHTTPRequestHandler):
    def setup(self):
        self.server.contacted.set()
        super().setup()

    def log_message(self, *args):
        pass

    def do_CONNECT(self):
        if self.server.delay is None:
            return
        time.sleep(self.server.delay)
        try:
            self.connection.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
        except ConnectionError:
            # A slow health probe can still be pending on engine shutdown.
            return
        self.close_connection = False

    def do_GET(self):
        if self.server.delay is None:
            return
        time.sleep(self.server.delay)
        self.send_response(204)
        self.send_header("X-Test-Proxy", self.server.label)
        self.end_headers()

    do_HEAD = do_GET


def free_port():
    with socket.socket() as s:
        s.bind((IP, 0))
        return s.getsockname()[1]


def main(folder):
    with contextlib.ExitStack() as stack:
        servers, nodes = [], []
        keys = {"A": "reality", "B": "hy2", "C": "ss", "D": "snell"}
        for label, delay in (("A", .13), ("B", .006), ("C", 0), ("D", 0)):
            server = http.server.ThreadingHTTPServer((IP, 0), Handler)
            server.label, server.delay = label, delay
            server.contacted = threading.Event()
            threading.Thread(target=server.serve_forever, daemon=True).start()
            stack.callback(server.server_close)
            stack.callback(server.shutdown)
            nodes.append({"name": profiles.NODES[keys[label]][2], "server": IP,
                          "port": server.server_port, "type": "http"})
            servers.append(server)

        mobile = "--shadowrocket" in sys.argv
        cfg = (profiles.shadowrocket_profile(dict(zip(keys.values(), nodes)), "Test")
               if mobile else profiles.profile(nodes))
        # Keep Steam rules and remove only the remote dependencies.
        del cfg["dns"]
        cfg["rule-providers"] = {k: v for k, v in cfg["rule-providers"].items() if v["type"] == "inline"}
        cfg["rule-providers"][profiles.AD_RULESET] = {
            "type": "inline", "behavior": "domain", "payload": ["ads.invalid"]}
        cfg["rules"] = [*profiles.priority_rules(inline=not mobile), "MATCH,OneVPN"]
        manual, stable, fast = cfg["proxy-groups"]
        for group in (stable, fast):
            group.update(interval=1, url="http://192.0.2.1/generate_204")
        auto = stable
        api, mixed = free_port(), free_port()
        while mixed == api:
            mixed = free_port()
        secret = secrets.token_hex(20)
        cfg.update({"external-controller": IP + ":" + str(api), "secret": secret, "mixed-port": mixed})
        path = folder / "selection.yaml"
        path.write_text(profiles.yaml_text(cfg), encoding="utf-8")
        with (folder / "selection.log").open("wb") as log:
            engine = [os.environ["CONCORD"], "run"] if "--concord" in sys.argv else [os.getenv("MIHOMO", "mihomo")]
            proc = subprocess.Popen([*engine, "-d", str(folder), "-f", str(path)],
                                    cwd=folder, stdout=log, stderr=log)
            try:
                def selected(group):
                    conn = http.client.HTTPConnection(IP, api, timeout=2)
                    try:
                        conn.request("GET", "/proxies/" + urllib.parse.quote(group),
                                     headers={"Authorization": "Bearer " + secret})
                        return json.load(conn.getresponse())["now"]
                    finally:
                        conn.close()

                def routed(host, target):
                    conn = http.client.HTTPConnection(IP, mixed, timeout=3)
                    try:
                        conn.request("GET", f"http://{host}/check")
                        response = conn.getresponse()
                        return response.status == 204 and response.getheader("X-Test-Proxy") == target
                    finally:
                        conn.close()

                def wait(target):
                    deadline = time.monotonic() + 22
                    while time.monotonic() < deadline:
                        if proc.poll() is not None:
                            raise RuntimeError("Mihomo startup failed")
                        try:
                            expected = ("Test " if mobile else "") + profiles.NODES[keys[target]][2]
                            # Reading the controller alone does not activate a lazy group.
                            if (routed("192.0.2.1", target) and selected("OneVPN") == auto["name"]
                                    and selected(auto["name"]) == expected
                                    and routed("store.steampowered.com", target)):
                                print("Default and Steam routes selected", target, flush=True)
                                return
                        except (OSError, http.client.HTTPException):
                            pass
                        time.sleep(.3)
                    raise RuntimeError("Automatic routing did not switch to " + target)

                wait("A")
                servers[0].delay = None
                wait("B")
                servers[0].delay = .13
                wait("A")
                conn = http.client.HTTPConnection(IP, api, timeout=3)
                conn.request("PUT", "/proxies/OneVPN", json.dumps({"name": fast["name"]}),
                             {"Authorization": "Bearer " + secret, "Content-Type": "application/json"})
                assert conn.getresponse().status == 204
                conn.close()
                auto = fast
                wait("B")
                servers[1].delay = None
                wait("A")
                servers[1].delay = .006
                wait("B")
                assert all(s.contacted.is_set() for s in servers[:2])
                assert not any(s.contacted.is_set() for s in servers[2:])
                print("No connections to the two manual-only test endpoints.")
            except Exception:
                print((folder / "selection.log").read_text(encoding="utf-8", errors="replace")[-1600:])
                raise
            finally:
                proc.terminate()
                proc.wait(timeout=6)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        main(Path(tmp).resolve())
