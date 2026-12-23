"""Optional local ACME integration test. Only talks to a loopback Pebble test CA."""
import http.client
import http.server
import json
import os
from pathlib import Path
import socket
import ssl
import subprocess
import sys
import threading
import tempfile
import time
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import certs
from certs import acme_args, acme_env


class DelayedChain(http.server.BaseHTTPRequestHandler):
    """Local ACME fixture: the first alternate-chain fetch for each order is missing."""
    def log_message(self, *args):
        pass

    def handle_request(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        if self.path == "/order-plz":
            self.server.orders += 1
        if self.path.startswith("/certZ/") and "/alternate/" not in self.path:
            self.server.primary_fetches += 1
            if self.server.primary_fetches == 1:
                time.sleep(12)
        if self.path.startswith("/certZ/") and "/alternate/" in self.path:
            attempts = self.server.attempts
            attempts[self.path] = attempts.get(self.path, 0) + 1
            if attempts[self.path] == 1:
                data = json.dumps({"detail": "Certificate not found", "status": 404,
                                   "type": "urn:ietf:params:acme:error:malformed"}).encode()
                self.send_response(404)
                self.send_header("Content-Type", "application/problem+json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
                return
        # Only forward to this test's loopback Pebble instance.
        conn = http.client.HTTPSConnection("127.0.0.1", self.server.pebble,
                                          timeout=15, context=self.server.backend_tls)
        try:
            conn.request(self.command, self.path, body, dict(self.headers))
            resp = conn.getresponse()
            data = resp.read()
            self.send_response_only(resp.status)
            for name, value in resp.getheaders():
                if name.lower() not in {"transfer-encoding", "content-length", "connection"}:
                    self.send_header(name, value)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
        finally:
            conn.close()

    do_GET = do_POST = do_HEAD = handle_request


def port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def test(folder):
    lego = os.getenv("LEGO", "lego")
    pebble = os.getenv("PEBBLE", "pebble")
    openssl = os.getenv("OPENSSL", "openssl")
    subprocess.run([openssl, "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                    "-nodes", "-days", "1", "-subj", "/CN=localhost", "-addext", "basicConstraints=CA:TRUE",
                    "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1", "-keyout", "key.pem", "-out", "cert.pem"],
                   cwd=folder, check=True, stderr=subprocess.PIPE)
    api, management, http_port, tls_port = port(), port(), port(), port()
    config = {"pebble": {"listenAddress": f"127.0.0.1:{api}",
              "managementListenAddress": f"127.0.0.1:{management}",
              "certificate": "cert.pem", "privateKey": "key.pem", "httpPort": http_port, "tlsPort": tls_port,
              "keyAlgorithm": "ecdsa", "profiles": {
                  "default": {"description": "Standard cert", "validityPeriod": 7776000},
                  "shortlived": {"description": "Short-lived IP cert", "validityPeriod": 576000}}}}
    (folder / "pebble.json").write_text(json.dumps(config))
    env = {**acme_env(), "PEBBLE_VA_NOSLEEP": "1", "PEBBLE_WFE_NONCEREJECT": "0",
           "PEBBLE_ALTERNATE_ROOTS": "1",
           "LEGO_CA_CERTIFICATES": str(folder / "cert.pem"), "NO_PROXY": "127.0.0.1,localhost"}
    fixture = http.server.ThreadingHTTPServer(("127.0.0.1", 0), DelayedChain)
    fixture.pebble, fixture.orders, fixture.attempts = api, 0, {}
    fixture.primary_fetches = 0
    fixture.backend_tls = ssl.create_default_context(cafile=str(folder / "cert.pem"))
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(str(folder / "cert.pem"), str(folder / "key.pem"))
    fixture.socket = tls.wrap_socket(fixture.socket, server_side=True)
    threading.Thread(target=fixture.serve_forever, daemon=True).start()
    with (folder / "ca.log").open("wb") as log:
        proc = subprocess.Popen([pebble, "-config", "pebble.json"], cwd=folder, env=env, stdout=log, stderr=log)
        try:
            for _ in range(100):
                try:
                    socket.create_connection(("127.0.0.1", api), .3).close()
                    break
                except OSError:
                    time.sleep(.1)
            if proc.poll() is not None:
                raise RuntimeError("Pebble exited")
            for host, method in (("127.0.0.1", "http"), ("localhost", "http"),
                                 ("127.0.0.1", "tls"), ("localhost", "tls")):
                settings = {"host": host, "challenge": method}
                store = folder / method
                cmd = acme_args(settings, lego, store)
                cmd[cmd.index("letsencrypt")] = f"https://127.0.0.1:{fixture.server_port}/dir"
                addr = "[::1]" if host == "localhost" and socket.getaddrinfo(host, 80)[0][0] == socket.AF_INET6 else "127.0.0.1"
                cmd.extend([f"--{method}.address", f"{addr}:{http_port if method == 'http' else tls_port}"])
                def issue(*extra):
                    with patch.object(certs, "acme_args", return_value=[*cmd, *extra]), \
                         patch.object(certs, "acme_env", return_value=env):
                        chain, key = certs.obtain(settings, lego, store)
                        assert "PRIVATE KEY" in key and "CERTIFICATE" in chain
                        return chain
                previous = fixture.orders
                first = issue()
                assert first == issue()
                assert fixture.orders == previous + 1
                assert first != issue("--renew-force")
                assert fixture.orders == previous + 2
                print(host, method, "ACME issue, reuse, forced renewal OK")
            assert len(fixture.attempts) == fixture.orders == 8, (fixture.attempts, fixture.orders)
            assert set(fixture.attempts.values()) == {2}
            assert fixture.primary_fetches == fixture.orders
            print("8 orders, 8 transient alternate-chain 404s recovered, no duplicate orders")
        except Exception:
            print((folder / "ca.log").read_text(encoding="utf-8", errors="replace")[-1500:])
            raise
        finally:
            fixture.shutdown()
            fixture.server_close()
            proc.terminate()
            proc.wait(8)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        test(Path(tmp).resolve())
