"""Run slow loopback TLS and a real delayed child under a short outer health budget."""
from contextlib import contextmanager
import os
from pathlib import Path
import shutil
import socket
import ssl
import subprocess as sp
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

import services as svc


class Deadlines(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        openssl = os.getenv("OPENSSL") or shutil.which("openssl")
        if not openssl:
            raise unittest.SkipTest("OpenSSL unavailable")
        cls.server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        with tempfile.TemporaryDirectory() as tmp:
            sp.run([openssl, "req", "-new", "-x509", "-newkey", "ec", "-pkeyopt",
                    "ec_paramgen_curve:prime256v1", "-nodes", "-days", "1", "-subj", "/CN=fixture.test",
                    "-addext", "subjectAltName=DNS:fixture.test", "-addext", "basicConstraints=critical,CA:TRUE",
                    "-keyout", "key.pem", "-out", "cert.pem"], capture_output=True, check=True, cwd=tmp)
            cls.server.load_cert_chain(Path(tmp)/"cert.pem", Path(tmp)/"key.pem")
            cls.client = ssl.create_default_context(cafile=str(Path(tmp)/"cert.pem"))

    @contextmanager
    def serve(self, stage):
        stop = threading.Event()
        seen, sent, errors = [], [], []
        header = b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\nX-Reply: " + b"h"*100 + b"\r\n\r\n"
        body = b"x"*100

        def respond():
            try:
                with listener.accept()[0] as conn:
                    conn.settimeout(3)
                    if stage == "handshake":
                        seen.append(bool(conn.recv(1)))
                        stop.wait(4)
                        return
                    with self.server.wrap_socket(conn, server_side=True) as tls:
                        data = b""
                        while b"\r\n\r\n" not in data:
                            part = tls.recv(4096)
                            if not part:
                                return
                            data += part
                        seen.append(data.startswith(b"GET /ok HTTP/1.1\r\n"))
                        if stage == "control":
                            tls.sendall(header + body)
                            return
                        if stage == "body":
                            tls.sendall(header)
                        for byte in (header if stage == "headers" else body):
                            tls.sendall(bytes([byte]))
                            sent.append(byte)
                            if stop.wait(.05):
                                return
            except OSError as exc:
                # The client may close the socket at its deadline just before
                # it signals stop to this thread.
                if not stop.is_set() and len(sent) < 2:
                    errors.append(type(exc).__name__)

        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            listener.settimeout(4)
            listener.listen(1)
            thread = threading.Thread(target=respond, daemon=True)
            thread.start()
            try:
                yield dict(host="fixture.test", ports={"web": listener.getsockname()[1]})
            finally:
                stop.set()
                thread.join(5)
                self.assertFalse(thread.is_alive())
            self.assertFalse(errors)
            self.assertEqual(seen, [True])
            if stage in ("headers", "body"):
                self.assertGreater(len(sent), 1)
                self.assertLess(len(sent), 100)

    def test_loopback_tls_and_continuous_slow_reads(self):
        with self.serve("control") as cfg, svc.local_response(cfg, self.client, "/ok", "Test") as reply:
            self.assertEqual((reply.status, reply.read()), (200, b"x"*100))
        for stage in ("handshake", "headers", "body"):
            with self.subTest(stage=stage), self.serve(stage) as cfg:
                start = time.monotonic()
                with self.assertRaises(TimeoutError), svc.health_budget(.8):
                    with svc.local_response(cfg, self.client, "/ok", "Test") as response:
                        self.assertEqual(stage, "body")
                        response.read()
                self.assertLess(time.monotonic()-start, 2.5)
            self.assertEqual(svc.remaining(60, "control"), 60)

    def test_blocked_systemctl_is_killed_and_waited_for(self):
        spawn = sp.Popen
        children = []

        def stalled(args, **kw):
            self.assertEqual(args[0], "systemctl")
            child = spawn([sys.executable, "-B", "-c", "import time;time.sleep(5)"], **kw)
            children.append(child)
            return child

        for probe in (lambda: svc.service_sockets(svc.CORE), lambda: svc.active(svc.WEB)):
            start = time.monotonic()
            with patch.object(sp, "Popen", stalled), self.assertRaises(sp.TimeoutExpired), svc.health_budget(.6):
                probe()
            self.assertIsNotNone(children[-1].returncode)
            self.assertLess(time.monotonic()-start, 2.5)
        self.assertEqual(len(children), 2)


if __name__ == "__main__":
    unittest.main()
