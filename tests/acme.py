"""Optional local ACME integration test. Only talks to a loopback Pebble test CA."""
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from certs import acme_args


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
    api, management, http_port = port(), port(), port()
    config = {"pebble": {"listenAddress": f"127.0.0.1:{api}",
              "managementListenAddress": f"127.0.0.1:{management}",
              "certificate": "cert.pem", "privateKey": "key.pem", "httpPort": http_port, "tlsPort": port(),
              "keyAlgorithm": "ecdsa", "profiles": {
                  "default": {"description": "Standard cert", "validityPeriod": 7776000},
                  "shortlived": {"description": "Short-lived IP cert", "validityPeriod": 576000}}}}
    (folder / "pebble.json").write_text(json.dumps(config))
    env = {**os.environ, "PEBBLE_VA_NOSLEEP": "1", "PEBBLE_WFE_NONCEREJECT": "0",
           "LEGO_CA_CERTIFICATES": str(folder / "cert.pem"), "NO_PROXY": "127.0.0.1,localhost"}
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
            for host in ("127.0.0.1", "localhost"):
                cmd = acme_args({"host": host, "email": "owner@example.org"}, lego, folder / "acme")
                cmd[cmd.index("letsencrypt")] = f"https://127.0.0.1:{api}/dir"
                addr = "[::1]" if host == "localhost" and socket.getaddrinfo(host, 80)[0][0] == socket.AF_INET6 else "127.0.0.1"
                cmd.extend(["--http.address", f"{addr}:{http_port}"])
                def issue(*extra):
                    subprocess.run([*cmd, *extra], cwd=folder, env=env, check=True, timeout=55)
                    base = folder / "acme" / "certificates"
                    assert (base / (host + ".key")).is_file()
                    return (base / (host + ".crt")).read_bytes()
                first = issue()
                assert first == issue()
                assert first != issue("--renew-force")
                print(host, "ACME issue, reuse, forced renewal OK")
        except Exception:
            print((folder / "ca.log").read_text(encoding="utf-8", errors="replace")[-1500:])
            raise
        finally:
            proc.terminate()
            proc.wait(8)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        test(Path(tmp).resolve())
