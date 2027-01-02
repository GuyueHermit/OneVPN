"""End-to-end tests using the actual server and client engines and an ephemeral HTTPS origin.

Usage: SB=... CADDY=... MIHOMO=... python3 tests/smoke.py [--ip] [--recommended] [--naive]
These tests never install a certificate in the operating system or change system proxy settings.
"""
import concurrent.futures
import contextlib
import base64
import hashlib
import http.client
import http.server
import json
import os
import secrets
import shutil
import socket
import socketserver
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

import yaml
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import core
import profiles as p
import portal
from subscription_paths import RETIRED

HOST = "127.0.0.1" if "--ip" in sys.argv else "localhost"
M = os.getenv("MIHOMO", "mihomo")
SB = os.getenv("SB", "sing-box")
C = os.getenv("CADDY", "caddy")
OPENSSL = os.getenv("OPENSSL", "openssl")
MARK = secrets.token_hex().encode("ascii")
IP = "127.0.0.1"
TARGET = "192.0.2.1"  # TEST-NET; tunnel stacks do not route 127/8.


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Length", str(len(MARK)))
        self.end_headers()
        self.wfile.write(MARK)

    def log_message(self, *args):
        pass


class Echo(socketserver.BaseRequestHandler):
    def handle(self):
        data, sock = self.request
        sock.sendto(b"reply-" + data, self.client_address)


def udp_probe(local_port, target_port):
    with socket.create_connection((IP, local_port), timeout=4) as tcp, socket.socket(
            type=socket.SOCK_DGRAM) as udp:
        udp.bind((IP, 0))
        udp.settimeout(5)
        tcp.sendall(b"\x05\x01\x00")
        assert tcp.recv(2) == b"\x05\x00"
        tcp.sendall(b"\x05\x03\x00\x01" + socket.inet_aton(IP) + struct.pack("!H", udp.getsockname()[1]))
        response = tcp.recv(64)
        assert response[:4] == b"\x05\x00\x00\x01"
        port = struct.unpack("!H", response[8:10])[0]
        header = b"\x00\x00\x00\x01" + socket.inet_aton(TARGET) + struct.pack("!H", target_port)
        udp.sendto(header + MARK, (IP, port))
        data, _ = udp.recvfrom(1024)
        assert data.endswith(b"reply-" + MARK)


def pick(used, network="tcp"):
    # Stay out of the usual ephemeral range used by parallel client requests.
    for _ in range(100):
        port = 16000 + secrets.randbelow(15000)
        if port in used:
            continue
        try:
            for kind in network.split():
                with socket.socket(type=socket.SOCK_DGRAM if kind == "udp" else socket.SOCK_STREAM) as s:
                    s.bind((IP, port))
        except OSError:
            continue
        used.add(port)
        return port
    raise RuntimeError("No free test port")


def local_assets(web, folder):
    folder.mkdir(exist_ok=True)
    for name, body in portal.ASSETS.items():
        (folder / name).write_bytes(body)
    for route in web["apps"]["http"]["servers"]["subscription"]["routes"]:
        for entry in route["handle"]:
            if entry["handler"] == "file_server":
                assert entry["root"] == str(portal.ROOT)
                entry["root"] = str(folder)


def wait_ready(port, processes):
    # The O05 network lab can add 300 ms of RTT plus jitter before the engine
    # starts. A 200 ms connect timeout mistakenly rejects a healthy listener.
    deadline = time.monotonic() + 15
    for _ in range(150):
        if any(proc.poll() is not None for proc in processes):
            raise RuntimeError("An engine exited unexpectedly")
        try:
            socket.create_connection((IP, port), 0.75).close()
            return
        except OSError:
            if time.monotonic() >= deadline:
                break
            time.sleep(0.08)
    raise RuntimeError(f"No listener on port {port}")


def test_certificates(root, host):
    # Concord distinguishes CA certificates from server certificates.
    def openssl(*args):
        subprocess.run([OPENSSL, *args], cwd=root, check=True, stderr=subprocess.PIPE)
    req = ["req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes"]
    openssl(*req, "-x509", "-days", "1", "-subj", "/CN=OneVPN Test Root",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign",
            "-addext", "basicConstraints=critical,CA:TRUE", "-keyout", "root.key", "-out", "root.pem")
    openssl(*req, "-subj", "/CN=" + host, "-keyout", "key.pem", "-out", "leaf.csr")
    san = "DNS:localhost" if host == "localhost" else "IP:127.0.0.1,IP:::1"
    (root / "leaf.ext").write_text("basicConstraints=critical,CA:FALSE\nextendedKeyUsage=serverAuth\n"
                                "subjectAltName=" + san + "\n", encoding="ascii")
    openssl("x509", "-req", "-in", "leaf.csr", "-CA", "root.pem", "-CAkey", "root.key",
            "-set_serial", "5", "-days", "1", "-extfile", "leaf.ext", "-out", "cert.pem")


def engine(file, action="run"):
    folder = Path(shutil.which(SB) or SB).resolve().parent
    return [sys.executable, "-IB", core.__file__, action, file, str(folder)]


def main(root):
    env = dict(os.environ, XDG_CONFIG_HOME=str(root), XDG_DATA_HOME=str(root), APPDATA=str(root))
    os.chdir(root)
    used = set()
    ports = {"web": pick(used), **{k: pick(used, v[1]) for k, v in p.NODES.items()}}
    chosen = p.LITE if "--lite" in sys.argv else p.RECOMMENDED if "--recommended" in sys.argv else p.NODES
    settings = {"host": HOST, "nodes": list(chosen), "ports": ports}
    if "--naive" in sys.argv:
        settings.update(naive=True, naive_port=pick(used, "tcp udp"))
    credentials = p.credentials(HOST, SB, OPENSSL, nodes=p.protocols(settings))
    if "--device" in sys.argv:
        credentials["devices"] = {"phone": p.new_device(3)}
        p.credentials(HOST, SB, OPENSSL, nodes=p.protocols(settings), existing=credentials)
    test_certificates(root, HOST)
    cert, key = Path("cert.pem").read_text(), Path("key.pem").read_text()
    files = p.render(settings, credentials, cert, key)
    log = Path("engines.log")
    with log.open("wb") as out, contextlib.ExitStack() as stack:
        def run(*args):
            subprocess.run(args, check=True, stdout=out, stderr=out, env=env, timeout=15)
        processes = []
        def start(*args):
            proc = subprocess.Popen(args, env=env, stdout=out, stderr=out)
            processes.append(proc)
            def close():
                if proc.poll() is None:
                    proc.terminate()
                    try:
                        proc.wait(4)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait()
            stack.callback(close)

        for f, v in files.items():
            Path(f).write_text(v, encoding="utf-8")
        run(*engine("server.json", "check"))
        run(C, "validate", "--config", "web.json")
        file = "clash.yaml"
        assert not set(files).intersection(RETIRED)
        run(M, "-d", str(root), "-t", "-f", file)
        if os.getenv("CONCORD"):
            for extra in ([], ["--android"]):
                result = subprocess.check_output([os.environ["CONCORD"], "-t", "-c", file, *extra],
                                                 cwd=root, timeout=15, stderr=out)
                warnings = json.loads(result)["warnings"]
                if settings.get("naive"):
                    # Concord uses the explicit quic flag. The redundant
                    # Mihomo transport selector has its own diagnostic.
                    warnings = [w for w in warnings if not (
                        w.get("level") == "info" and w.get("code") == "proxy_option"
                        and w.get("key") == "protocol" and w.get("subject", {}).get("name") in p.NAIVE_NAMES.values()
                        and w.get("message", "").endswith("is ignored: unknown key"))]
                if "https" in chosen:
                    # A selected HTTPS CONNECT can decline UDP. Static analysis
                    # assumes that MATCH always terminates, but removing the
                    # second rule can leak packets (see udp_routing_vm.py).
                    rules = yaml.safe_load(files[file])["rules"]
                    assert rules[-2:] == ["MATCH,OneVPN", "MATCH,REJECT"]
                    assert not any(r.startswith("MATCH,") for r in rules[:-2])
                    guard_info = {"level": "info", "code": "rule_unreachable", "path": "rules",
                                  "message": "1 rules after MATCH are never reached"}
                    if warnings == [guard_info]:
                        print("Concord: expected static diagnostic for the terminal UDP guard")
                        warnings = []
                assert not warnings, (file, warnings)
        print("Production config checks passed.", flush=True)

        # The HTTPS origin and UDP echo must share a port available to both transports.
        origin = http.server.ThreadingHTTPServer((IP, pick(used, "tcp udp")), Handler)
        origin_tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        origin_tls.load_cert_chain("cert.pem", "key.pem")
        origin.socket = origin_tls.wrap_socket(origin.socket, server_side=True)
        threading.Thread(target=origin.serve_forever, daemon=True).start()
        stack.callback(origin.server_close)
        stack.callback(origin.shutdown)
        echo = socketserver.UDPServer((IP, origin.server_port), Echo)
        threading.Thread(target=echo.serve_forever, daemon=True).start()
        stack.callback(echo.server_close)
        stack.callback(echo.shutdown)

        # Keep the private destination filter, allowing only this local HTTPS origin.
        server = json.loads(files["server.json"])
        server["route"]["rules"].insert(0, {"ip_cidr": [TARGET + "/32"], "port": [origin.server_port],
                                            "action": "route", "outbound": "direct", "override_address": IP})
        wildcard = "--wildcard" in sys.argv
        if wildcard and {name for _, name in socket.if_nameindex()} != {"lo"}:
            raise RuntimeError("Wildcard smoke checks require an isolated loopback namespace")
        for entry in server["inbounds"] + server["endpoints"]:
            if wildcard and entry["tag"] == "hy2":
                assert entry["listen"] == "::"
                continue
            if "listen" in entry:
                entry["listen"] = IP
        if "--split-naive" in sys.argv:
            # Exercise each transport in isolation: both names dialling HTTPS
            # would otherwise pass against a single dual-transport listener.
            naive = next(v for v in server["inbounds"] if v["type"] == "naive")
            naive["network"] = "tcp"
            quic_port = pick(used, "tcp udp")
            server["inbounds"].append(dict(naive, tag="quic-only", listen_port=quic_port, network="udp"))
        server["log"]["level"] = "info"
        web = json.loads(files["web.json"])
        local_assets(web, root / "assets")
        web["apps"]["http"]["servers"]["subscription"]["listen"] = [IP + ":" + str(ports["web"])]
        Path("local.json").write_text(json.dumps(server))
        Path("caddy.json").write_text(json.dumps(web))
        start(C, "run", "--config", "caddy.json")
        wait_ready(ports["web"], processes)
        context = ssl.create_default_context(cafile="root.pem")

        def get(path, status, agent="Mihomo", accept="*/*", method="GET", expected=None):
            with socket.create_connection((IP, ports["web"]), timeout=4) as tcp:
                with context.wrap_socket(tcp, server_hostname=HOST) as conn:
                    header = "" if accept is None else f"Accept: {accept}\r\n"
                    conn.sendall((f"{method} {path} HTTP/1.1\r\nHost: {HOST}\r\nUser-Agent: {agent}\r\n"
                                  f"{header}Connection: close\r\n\r\n").encode())
                    res = http.client.HTTPResponse(conn, method=method)
                    res.begin()
                    assert res.status == status, (res.status, status)
                    if status == 200 and path.startswith("/assets/"):
                        assert res.getheader("Cache-Control") == "public, max-age=31536000, immutable"
                        assert res.getheader("X-Content-Type-Options") == "nosniff"
                        assert res.getheader("Referrer-Policy") == "no-referrer"
                        assert res.getheader("Content-Type") == portal.MIME[path.split(".")[-1]]
                        data = res.read()
                        assert data == portal.ASSETS[path.split("/")[-1]]
                        return data.decode() if path.endswith((".js", ".css")) else data
                    if status == 200:
                        assert "no-store" in res.getheader("Cache-Control")
                        assert "User-Agent" in res.getheader("Vary")
                        if path.endswith("/clash.yaml"):
                            assert "Accept" in res.getheader("Vary")
                        if expected:
                            assert res.getheader("Content-Type").startswith(expected), (method, accept, expected)
                        if res.getheader("Content-Type").startswith("text/html"):
                            assert res.getheader("Referrer-Policy") == "no-referrer"
                            assert "default-src 'none'" in res.getheader("Content-Security-Policy")
                            assert "Accept" in res.getheader("Vary")
                    return res.read().decode("utf-8")

        for path in ("/", "/s/wrong/clash.yaml", "/server.json", "/s/" + credentials["token"] + "/server.json",
                     "/assets/", "/assets/other.js", "/assets/server.json", "/assets/../state.json"):
            get(path, 404)
        for name in portal.ASSETS:
            get("/assets/" + name, 200)
        primary = "/s/" + credentials["token"] + "/clash.yaml"
        for agent in ("clash.meta/v1.19.36 OneClash/1.2.0", "clash.meta/v1.19.36", "FlClash/0.9.7", "ClashMetaForAndroid", "Clash-Verge", "unknown"):
            assert get(primary, 200, agent) == files["clash.yaml"]
        assert get(primary, 200, "Shadowrocket/2.2") == files["clash.yaml"]
        assert get(primary, 200, "Shadowrocket/2.2 iPhone", "text/html") == files["clash.yaml"]
        safari = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) Mobile/15E148 Safari/604.1"
        for accept, html in ((None, False), ("*/*", False), ("text/yaml", False), ("text/html5", False),
                             ("text/html", True), ("text/html;q=0", False), ("text/yaml, text/html;q=0.00", False),
                             ("TEXT/HTML; charset=utf-8; Q = 0.000 , */*", False),
                             ("text/html;q=0.01, */*;q=0", True), ("text/yaml;q=0, text/html;q=1", True)):
            for method in ("GET", "HEAD"):
                get("/s/wrong/clash.yaml", 404, safari, accept, method)
                for agent, web in ((safari, html), (safari + " Shadowrocket/2.2", False), ("Mihomo", False)):
                    body = get(primary, 200, agent, accept, method, "text/html" if web else "text/yaml")
                    if method == "HEAD":
                        assert not body
                    elif web:
                        assert "<html" in body
                    else:
                        assert body == files["clash.yaml"]
        for agent in (safari, "Mozilla/5.0 (Macintosh; Intel Mac OS X) Mobile/15E148 Safari/604.1"):
            page = get(primary, 200, agent, "text/html,application/xhtml+xml")
            assert f'shadowrocket://config/add/https://{HOST}:{ports["web"]}{primary}' in page
            assert "/shadowrocket.yaml" not in page
            assert get(primary, 200, agent + " Shadowrocket/2.2", "text/html") == files["clash.yaml"]
            assert page.count("<script") == 1 and "PRIVATE KEY" not in page
            js = get(portal.SCRIPT, 200, agent)
            digest = base64.b64encode(hashlib.sha256(js.encode()).digest()).decode()
            assert f'<script src="{portal.SCRIPT}" integrity="sha256-{digest}" defer></script>' in page
            assert "navigator.clipboard.writeText" in js and "一键复制链接" in page
            get("/s/wrong/copy.js", 404)
        windows = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/133.0"
        for name in RETIRED:
            path = primary.replace("clash.yaml", name)
            get(path, 404, "Mihomo")
            get(path, 404, "Shadowrocket/2.2")
            get(path, 404, safari, "text/html")
            get("/s/wrong/" + name, 404, safari, "text/html")
        desktop = get(primary, 200, windows, "text/html,application/xhtml+xml")
        assert 'role="switch"' not in desktop and '广告过滤' in desktop
        assert '-ads.yaml' not in desktop and '小火箭配置地址' not in desktop
        assert files["clash.yaml"].count("RULE-SET,onevpn-ads,REJECT") == 1
        assert not any("/" + name in desktop for name in RETIRED)
        from urllib.parse import quote
        assert "clash-verge://install-config?url=" + quote(f"https://{HOST}:{ports['web']}{primary}", safe="") in desktop
        mac = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Version/26 Safari/605"
        assert get(primary, 200, mac, "text/html") == desktop
        assert get(primary, 200, mac) == files["clash.yaml"]
        assert get(primary, 200, windows) == files["clash.yaml"]
        assert get(primary, 200, "Clash-Verge", "text/html") == files["clash.yaml"]
        css = get(primary.replace("clash.yaml", "import.css"), 200, windows)
        assert "body{margin:0" in get(portal.STYLE, 200, windows)
        assert ".win{order:-1;" in css
        linux = "Mozilla/5.0 (X11; Linux x86_64) Firefox/140"
        assert ".linux{order:-1;" in get(primary.replace("clash.yaml", "import.css"), 200, linux)
        assert "nextHopProtocol" in get(portal.SCRIPT, 200, linux)
        for kind in ("speed", "linux-amd64-deb", "linux-arm64-rpm", "linux-arm64-appimage"):
            get("/s/wrong/" + kind, 404)
        for kind in ("windows", "android", "macos-fl-arm64", "android-meta-arm64", "windows-fl-amd64",
                     "windows-oneclash-amd64", "android-oneclash-arm64"):
            assert f'download href="{kind}"' in desktop
            get("/s/wrong/" + kind, 404)
        android = "Mozilla/5.0 (Linux; Android 15) Chrome/131 Mobile Safari/537.36"
        mobile = get(primary, 200, android, "text/html")
        assert get(primary, 200, android) == files["clash.yaml"]
        assert "oneclash://install-config?name=OneVPN&amp;url=" + quote(f"https://{HOST}:{ports['web']}{primary}", safe="") in mobile
        for scheme in ("flclash", "clashmeta"):
            assert scheme + "://install-config?url=" + quote(f"https://{HOST}:{ports['web']}{primary}", safe="") in mobile
        for ua, selected in ((android, ".android"), (safari, ".ios"), (mac, ".mac")):
            assert selected + "{order:-1;" in get(primary.replace("clash.yaml", "import.css"), 200, ua)
        get("/s/wrong/import.css", 404)
        assert get(primary, 200, safari) == files["clash.yaml"]
        get("/s/wrong/clash.yaml", 404, safari, "text/html")
        get("/s/wrong/clash.yaml", 404, "Shadowrocket/2.2")
        assert get(primary, 200) == files["clash.yaml"]
        if settings.get("naive"):
            assert "Mihomo 1.19.36+" in desktop
        mobile = "--shadowrocket" in sys.argv
        selected = primary
        if "--device" in sys.argv:
            phone = credentials["devices"]["phone"]
            selected = "/s/" + phone["token"] + "/clash.yaml"
            assert phone["pw"]["hy2"] not in files["clash.yaml"]
            assert phone["uuid"]["xhttp"] not in files["clash.yaml"]
        clients = yaml.safe_load(get(selected, 200, "Shadowrocket" if mobile else "Mihomo"))["proxies"]
        if "--device" in sys.argv:
            assert next(n for n in clients if n["type"] == "hysteria2")["password"] == phone["pw"]["hy2"]
            assert next(n for n in clients if n.get("network") == "xhttp")["uuid"] == phone["uuid"]["xhttp"]
        print("HTTPS subscription and 404 checks passed.", flush=True)

        start(*engine("local.json"))
        wait_ready(ports["reality"], processes)
        if "--split-naive" in sys.argv:
            # The opposite transports must be free, otherwise the QUIC test
            # could accidentally pass using a second HTTPS connection.
            with socket.socket() as tcp, socket.socket(type=socket.SOCK_DGRAM) as udp:
                tcp.bind((IP, quic_port))
                udp.bind((IP, settings["naive_port"]))
        listeners = []
        entries = {}
        names = list(settings["nodes"])
        if settings.get("naive"):
            names.extend(p.NAIVE_NAMES)
        assert len(names) == len(clients)
        for name, client in zip(names, clients):
            if name in p.NAIVE_NAMES:
                assert client["name"] == p.NAIVE_NAMES[name] and client["type"] == "naive"
                assert client["quic"] is (name == "naive-quic")
                if "--split-naive" in sys.argv and name == "naive-quic":
                    client["port"] = quic_port
                if "--concord" in sys.argv:
                    client["fingerprint"] = hashlib.sha256(ssl.PEM_cert_to_DER_cert(cert)).hexdigest()
                else:
                    client["ca"] = Path("root.pem").read_text()
            else:
                assert client["name"].endswith(p.NODES[name][2])
            entries[name] = pick(used)
            listeners.append({"name": "test-" + name, "type": "mixed", "listen": IP,
                              "port": entries[name], "proxy": client["name"]})
            if HOST == "localhost":
                client["ip-version"] = "ipv4"
            if name in ("hy2", "tuic", "https"):
                client["fingerprint"] = hashlib.sha256(ssl.PEM_cert_to_DER_cert(cert)).hexdigest()
        # This is the spelling used by Mihomo v1.19.35.
        test = {"proxies": clients, "listeners": listeners, "rules": ["MATCH,REJECT"],
                "tls": {"custom-certifactes": [Path("root.pem").read_text()]}, "log-level": "info"}
        Path("client.yaml").write_text(p.yaml_text(test), encoding="utf-8")
        if "--concord" in sys.argv:
            start(os.environ["CONCORD"], "run", "-d", str(root), "-f", "client.yaml")
        else:
            start(M, "-d", str(root), "-f", "client.yaml")
        wait_ready(entries["reality"], processes)
        time.sleep(0.5)

        def probe(name):
            try:
                with socket.create_connection((IP, entries[name]), timeout=12) as tcp:
                    target = f"{TARGET}:{origin.server_port}"
                    tcp.sendall(f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n".encode())
                    result = tcp.recv(4096)
                    assert b" 200 " in result, result[:50]
                    with context.wrap_socket(tcp, server_hostname=HOST) as client:
                        client.sendall(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                        response = http.client.HTTPResponse(client)
                        response.begin()
                        assert response.status == 200 and response.read() == MARK
                if name != "https":
                    udp_probe(entries[name], origin.server_port)
                return name, "OK"
            except Exception as exc:
                return name, repr(exc)
        with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
            results = dict(pool.map(probe, entries))
        for name, result in results.items():
            print(name, result, flush=True)
        if wildcard:
            # The IPv4 proxy request above and the IPv6 bind check below protect
            # both families. A single UDP inode is not proof of dual-stack service.
            import errno
            with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as sock:
                try:
                    sock.bind(("::1", ports["hy2"]))
                except OSError as error:
                    if error.errno != errno.EADDRINUSE:
                        raise
                else:
                    raise AssertionError("HY2 is missing its IPv6 listener")
        if set(results.values()) != {"OK"}:
            raise RuntimeError("One or more proxy tests failed")


if __name__ == "__main__":
    original = Path.cwd()
    with tempfile.TemporaryDirectory() as tmp:
        try:
            main(Path(tmp).resolve())
        except Exception:
            log = Path(tmp, "engines.log")
            if log.exists():
                print(log.read_text(encoding="utf-8", errors="replace")[-8000:])
            raise
        finally:
            os.chdir(original)
