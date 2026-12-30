"""Exercise routing, ad filtering and rule updates with Mihomo or Concord.
For offline tests set MRS_DIR containing geosite.mrs, gfw.mrs and geoip.mrs
and ADS_DIR containing category-ads.mrs.
--snapshot DIR requires pinned files. --upstream uses current public rule downloads.
"""
import argparse
import base64
import contextlib
import hashlib
import http.client
import http.server
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

from smoke import IP, M, SB, pick, test_certificates, wait_ready
import profiles as p

# Exercise suffix matches, exact CDNs and nested exceptions using local services.
DOWNLOADS = ("cache1-lax1.steamcontent.com", "alibaba.cdn.steampipe.steamcontent.com",
             "cdn-qc.content.steamchina.com", "st.dl.eccdnx.com", "dl.steam.clngaa.com",
             "xz.pphimalayanrt.com", "lv.queniujq.cn", "steampipe.akamaized.net",
             "client-update.fastly.steamstatic.com", "client-download.steampowered.com")
SERVICES = ("login.steampowered.com", "store.steampowered.com", "api.steampowered.com",
            "cmp1-tyo3.steamserver.net", "ext1.cm.steampowered.com", "steamcommunity.com",
            "images.steamusercontent.com", "store.fastly.steamstatic.com", "store.steamchina.com",
            "steamcommunity-a.akamaihd.net", "steam-chat.com")
CN_ADDRESSES = {"unlisted.example", "other.akamaized.net", "notsteamcontent.com", *SERVICES}


def dns_response(data, label, queries):
    pos, labels = 12, []
    while data[pos]:
        length = data[pos]
        labels.append(data[pos + 1:pos + 1 + length].decode().lower())
        pos += length + 1
    name = ".".join(labels)
    queries.add((name, label))
    qtype = int.from_bytes(data[pos + 1:pos + 3], "big")
    # A previously unknown domain resolving to a mainland IP must still match GeoIP.
    address = "223.5.5.5" if name in CN_ADDRESSES else IP if label == "DIRECT" else "192.0.2.2"
    answer = b""
    if qtype == 1:
        answer = struct.pack("!HHHIH", 0xc00c, 1, 1, 30, 4) + socket.inet_aton(address)
    return (data[:2] + struct.pack("!HHHHH", 0x8180, 1, int(bool(answer)), 0, 0)
            + data[12:pos + 5] + answer)


def query_a(port, host, expected):
    name = b"".join(bytes([len(part)]) + part.encode() for part in host.split(".")) + b"\0"
    query = struct.pack("!HHHHHH", 1234, 0x100, 1, 0, 0, 0) + name + struct.pack("!HH", 1, 1)
    with socket.socket(type=socket.SOCK_DGRAM) as client:
        client.settimeout(5)
        client.connect((IP, port))
        client.send(query)
        answer = client.recv(4096)
    assert answer[:2] == query[:2] and answer[6:8] == b"\0\1", (host, answer[:12])
    assert socket.inet_ntoa(answer[-4:]) == expected, (host, answer[-4:])


class Handler(http.server.BaseHTTPRequestHandler):
    def handle(self):
        # The client cancels in-flight requests when an alternate DNS server wins.
        with contextlib.suppress(ssl.SSLEOFError, BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
            super().handle()

    """The test proxy answers CONNECT locally. It can never forward to an external host."""
    def log_message(self, *args):
        pass

    def do_CONNECT(self):
        self.connection.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
        if self.path == self.server.https:
            with self.server.context.wrap_socket(self.connection, server_side=True) as tls:
                Handler(tls, self.client_address, self.server)
            self.close_connection = True
            return
        self.close_connection = False

    def do_GET(self):
        state, label = self.server.state, self.server.label
        url = urllib.parse.urlsplit(self.path)
        status, mime = 200, "text/plain"
        if url.path in state["snapshots"]:
            status = 503 if state["offline"] else 200
            body = b"unavailable" if state["offline"] else state["snapshots"][url.path]
            state["requests"].append((url.path, label, status))
        elif label.startswith("cloudflare") and state.get("primary_down"):
            status, body = 503, b"unavailable"
        elif url.path.endswith("/dns-query"):
            if self.command == "POST":
                data = self.rfile.read(int(self.headers["Content-Length"]))
            else:
                data = base64.urlsafe_b64decode(urllib.parse.parse_qs(url.query)["dns"][0] + "===")
            body = dns_response(data, label, state["queries"])
            mime = "application/dns-message"
        elif url.path == "/generate_204":
            status, body = 204, b""
        else:
            body = label.encode()
        self.send_response(status)
        self.send_header("Content-Type", mime)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_POST = do_GET


def wait_for(check, message):
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        if check():
            return
        time.sleep(.1)
    raise AssertionError(message)


def test_server(root, listen, cert, origin, state):
    cfg, _ = p.server_and_clients({"host": IP, "ports": p.PORTS, "nodes": ["ss"]},
                                  {"ss": p.random_key(), "pw": {}, "uuid": {}}, "", "")
    for resolver in cfg["dns"]["servers"]:
        resolver.update(server=IP, server_port=listen(resolver["tag"], True),
                        tls={"enabled": True, "certificate_path": str(cert)})
    port = pick(set())
    cfg["inbounds"] = [{"type": "http", "listen": IP, "listen_port": port}]
    cfg["route"]["rules"].insert(1, {"ip_cidr": ["192.0.2.2/32"], "action": "route",
                                      "outbound": "direct", "override_address": IP})
    cfg["route"]["rules"].append({"action": "reject"})
    config = root / "server.json"
    config.write_text(json.dumps(cfg), encoding="utf-8")
    log = root / "server.log"
    with log.open("wb") as out:
        proc = subprocess.Popen([SB, "run", "-c", str(config)], cwd=root, stdout=out, stderr=out)
        try:
            wait_ready(port, [proc])
            for label in ("cloudflare", "google"):
                host = label + ".example"
                state["primary_down"] = label == "google"
                conn = http.client.HTTPConnection(IP, port, timeout=8)
                try:
                    conn.request("GET", f"http://{host}:{origin}/probe")
                    assert conn.getresponse().read() == b"DIRECT"
                    assert (host, label) in state["queries"] or (host, label + "6") in state["queries"]
                finally:
                    conn.close()
            print("Server DoH and secondary resolver after primary outage OK.", flush=True)
        except Exception:
            print(log.read_text(encoding="utf-8", errors="replace")[-1800:], state["queries"])
            raise
        finally:
            proc.terminate()
            proc.wait(timeout=6)


def upstream(url):
    # Real upstream checks must not silently substitute the cached snapshot.
    for attempt in range(3):
        try:
            with urllib.request.urlopen(url, timeout=45) as response:
                return response.read()
        except urllib.error.HTTPError as exc:
            if exc.code not in (502, 503, 504) or attempt == 2:
                raise
            print("Transient upstream error", exc.code, url, flush=True)
            time.sleep(2 ** attempt)


def main(root, stack):
    state = {"queries": set(), "requests": [], "snapshots": {}, "offline": True}
    cert, key = root / "cert.pem", root / "key.pem"
    test_certificates(root, IP)
    ca = root / "root.pem"
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)

    def listen(label, tls=False):
        server = http.server.ThreadingHTTPServer((IP, 0), Handler)
        server.state, server.label, server.context = state, label, context
        if tls:
            server.socket = context.wrap_socket(server.socket, server_side=True)
        else:
            server.https = https
        threading.Thread(target=server.serve_forever, daemon=True).start()
        stack.callback(server.server_close)
        stack.callback(server.shutdown)
        return server.server_port

    https = IP + ":" + str(listen("DIRECT", True))
    origin = listen("DIRECT")
    foreign = {"name": "overseas", "type": "http", "server": "tunnel.example", "port": listen("proxy")}
    policy = {"ads": "--ads-off" not in sys.argv,
              "allow_domains": ["doubleclick.net"] if "--exception" in sys.argv else []}
    cfg = p.profile([foreign], policy=policy)
    assert cfg["rules"].count(f"RULE-SET,{p.AD_RULESET},REJECT") == int(policy["ads"])
    assert (p.AD_RULESET in cfg["rule-providers"]) == policy["ads"]
    client = shutil.which("curl") if "--process" in sys.argv else None
    if "--process" in sys.argv:
        assert client, "Process matching needs curl and a desktop profile"
        # A second local application stands in for Steam. Python probes still
        # test the ordinary rules for exactly the same hosts and addresses.
        i = cfg["rules"].index("PROCESS-NAME,steam.exe,OneVPN")
        cfg["rules"][i] = f"PROCESS-NAME,{Path(client).name},OneVPN"
    cfg["proxies"].append({"name": "test-cn-ip", "type": "http", "server": IP, "port": listen("cn-ip")})
    # Intercept literal mainland destinations instead of sending a probe to a real IP.
    ip_rule = "RULE-SET," + p.CN_IP + ",DIRECT"
    cfg["rules"][cfg["rules"].index(ip_rule)] = ip_rule.replace("DIRECT", "test-cn-ip")
    mixed = cfg["mixed-port"] = pick(set())
    dns_port = pick({mixed}, "tcp udp")
    api, secret = pick({mixed, dns_port}), secrets.token_hex(24)
    cfg.update({"external-controller": f"{IP}:{api}", "secret": secret})
    cfg["dns"]["listen"] = f"{IP}:{dns_port}"
    # Ask the actual policy resolvers for these test hosts instead of a synthetic fake IP.
    cfg["dns"]["fake-ip-filter"].extend((*DOWNLOADS, *SERVICES))
    cfg["tls"] = {"custom-certifactes": [ca.read_text()]}
    cfg["log-level"] = "info"
    for group in cfg["proxy-groups"][1:]:
        group["url"] = f"http://{IP}:{origin}/generate_204"
    cache = {}
    for name, spec in cfg["rule-providers"].items():
        if spec["type"] == "inline":
            continue
        kind = "category-ads" if name == p.AD_RULESET else spec["url"].split("/")[-2]
        if name == p.WEB:
            kind = "gfw"
        path = "/" + kind + "." + spec["format"]
        if name == p.AD_RULESET:
            directory, filename = os.getenv("ADS_DIR"), path[1:]
        else:
            directory, filename = os.getenv("MRS_DIR"), path[1:]
        if directory:
            snapshot = (Path(directory) / filename).read_bytes()
        else:
            snapshot = upstream(spec["url"])
        state["snapshots"][path] = snapshot
        cache[path] = root / spec["path"]
        spec.update(url="https://" + https + path, interval=2)

    # Keep the real #DIRECT and #OneVPN selectors, replacing just the DoH endpoints.
    yaml = p.yaml_text(cfg)
    for endpoint in p.CN_DOH + cfg["dns"]["nameserver"]:
        selector = endpoint.split("#")[1]
        yaml = yaml.replace(endpoint, f"https://{https}/{selector}/dns-query#{selector}")
    config = root / "routing.yaml"
    config.write_text(yaml, encoding="utf-8")

    providers = {name for name, spec in cfg["rule-providers"].items() if spec["type"] == "http"}

    def active():
        # Concord can finish writing a verified file before publishing the rules.
        # Check engine state separately. Never prime DNS or retry a policy assertion.
        conn = http.client.HTTPConnection(IP, api, timeout=2)
        try:
            conn.request("GET", "/providers/rules", headers={"Authorization": "Bearer " + secret})
            response = conn.getresponse()
            assert response.status == 200, response.status
            info = json.load(response)["providers"]
            return all(info[name]["ruleCount"] > 0 for name in providers)
        finally:
            conn.close()

    def ready():
        # The mixed port can accept TCP while the engine is still processing
        # the initial 503s. Check a separate literal loopback destination
        # without priming DNS or retrying any of the policy assertions.
        conn = http.client.HTTPConnection(IP, mixed, timeout=2)
        try:
            conn.request("GET", f"http://{IP}:{origin}/ready")
            res = conn.getresponse()
            data = res.read()
            if res.status == 502 and not data:
                return False
            assert res.status == 200 and data == b"DIRECT", ("readiness", res.status, data[:40])
            return True
        finally:
            conn.close()

    def probe(host, expected):
        conn = http.client.HTTPConnection(IP, mixed, timeout=6)
        try:
            conn.request("GET", f"http://{host}:{origin}/probe")
            res = conn.getresponse()
            actual = res.read().decode()
            assert res.status == 200 and actual == expected, (host, expected, res.status, actual[:100])
        finally:
            conn.close()

    log = root / "mihomo.log"

    def check_ads():
        # Reject must come from this ruleset. A DNS or origin failure alone is not a pass.
        blocked = ["ad.doubleclick.net", "ad.12306.cn"]
        if not policy["ads"]:
            probe("ad.doubleclick.net", "proxy")
            probe("ad.12306.cn", "DIRECT")
            blocked = []
        elif policy["allow_domains"]:
            probe("ad.doubleclick.net", "proxy")
            blocked.pop(0)
        for host in blocked:
            offset = log.stat().st_size
            conn = http.client.HTTPConnection(IP, mixed, timeout=6)
            try:
                conn.request("GET", f"http://{host}:{origin}/probe")
                res = conn.getresponse()
                assert res.status == 502, (host, res.status, res.read()[:80])
            except (http.client.RemoteDisconnected, ConnectionResetError):
                pass
            finally:
                conn.close()
            # Both engines may close the connection before flushing the matching log entry.
            def logged():
                with log.open("rb") as stream:
                    stream.seek(offset)
                    lines = stream.read().decode(errors="replace").splitlines()
                return any(host in row and p.AD_RULESET in row and "REJECT" in row for row in lines)
            wait_for(logged, f"Missing {p.AD_RULESET} REJECT for {host}")
        probe("ad.weixin.qq.com", "DIRECT")  # A listed domain protected by the WeChat exception.
        probe("notdoubleclick.net", "proxy")
        probe("doubleclick.net.example", "proxy")
        probe("www.google.com", "proxy")
        print(f"Ad rules rejected {len(blocked)} domains. Explicit exceptions and nearby names OK.", flush=True)

    with log.open("wb") as out:
        engine = [os.environ["CONCORD"], "run"] if "--concord" in sys.argv else [M]
        proc = subprocess.Popen([*engine, "-d", str(root), "-f", str(config)], cwd=root, stdout=out, stderr=out)
        try:
            wait_ready(mixed, [proc])
            def loaded():
                return all(path.is_file() and path.read_bytes() == state["snapshots"][key]
                           for key, path in cache.items())
            wait_for(lambda: all((path, "proxy", 503) in state["requests"] for path in cache),
                     "Missing initial rule download attempts")
            wait_for(ready, "Mixed listener failed to forward local traffic with offline providers")
            assert len(providers) == len(cache) > 0
            assert state["offline"] and not any(path.exists() for path in cache.values())
            assert not active()
            probe("test.example.cn", "DIRECT")
            domestic = ("api.weixin.qq.com", "servicewechat.com", "api.xiaolianhb.com",
                        "open.alipay.com", "www.jd.com", "api.bilibili.com")
            for host in domestic:
                probe(host, "DIRECT")
            probe("servicewechat.com.example", "proxy")
            probe("1.1.1.1", "proxy")
            probe(DOWNLOADS[0], "DIRECT")
            probe(SERVICES[0], "proxy")
            probe("ad.doubleclick.net", "proxy")
            probe("ad.12306.cn", "DIRECT")
            for host in ("www.youtube.com", "fast.com", "i.ytimg.com", "www.pinterest.com",
                         "i.pinimg.com", "s.pinimg.com", "i.pximg.net", "pbs.twimg.com"):
                probe(host, "proxy")
                assert (host, "proxy") not in state["queries"]
            print("Cold start with unreachable providers: Steam, .cn and proxy fallback OK.", flush=True)
            state["offline"] = False
            wait_for(loaded, "Rule cache was not initialized after recovery")
            assert all((path, "proxy", 200) in state["requests"] for path in cache), state["requests"]
            wait_for(active, "Downloaded providers did not become active")
            print("Remote rules fetched through OneVPN; cache and active providers verified.", flush=True)
            probe("127.0.0.1", "DIRECT")
            probe("www.baidu.com", "DIRECT")
            probe("test.example.cn", "DIRECT")
            probe("223.5.5.5", "cn-ip")
            probe("[2400:3200::1]", "cn-ip")
            probe("1.1.1.1", "proxy")
            probe("[2606:4700:4700::1111]", "proxy")
            probe("www.google.com", "proxy")
            # A domain from the downloaded list and a suffix lookalike.
            probe("www.githubassets.com", "proxy")
            assert ("www.githubassets.com", "proxy") not in state["queries"]
            probe("fast.com.example", "proxy")
            probe("unlisted.example", "cn-ip")
            for host in DOWNLOADS:
                query_a(dns_port, host, IP)
                probe(host, "DIRECT")
            for host in SERVICES:
                query_a(dns_port, host, "223.5.5.5")
                probe(host, "proxy")
            probe("other.akamaized.net", "cn-ip")
            probe("notsteamcontent.com", "cn-ip")
            if client:
                for host, target in [(IP, "DIRECT"), (DOWNLOADS[0], "DIRECT"),
                                     (SERVICES[0], "proxy"), ("223.5.5.5", "proxy")]:
                    output = subprocess.check_output(
                        [client, "-q", "-fsS", "--noproxy", "", "--proxy", f"http://{IP}:{mixed}",
                         "--max-time", "6", f"http://{host}:{origin}/probe"], timeout=8)
                    assert output.decode() == target, (host, target, output)
                print("Process fallback matched a literal mainland address after LAN and download rules.", flush=True)
            expected = {("tunnel.example", "DIRECT"), ("www.baidu.com", "DIRECT"), ("test.example.cn", "DIRECT"),
                        ("fast.com.example", "proxy"), ("unlisted.example", "proxy"),
                        ("other.akamaized.net", "proxy"), ("notsteamcontent.com", "proxy")}
            expected.add(("servicewechat.com.example", "proxy"))
            expected.update((host, "DIRECT") for host in domestic)
            expected.update((host, "DIRECT") for host in DOWNLOADS)
            expected.update((host, "proxy") for host in SERVICES)
            expected.add(("ad.12306.cn", "DIRECT"))
            # An explicit domain exception chooses OneVPN before any IP rule
            # needs to resolve the name. The HTTP tunnel receives the domain.
            if not policy["allow_domains"]:
                expected.add(("ad.doubleclick.net", "proxy"))
            assert state["queries"] == expected, state["queries"]
            check_ads()
            print("Steam CDN and client downloads direct; services with a CN IP proxied; DNS paths OK.", flush=True)
            print("Domestic / foreign DoH, LAN, GeoSite, IPv4, IPv6 and DNS-to-GeoIP rules OK.", flush=True)
            state["requests"].clear()
            state["offline"] = True
            wait_for(lambda: all((path, "proxy", 503) in state["requests"] for path in cache),
                     "Mihomo did not refresh the providers")
            probe("www.bilibili.com", "DIRECT")
            probe("114.114.114.114", "cn-ip")
            probe("st.dl.eccdnx.com", "DIRECT")
            probe("store.steampowered.com", "proxy")
            assert ("www.bilibili.com", "DIRECT") in state["queries"] and loaded() and active()
            check_ads()
            print("Scheduled refresh returned 503; active rules and files retained.", flush=True)
        except Exception:
            print(log.read_text(encoding="utf-8", errors="replace")[-2600:])
            print("Providers:", state["requests"][-6:], "DNS:", state["queries"])
            raise
        finally:
            proc.terminate()
            proc.wait(timeout=6)
    test_server(root, listen, ca, origin, state)


def rule_inputs():
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group()
    source.add_argument("--snapshot", type=Path)
    source.add_argument("--upstream", action="store_true")
    custom = parser.add_mutually_exclusive_group()
    custom.add_argument("--ads-off", action="store_true")
    custom.add_argument("--exception", action="store_true")
    for name in ("--concord", "--process"):
        parser.add_argument(name, action="store_true")
    args = parser.parse_args()
    keys = ["MRS_DIR", "ADS_DIR"]
    if args.upstream:
        for key in keys:
            os.environ.pop(key, None)
        print("Rules from upstream", flush=True)
    elif args.snapshot:
        root = args.snapshot.resolve()
        for row in Path(__file__).with_name("rules.sha256").read_text().splitlines():
            digest, filename = row.split()
            path = root / filename
            if not path.is_file() or hashlib.sha256(path.read_bytes()).hexdigest() != digest:
                parser.error(f"Missing or changed snapshot file: {filename}")
        for key in keys:
            os.environ[key] = str(root)
        print("Fixed rule snapshot verified", flush=True)


if __name__ == "__main__":
    rule_inputs()
    with tempfile.TemporaryDirectory() as folder, contextlib.ExitStack() as stack:
        main(Path(folder).resolve(), stack)
