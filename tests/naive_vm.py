"""Local Naive HTTPS/QUIC in a disposable QEMU guest. 'rotate' changes test credentials."""
import contextlib
import http.client
import json
import os
from pathlib import Path
import socket
import socketserver
import struct
import subprocess
import sys
import tempfile
import threading
import time

import yaml

TARGET = "192.0.2.99"
LIVE = Path("/var/lib/onevpn/current")
LOCAL = "127.0.0.1"


class StreamEcho(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(8)
        while data := self.request.recv(65536):
            self.request.sendall(data)


class PacketEcho(socketserver.BaseRequestHandler):
    def handle(self):
        data, endpoint = self.request
        endpoint.sendto(data, self.client_address)


def fetch(cfg, token, name, code=200, agent="Mihomo"):
    client = http.client.HTTPSConnection(cfg["host"], cfg["ports"]["web"], timeout=8)
    with contextlib.closing(client):
        client.request("GET", f"/s/{token}/{name}", headers={"User-Agent": agent})
        response = client.getresponse()
        assert response.status == code, (name, response.status, code)
        if code == 200:
            assert "no-store" in response.getheader("Cache-Control", "")
        return response.read()


def parse(root, exe, doc, ok=True):
    config = root / "profile.yaml"
    config.write_bytes(doc)
    result = subprocess.run([exe, "-t", "-d", root, "-f", config], capture_output=True, timeout=25)
    assert (result.returncode == 0) == ok, (exe, result.returncode)
    if not ok:
        assert b"naive" in (result.stdout + result.stderr).lower()


def read_exact(stream, size):
    buf = bytearray()
    while len(buf) < size:
        block = stream.recv(size - len(buf))
        if not block:
            raise ConnectionError("Premature EOF from loopback")
        buf.extend(block)
    return bytes(buf)


def via_socks(proxy, command, address, port):
    s = socket.create_connection((LOCAL, proxy), timeout=10)
    try:
        s.sendall(b"\x05\x01\x00")
        assert read_exact(s, 2) == b"\x05\x00"
        s.sendall(bytes([5, command, 0, 1]) + socket.inet_aton(address) + struct.pack("!H", port))
        reply = read_exact(s, 4)
        assert reply[:3] == b"\x05\x00\x00", reply
        size = {1: 4, 4: 16}.get(reply[3])
        if size is None:
            size = read_exact(s, 1)[0]
        read_exact(s, size)
        return s, struct.unpack("!H", read_exact(s, 2))[0]
    except BaseException:
        s.close()
        raise


def exchange(proxy, target):
    stream, _ = via_socks(proxy, 1, TARGET, target)
    with stream:
        payload = os.urandom(65536)
        stream.sendall(payload)
        assert read_exact(stream, len(payload)) == payload
    with socket.socket(type=socket.SOCK_DGRAM) as udp:
        udp.bind((LOCAL, 0))
        udp.settimeout(10)
        ctrl, bind = via_socks(proxy, 3, LOCAL, udp.getsockname()[1])
        with ctrl:
            header = b"\0\0\0\1" + socket.inet_aton(TARGET) + struct.pack("!H", target)
            for i in range(10):
                packet = header + os.urandom(512)
                udp.sendto(packet, (LOCAL, bind))
                assert udp.recv(2048) == packet, i


def sessions(root, clients):
    with contextlib.ExitStack() as stack:
        subprocess.run(["ip", "address", "add", TARGET + "/32", "dev", "lo"], check=True)
        stack.callback(subprocess.run, ["ip", "address", "del", TARGET + "/32", "dev", "lo"], check=True)
        tcp = stack.enter_context(socketserver.ThreadingTCPServer((TARGET, 0), StreamEcho))
        tcp.daemon_threads = True
        origin = tcp.server_address[1]
        udp = stack.enter_context(socketserver.UDPServer((TARGET, origin), PacketEcho))
        for server in tcp, udp:
            threading.Thread(target=server.serve_forever, daemon=True).start()
            stack.callback(server.shutdown)
        listeners = []
        for index, node in enumerate(clients):
            listeners.append({"name": "local-" + str(index), "type": "mixed", "listen": LOCAL,
                              "port": 33001 + index, "proxy": node["name"]})
        config = {"proxies": clients, "listeners": listeners, "rules": ["MATCH,REJECT"],
                  "hosts": {"onevpn.test": LOCAL, "tls.onevpn.test": LOCAL}, "log-level": "warning"}
        path = root / "session.yaml"
        path.write_text(yaml.safe_dump(config))
        proc = subprocess.Popen(["mihomo", "-d", root, "-f", path], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        stack.callback(proc.wait, timeout=10)
        stack.callback(proc.terminate)
        for _ in range(80):
            assert proc.poll() is None, "Mihomo rejected the runtime config"
            try:
                socket.create_connection((LOCAL, listeners[0]["port"]), timeout=.1).close()
                break
            except OSError:
                time.sleep(.1)
        else:
            raise RuntimeError("Mihomo did not start the test listener")
        for listener in listeners:
            exchange(listener["port"], origin)
            print("PASS", listener["proxy"], "64 KiB TCP + 10 x 512 B UDP", flush=True)


def rotate(cfg, cred):
    """Check authorization changes against the currently installed lab release."""
    assert cfg.get("naive_port") and "spare" not in cred.get("devices", {})
    filename = "clash.yaml"

    def command(*args):
        subprocess.run(["onevpn", *args], check=True, capture_output=True, timeout=120)
        current = json.loads((LIVE / "state.json").read_bytes())
        assert current["settings"] == cfg
        return current["credentials"]

    def active(item, user):
        doc = yaml.safe_load(fetch(cfg, item["token"], filename))
        clients = [node for node in doc["proxies"] if node["type"] == "naive"]
        assert len(clients) == 2
        assert all(c["username"] == user and c["password"] == item["pw"]["naive"] for c in clients)
        # Rotating the Naive credential must change only those two passwords.
        for node in clients:
            node.pop("password")
        return doc

    def retired(item):
        for path in (filename, "mihomo-naive.yaml"):
            fetch(cfg, item["token"], path, 404)

    def no_longer_served(item):
        for file in ("server.json", "web.json", "state.json"):
            assert item["pw"]["naive"].encode() not in (LIVE / file).read_bytes()

    before = active(cred, "onevpn")
    first = command("device", "add", "spare")["devices"]["spare"]
    active(first, "device-spare")
    updated = command("device", "rotate", "spare")
    second = updated["devices"]["spare"]
    assert second["token"] != first["token"] and second["slot"] == first["slot"]
    retired(first)
    no_longer_served(first)
    assert active(updated, "onevpn") == before
    phone = active(second, "device-spare")
    current = command("rotate-node", "naive")
    assert current["token"] == updated["token"]
    assert active(current, "onevpn") == before
    no_longer_served(updated)
    assert active(current["devices"]["spare"], "device-spare") == phone
    for name, item in updated["devices"].items():
        assert item["token"] == current["devices"][name]["token"]
        no_longer_served(item)
    print("PASS device and Naive rotation, regular profiles and URLs retained")
    new = command("rotate-link")
    retired(current)
    assert new["pw"] == current["pw"] and new["devices"] == current["devices"]
    assert active(new, "onevpn") == before
    removed = command("device", "remove", "spare")
    assert "spare" not in removed["devices"]
    retired(new["devices"]["spare"])
    no_longer_served(new["devices"]["spare"])
    refreshed = command("rotate-all")
    retired(removed)
    no_longer_served(removed)
    active(refreshed, "onevpn")
    for name, item in removed.get("devices", {}).items():
        retired(item)
        no_longer_served(item)
        active(refreshed["devices"][name], "device-" + name)
    assert command("renew") == command("check") == refreshed
    print("PASS removed device, link and full rotation, renewal and retired endpoints")
    return refreshed


def main():
    if (sys.argv[1:2] != ["--disposable-qemu"] or os.geteuid() or
            "QEMU" not in Path("/sys/class/dmi/id/sys_vendor").read_text() or
            not Path("/root/ca.crt").is_file()):
        sys.exit("Only for a prepared disposable OneVPN QEMU guest")
    os.umask(0o077)
    state = json.loads((LIVE / "state.json").read_bytes())
    cfg, cred = state["settings"], state["credentials"]
    if cfg["host"] in ("onevpn.test", "tls.onevpn.test"):
        assert socket.gethostbyname(cfg["host"]) == LOCAL
    else:
        assigned = subprocess.check_output(["ip", "-o", "-4", "address", "show", "dev", "lo"], text=True)
        assert (cfg["host"] + "/32") in assigned.split()
    if sys.argv[2:] == ["rotate"]:
        cred = rotate(cfg, cred)
    elif sys.argv[2:]:
        sys.exit("Expected no command or 'rotate'")
    clients, secrets = [], set()
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        for label, identity in [("main", cred), *cred.get("devices", {}).items()]:
            assert len(clients) <= 64
            token = identity["token"]
            main = fetch(cfg, token, "clash.yaml")
            nodes = yaml.safe_load(main)["proxies"]
            parse(root, "mihomo", main)
            if not cfg.get("naive_port"):
                assert all(n["type"] != "naive" for n in nodes)
                parse(root, "mihomo35", main)
                fetch(cfg, token, "mihomo-naive.yaml", 404)
                continue
            assert fetch(cfg, token, "mihomo-naive.yaml") == main
            fetch(cfg, token, "compat.yaml", 404)
            parse(root, "mihomo35", main, ok=False)
            pair = [n for n in nodes if n["type"] == "naive"]
            assert [n["protocol"] for n in pair] == ["https", "quic"]
            assert [n["quic"] for n in pair] == [False, True]
            assert pair[0]["password"] == pair[1]["password"] == identity["pw"]["naive"]
            assert pair[0]["password"] not in secrets
            secrets.add(pair[0]["password"])
            for node in pair:
                assert node["port"] == cfg["naive_port"] and node["server"] == cfg["host"]
                assert node["udp"] and node["udp-over-tcp"] and node["udp-over-tcp-version"] == 2
                assert not node.get("skip-cert-verify", False)
                # The embedded client has its own trust store. Add only the lab
                # CA for the isolated transport test, after testing unmodified YAML.
                node["ca"] = Path("/root/ca.crt").read_text()
                node["name"] = label + "-" + node["protocol"]
                clients.append(node)
            print("PASS client versions and device credentials", label, len(nodes), flush=True)
        fetch(cfg, "invalid", "mihomo-naive.yaml", 404)
        if clients:
            sessions(root, clients)
        else:
            print("PASS all Naive subscription paths retired", flush=True)


if __name__ == "__main__":
    main()
