"""Echo the Android test app's labels in a dedicated, isolated lab."""
import argparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import re
import socket
import socketserver
import struct
import threading

HOST = "198.51.100.55"
SERVER = "192.0.2.18"
GATEWAY = "172.23.71.1"
ANDROID = "172.23.71.15"
PORT = 18088
LOG_LOCK = threading.Lock()


def reply(addr, data, proto):
    if not re.fullmatch(rb"[0-9a-f]{20}", data):
        return
    if addr == ANDROID:
        route = "direct"
    elif addr in (HOST, SERVER, GATEWAY):
        route = "proxy"
    else:
        route = "other"
    # TCP and UDP arrive on separate threads. Keep each observation atomic
    # even when Python streams unbuffered output through systemd.
    with LOG_LOCK:
        print(f"{proto} {route} {data.decode('ascii')}", flush=True)
    return route.encode("ascii") + b"-" + data


class Resp(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        result = reply(self.client_address[0], self.path[1:].encode(), "tcp")
        if result:
            self.send_response(200)
            self.send_header("Content-Length", str(len(result)))
            self.end_headers()
            self.wfile.write(result)


class Datagram(socketserver.BaseRequestHandler):
    def handle(self):
        data, sock = self.request
        result = reply(self.client_address[0], data, "udp")
        if result:
            sock.sendto(result, self.client_address)


class DNS(socketserver.BaseRequestHandler):
    def handle(self):
        data, sock = self.request
        if self.client_address[0] != ANDROID or not 17 < len(data) < 1024:
            return
        name, _, rest = data[12:].partition(b"\0")
        if len(rest) < 4:
            return
        found = name.lower() == b"\x07onevpn\x04test"
        answer = found and rest[:4] == b"\0\x01\0\x01"
        header = struct.pack("!HHHHH", 0x8180 if found else 0x8183, 1, int(answer), 0, 0)
        response = data[:2] + header + name + b"\0" + rest[:4]
        if answer:
            response += b"\xc0\x0c\0\1\0\1\0\0\0\x3c\0\4" + socket.inet_aton(SERVER)
        sock.sendto(response, self.client_address)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--disposable-qemu", action="store_true", required=True)
    parser.parse_args()
    if (socket.gethostname() != "onevpn-lab" or
            "QEMU" not in Path("/sys/class/dmi/id/sys_vendor").read_text() or
            Path("/sys/class/net/enp0s2/address").read_text().strip() != "52:54:00:90:00:04"):
        raise SystemExit("disposable private lab only")

    with (ThreadingHTTPServer((HOST, PORT), Resp) as web,
          socketserver.UDPServer((HOST, PORT), Datagram) as udp,
          socketserver.UDPServer((GATEWAY, 53), DNS) as dns):
        threading.Thread(target=web.serve_forever, daemon=True).start()
        threading.Thread(target=udp.serve_forever, daemon=True).start()
        print("ready", flush=True)
        dns.serve_forever()


if __name__ == "__main__":
    main()
