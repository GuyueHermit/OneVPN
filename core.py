"""Translate one systemd credential into private configs for a single service group."""
import contextlib
import hmac
import http.server
import json
import os
from pathlib import Path
import secrets
import selectors
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time


LOCAL = "127.0.0.1"
NATIVE = {"hy2": "hysteria", "xhttp": "xray"}


def programs(config):
    return {"sing-box"} | {NATIVE[i["tag"]] for i in config["inbounds"] if i["tag"] in NATIVE}


def gateway(config):
    # The native transports must pass both TCP and UDP through the same resolver,
    # address-family rules and private destination filters as every other inbound.
    reserved = {i["listen_port"] for i in config["inbounds"] + config.get("endpoints", [])}
    for _ in range(32):
        with socket.socket() as sock:
            sock.bind((LOCAL, 0))
            port = sock.getsockname()[1]
            if port not in reserved:
                return {"listen": LOCAL, "listen_port": port, "type": "socks", "tag": "policy",
                        "users": [{"username": "onevpn", "password": secrets.token_urlsafe(32)}]}
    raise RuntimeError("无法分配本地策略端口。")


def xray_config(node, bridge):
    tls = node["tls"]
    auth = bridge["users"][0]
    peer = {"address": LOCAL, "port": bridge["listen_port"],
            "user": auth["username"], "pass": auth["password"]}
    inbound = {
        "listen": node["listen"], "port": node["listen_port"], "protocol": "vless",
        "settings": {"decryption": "none", "clients": [{"id": u["uuid"]} for u in node["users"]]},
        "streamSettings": {
            "network": "xhttp", "xhttpSettings": {"path": node["transport"]["path"], "mode": "auto"},
            "security": "tls", "tlsSettings": {"alpn": tls["alpn"], "certificates": [
                {"certificate": tls["certificate"], "key": tls["key"]}]},
        },
    }
    return {"log": {"loglevel": "warning"}, "inbounds": [inbound],
            "outbounds": [{"protocol": "socks", "settings": peer}]}


def auth_server(users):
    # Hysteria userpass would change previously issued opaque passwords to user:pass.
    # Its local HTTP hook accepts those passwords unchanged, including device tokens.
    keys = [u["password"].encode() for u in users]
    if not keys or not all(keys) or len(set(keys)) != len(keys):
        raise ValueError("HY2 设备凭据无效。")
    path = "/" + secrets.token_hex(32)

    class Auth(http.server.BaseHTTPRequestHandler):
        timeout = 2

        def log_message(self, *args):
            pass

        def do_POST(self):
            try:
                size = int(self.headers.get("Content-Length", "0"))
                if self.path != path or not 0 < size <= 8192:
                    self.send_error(403)
                    return
                value = json.loads(self.rfile.read(size))["auth"].encode()
            except (ValueError, KeyError, AttributeError, TypeError, RecursionError):
                self.send_error(400)
                return
            match = next((str(i) for i, key in enumerate(keys) if hmac.compare_digest(key, value)), "")
            data = json.dumps({"ok": bool(match), "id": match}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

    server = http.server.HTTPServer((LOCAL, 0), Auth, bind_and_activate=False)
    server.allow_reuse_address = False
    try:
        server.server_bind()
        server.server_activate()
    except BaseException:
        server.server_close()
        raise
    return server, f"http://{LOCAL}:{server.server_port}{path}"


def hysteria_config(node, bridge, root, stack, check):
    addr = node["listen"]
    # Hysteria's correctnet selects udp6 for [::] and dual-stack udp for
    # an empty host. Keep explicit addresses scoped to the requested interface.
    host = "" if addr == "::" else f"[{addr}]" if ":" in addr else addr
    listen = f"{host}:{node['listen_port']}"
    tls = {}
    for field, key in (("cert", "certificate"), ("key", "key")):
        file = root / (field + ".pem")
        file.write_text("\n".join(node["tls"][key]) + "\n")
        tls[field] = str(file)
    users = node["users"]
    if len(users) == 1 and users[0]["password"]:
        auth = {"type": "password", "password": users[0]["password"]}
    else:
        server, url = auth_server(users)
        stack.enter_context(server)
        if not check:
            threading.Thread(target=server.serve_forever, args=(.1,), daemon=True).start()
            stack.callback(server.shutdown)
        auth = {"type": "http", "http": {"url": url}}
    peer = {"addr": f"{LOCAL}:{bridge['listen_port']}", **bridge["users"][0]}
    return {"listen": LOCAL + ":0" if check else listen, "tls": tls, "auth": auth,
            "outbounds": [{"name": "policy", "type": "socks5", "socks5": peer}]}


def configs(model, root, stack, check=False):
    native = {n["tag"]: n for n in model["inbounds"] if n["tag"] in NATIVE}
    if not native:
        return {"sing-box": model}
    bridge = gateway(model)
    local = [n for n in model["inbounds"] if n["tag"] not in native]
    result = {"sing-box": dict(model, inbounds=[*local, bridge])}
    if "xhttp" in native:
        result["xray"] = xray_config(native["xhttp"], bridge)
    if "hy2" in native:
        result["hysteria"] = hysteria_config(native["hy2"], bridge, root, stack, check)
    return result


def stop(children):
    for child in reversed(children):
        if child.poll() is None:
            child.terminate()
    deadline = time.monotonic() + 6
    for child in children:
        try:
            child.wait(timeout=max(0, deadline - time.monotonic()))
        except subprocess.TimeoutExpired:
            child.kill()
            child.wait()


def check_hysteria(cmd, env):
    # There is no config-only command. Bind a disposable loopback UDP socket.
    with subprocess.Popen(cmd, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT) as child:
        try:
            with selectors.DefaultSelector() as selector:
                selector.register(child.stdout, selectors.EVENT_READ)
                deadline = time.monotonic() + 8
                output = b""
                while selector.select(max(0, deadline - time.monotonic())):
                    chunk = os.read(child.stdout.fileno(), 4096)
                    if not chunk or time.monotonic() > deadline:
                        break
                    output = output[-128:] + chunk
                    if b"server up and running" in output:
                        return
            raise RuntimeError("Hysteria 2 配置未通过。")
        finally:
            stop([child])


def run(model, binaries, *, check=False, env=None):
    with contextlib.ExitStack() as stack:
        root = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="onevpn-core-")))
        plans = configs(model, root, stack, check)
        children = []
        stack.callback(stop, children)
        for name, plan in plans.items():
            file = root / (name + ".json")
            file.write_text(json.dumps(plan))
            if name == "sing-box":
                args = ["check" if check else "run", "-c", file]
            elif name == "xray":
                args = ["run", *(["-test"] if check else []), "-config", file]
            else:
                args = ["server", "--disable-update-check", "-l", "info" if check else "warn", "-c", file]
            cmd = [binaries / name, *args]
            if not check:
                children.append(subprocess.Popen(cmd, env=env))
            elif name == "hysteria":
                check_hysteria(cmd, env)
            elif subprocess.run(cmd, env=env, stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL, timeout=30).returncode:
                raise RuntimeError(f"{name} 配置未通过。")
        if not check:
            # An incomplete set of transports must never appear healthy to systemd.
            while all(child.poll() is None for child in children):
                time.sleep(.2)
            raise RuntimeError("代理内核异常退出。")


def main():
    os.umask(0o077)
    action, filename, directory = sys.argv[1:]
    if action not in ("run", "check"):
        raise ValueError("invalid action")

    def shutdown(*_):
        raise SystemExit(0)

    signal.signal(signal.SIGTERM, shutdown)
    signal.signal(signal.SIGINT, shutdown)
    run(json.loads(Path(filename).read_bytes()), Path(directory), check=action == "check")


if __name__ == "__main__":
    main()
