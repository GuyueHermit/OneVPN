"""Test new connections with previously downloaded, synthetic OneVPN subscriptions."""
import concurrent.futures
import contextlib
import copy
import hashlib
import http.client
import http.server
import os
from pathlib import Path
import socket
import ssl
import subprocess as sp
import sys
import tempfile
import threading

import yaml
from network_vm import Echo, fetch, ready
from smoke import pick
from deployment_vm import app, require_lab


def profiles():
    _, cred = app.read_state()
    return {name: yaml.safe_load(fetch(item["token"], "clash.yaml"))["proxies"]
            for name, item in (("main", cred), *cred.get("devices", {}).items())}


def hy2(nodes):
    return next(n for n in nodes if n["type"] == "hysteria2")


class IPv6(http.server.ThreadingHTTPServer):
    address_family = socket.AF_INET6


def send(conn):
    conn.request("GET", "/")
    res = conn.getresponse()
    return res.status == 200 and res.read() == b"ok"


@contextlib.contextmanager
def sessions(entries, ipv6=False, *, concord=False):
    require_lab()
    target = "2001:db8:ab::1" if ipv6 else "192.0.2.18"
    with contextlib.ExitStack() as stack:
        tmp = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        kind = IPv6 if ipv6 else http.server.ThreadingHTTPServer
        httpd = stack.enter_context(kind((target, 0), Echo))
        threading.Thread(target=httpd.serve_forever, args=(.05,), daemon=True).start()
        stack.callback(httpd.shutdown)
        # The installed service can itself be on 16000+i. Verify both
        # transports for every mixed listener before launching the client.
        listeners, nodes, used = [], [], {httpd.server_port}
        if concord:
            leaf = app.live_pem()["certificate"].split("-----END CERTIFICATE-----", 1)[0]
            der = ssl.PEM_cert_to_DER_cert(leaf + "-----END CERTIFICATE-----")
            pin = hashlib.sha256(der).hexdigest()
        for i, entry in enumerate(copy.deepcopy(entries)):
            entry.update(name=f"test-{i}", server="127.0.0.1")
            if entry["type"] == "naive":
                entry["sni"] = "onevpn.test"
                if not concord:
                    entry["ca"] = Path("/root/ca.crt").read_text()
            if concord and entry["type"] in ("naive", "hysteria2", "tuic"):
                entry["fingerprint"] = pin
            entry.pop("ports", None)
            entry.pop("hop-interval", None)
            nodes.append(entry)
            listeners.append(dict(name=f"local-{i}", type="mixed", listen="127.0.0.1",
                                  port=pick(used, "tcp udp"), proxy=entry["name"]))
        settings = dict(proxies=nodes, listeners=listeners, rules=["MATCH,REJECT"], ipv6=True)
        (tmp / "config.yaml").write_text(yaml.safe_dump(settings))
        client = [os.environ["CONCORD"], "run"] if concord else [os.environ.get("MIHOMO", "/usr/local/bin/mihomo")]
        engine = sp.Popen([*client, "-d", tmp, "-f", str(tmp / "config.yaml")],
                          cwd=tmp, stdout=sp.DEVNULL, stderr=sp.DEVNULL)
        stack.callback(engine.wait, timeout=8)
        stack.callback(engine.terminate)
        ready(engine, listeners)
        connections = []
        for listener in listeners:
            conn = http.client.HTTPConnection("127.0.0.1", listener["port"], timeout=5)
            conn.set_tunnel("[" + target + "]" if ipv6 else target, httpd.server_port)
            stack.callback(conn.close)
            connections.append(conn)
        yield connections
        assert engine.poll() is None


def verify(allow, reject=(), *, concord=False):
    # Fresh client, transport and application sockets for every assertion. An
    # invalid profile or a stopped server must never count as proof of revocation.
    assert allow
    entries = [*allow, *reject]
    def probe(conn):
        try:
            return send(conn)
        except (OSError, http.client.HTTPException) as exc:
            return type(exc).__name__
    with sessions(entries, concord=concord) as connections, concurrent.futures.ThreadPoolExecutor(max_workers=12) as pool:
        outcomes = list(pool.map(probe, connections))
    mismatch = [f"{i}/{node['type']}/{outcomes[i]}" for i, node in enumerate(entries)
                if (outcomes[i] is True) != (i < len(allow))]
    assert not mismatch, mismatch


def baseline(concord=False):
    docs = profiles()
    verify([node for entries in docs.values() for node in entries], concord=concord)
    print("PASS baseline", len(docs), "subscriptions, all real transports")


if __name__ == "__main__":
    require_lab()
    if sys.argv[2:] not in ([], ["--concord"]):
        sys.exit("usage: --disposable-qemu [--concord]")
    baseline(concord=bool(sys.argv[2:]))
