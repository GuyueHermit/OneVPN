"""Full subscription and native tunnel checks. Only for the disposable, installed QEMU lab."""
from contextlib import ExitStack
import http.server
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import subprocess as sp
import sys
import tempfile
import threading
import time

from deployment_vm import app, check, require_lab, svc
from identity_vm import IPv6
from network_vm import Echo, run
from patch_vm import safety


def isolated():
    # sing-box suspends its WireGuard UDP sockets when Linux has no default route.
    # Never give this namespace an external interface or modify the caller's routes.
    if (os.path.samefile("/proc/self/ns/net", "/proc/1/ns/net") or
            {n for _, n in socket.if_nameindex()} != {"lo"} or run("ip", "route", "show", "default")):
        sys.exit("expected an empty network namespace")
    run("ip", "link", "set", "lo", "up")
    run("ip", "route", "add", "default", "dev", "lo")
    for agent in ([], ["--concord"]):
        for flags in (["--ip", "--naive", "--split-naive"], ["--naive"], ["--ip"],
                      ["--shadowrocket", "--naive"],
                      ["--shadowrocket", "--ip", "--recommended", "--naive"],
                      ["--ip", "--recommended", "--naive", "--split-naive"]):
            cmd = [sys.executable, "-B", str(Path(__file__).with_name("smoke.py")), *flags, *agent]
            probe = sp.run(cmd, stdout=sp.PIPE, stderr=sp.STDOUT, timeout=120)
            assert probe.returncode == 0, (*flags, *agent)
            print("PASS", "Concord" if agent else "Mihomo", *flags,
                  sum(line.endswith(b" OK") for line in probe.stdout.splitlines()), "paths", flush=True)


def stop(proc):
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(10)
        except sp.TimeoutExpired:
            proc.kill()
            proc.wait()


def native(*, protected=False):
    check()
    cfg, creds = app.read_state()
    family = cfg["egress"]
    assert family in ("dual", "ipv4", "ipv6") and {"wg", "ovpn"} <= set(cfg["nodes"])
    rules = app.exposure.load(svc.LIVE).get("ufw")
    if protected:
        assert rules and app.exposure.ufw_enabled() and not app.fw.pending()
        live = app.exposure.ufw_state()
        for name in ("wg", "ovpn"):
            key = f"{cfg['ports'][name]}/udp"
            assert app.exposure.owned(live, key, rules[key])
            app.exposure.require_loaded(live, key)
    else:
        assert not rules
    source = app.p.native_files(cfg, creds)
    for filename, text in source.items():
        assert (svc.LIVE / filename).read_text() == text
    for tool in ("ip", "wg", "wg-quick", "openvpn"):
        if not shutil.which(tool):
            sys.exit("missing " + tool)
    # Endpoints exist only inside this guest. The client has no path to either
    # target before creating its tunnel. Never let a helper write the guest DNS.
    ident = secrets.token_hex(4)
    ns, forward = "ov-" + ident, "ovs" + ident
    server, local = "198.18.246.1", "198.18.246.2"
    targets = {"-4": "192.0.2.18", "-6": "2001:db8:ab::1"}
    with ExitStack() as stack:
        root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        ports = {}
        received = []

        class Counted(Echo):
            def do_GET(self):
                received.append(self.server.server_address[0])
                super().do_GET()

        for version, ip in targets.items():
            cls = IPv6 if version == "-6" else http.server.ThreadingHTTPServer
            echo = stack.enter_context(cls((ip, 0), Counted))
            threading.Thread(target=echo.serve_forever, daemon=True).start()
            stack.callback(echo.shutdown)
            ports[ip] = str(echo.server_port)

        run("ip", "netns", "add", ns)
        stack.callback(run, "ip", "netns", "del", ns)
        run("ip", "link", "add", forward, "type", "veth", "peer", "name", "peer0", "netns", ns)
        stack.callback(run, "ip", "link", "del", forward)
        run("ip", "addr", "add", server + "/30", "dev", forward)
        run("ip", "link", "set", forward, "up")
        addr = ["ip", "-n", ns]
        client = ["ip", "netns", "exec", ns]
        run(*addr, "addr", "add", local + "/30", "dev", "peer0")
        for dev in ("lo", "peer0"):
            run(*addr, "link", "set", dev, "up")

        def no_access():
            for ver, ip in targets.items():
                result = sp.run([*addr, ver, "route", "get", ip], capture_output=True, timeout=5)
                assert result.returncode != 0, "unexpected route outside tunnel"

        def transfer(dev):
            for ver, ip in targets.items():
                run(*addr, ver, "route", "add", ip, "dev", dev)
                assert " dev " + dev + " " in run(*addr, ver, "route", "get", ip)
            allowed = [ip for ver, ip in targets.items() if family in ("dual", "ipv" + ver[-1])]
            blocked = [ip for ip in targets.values() if ip not in allowed]
            # Check the allowed family on each side of a negative result. A stopped
            # service or broken tunnel cannot prove that an address policy works.
            for ip in [*allowed, *blocked, *allowed]:
                n = len(received)
                reply = sp.run([*client, sys.executable, "-Bc",
                                "import http.client,sys\n"
                                "c=http.client.HTTPConnection(sys.argv[1],int(sys.argv[2]),timeout=6)\n"
                                "try:\n"
                                " c.request('GET','/');r=c.getresponse()\n"
                                " if r.status!=200 or r.read()!=b'ok':sys.exit(4)\n"
                                "except (OSError,http.client.HTTPException):sys.exit(3)\n"
                                "finally:c.close()", ip, ports[ip]], capture_output=True, timeout=10)
                assert reply.returncode == (0 if ip in allowed else 3), (family, dev, reply.returncode)
                assert received[n:] == ([ip] if ip in allowed else []), (family, dev)

        no_access()
        # Keep all peer material. As in the app tests, only substitute the lab endpoint.
        wg = root / "wg0.conf"
        wg.write_text(source["wg.conf"].replace("Endpoint = onevpn.test:", "Endpoint = " + server + ":"))
        wg.chmod(0o600)
        stripped = sp.run(["wg-quick", "strip", str(wg)], capture_output=True, timeout=10, check=True)
        run(*addr, "link", "add", "wg0", "type", "wireguard")
        sp.run([*client, "wg", "setconf", "wg0", "/dev/stdin"], input=stripped.stdout,
               capture_output=True, timeout=10, check=True)
        lines = dict(line.split(" = ", 1) for line in source["wg.conf"].splitlines() if " = " in line)
        for ip in lines["Address"].split(", "):
            run(*addr, "addr", "add", ip, "dev", "wg0", "nodad")
        run(*addr, "link", "set", "wg0", "mtu", lines["MTU"], "up")
        transfer("wg0")
        assert int(run(*client, "wg", "show", "wg0", "latest-handshakes").split()[-1]) > 0
        run(*addr, "link", "del", "wg0")
        no_access()
        print("PASS installed wg.conf with kernel WireGuard, IPv4 and IPv6, no direct route, egress", family, flush=True)

        vpn = root / "client.ovpn"
        vpn.write_text(source["client.ovpn"].replace("remote onevpn.test ", "remote " + server + " "))
        vpn.chmod(0o600)
        # OpenVPN 2.5 on Jammy predates DCO. Request a userspace tunnel
        # explicitly on clients advertising the flag, and keep all defaults
        # from client.ovpn apart from the test namespace's route controls.
        usage = sp.run(["openvpn", "--help"], capture_output=True, timeout=10)
        assert usage.returncode in (0, 1) and b"--route-noexec" in usage.stdout
        dco = ["--disable-dco"] if b"--disable-dco" in usage.stdout else []
        proc = sp.Popen([*client, "openvpn", "--config", str(vpn), "--dev", "tun0", "--route-noexec",
                         *dco, "--script-security", "1"], stdout=sp.DEVNULL, stderr=sp.DEVNULL)
        stack.callback(stop, proc)
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            assert proc.poll() is None, "OpenVPN client exited"
            entries = json.loads(run(*addr, "-j", "addr", "show"))
            if any(any(a["family"] == "inet" for a in d["addr_info"]) for d in entries if d["ifname"] == "tun0"):
                break
            time.sleep(.2)
        else:
            raise TimeoutError("OpenVPN client did not establish a tunnel")
        transfer("tun0")
        stop(proc)
        no_access()
        print("PASS installed client.ovpn with OpenVPN, IPv4 and IPv6, no direct route, egress", family)
    check()


if __name__ == "__main__":
    safety()
    require_lab()
    if not __debug__ or os.environ.get("GITHUB_ACTIONS"):
        sys.exit("run locally with assertions enabled")
    if sys.argv[2:] == ["full"]:
        sp.run(["unshare", "--net", "--", sys.executable, "-B", __file__, "--disposable-qemu",
                "isolated"], check=True, timeout=1600)
    elif sys.argv[2:] == ["isolated"]:
        isolated()
    elif sys.argv[2:] in (["native"], ["native-ufw"]):
        native(protected=sys.argv[2] == "native-ufw")
    else:
        sys.exit("usage: --disposable-qemu full|native|native-ufw")
