"""One real-time O05 trial inside a fresh, loopback-only QEMU network namespace."""
import concurrent.futures
import contextlib
from datetime import datetime
import hashlib
import http.client
import http.server
import json
import math
import os
import secrets
from pathlib import Path
import select
import socket
import socketserver
import ssl
import statistics
import struct
import subprocess
import sys
import threading
import time

import experiment as design
import smoke
import profiles as p
import yaml

IP = smoke.IP
clock = time.monotonic
STAGE = "isolation"


def command(*args):
    subprocess.run(args, timeout=5, check=True, capture_output=True)


def tc(*args):
    command("tc", *args)


class Link:
    """Only transport ports enter netem. Application and health origins remain local."""
    def __init__(self, cfg, ports):
        self.cfg, self.ports = cfg, ports
        tc("qdisc", "add", "dev", "lo", "root", "handle", "1:", "prio", "bands", "4", "priomap", *(["0"]*16))
        half, jitter = cfg["rtt_ms"]/2, cfg["jitter_ms"]/math.sqrt(2)
        delay = ["delay", f"{half:.3f}ms"]
        if jitter:
            delay += [f"{jitter:.3f}ms", "distribution", "normal"]
        loss = ["loss", "random", str(cfg["loss_pct"])+"%"] if cfg["loss_pct"] else []
        for band, args in ((2, delay + loss), (3, delay)):
            tc("qdisc", "add", "dev", "lo", "parent", f"1:{band}", "handle", f"{band}0:", "netem", *args)
        for port in set(ports.values()):
            self.classify(port, "dport", 2, 20)
            self.classify(port, "sport", 3, 21)

    def classify(self, port, kind, band, pref, proto=None):
        net = ["match", "ip", "protocol", str(proto), "0xff"] if proto else []
        tc("filter", "add", "dev", "lo", "parent", "1:", "protocol", "ip", "prio", str(pref),
           "u32", *net, "match", "ip", kind, str(port), "0xffff", "flowid", f"1:{band}")

    def impair(self, targets, mode):
        if not targets or mode == "dns":
            return
        if mode == "throttle":
            effect = ["limit", "24", "delay", f"{self.cfg['rtt_ms']/2}ms", "rate", "4kbit"]
        elif mode == "loss":
            effect = ["delay", f"{self.cfg['rtt_ms']/2}ms", "loss", "random", "50%"]
        else:
            effect = ["loss", "100%"]
        tc("qdisc", "add", "dev", "lo", "parent", "1:4", "handle", "40:", "netem", *effect)
        for key in sorted(targets):
            proto = 17 if key in ("naive-quic", "hy2") else 6
            for side in ("dport", "sport"):
                self.classify(self.ports[key], side, 4, 1, proto)

    def restore(self, targets, mode):
        if targets and mode != "dns":
            tc("filter", "del", "dev", "lo", "parent", "1:", "protocol", "ip", "prio", "1")
            tc("qdisc", "del", "dev", "lo", "parent", "1:4")


def calibrate(port, count=1000):
    """Send evenly spaced, numbered datagrams through both queues; measure actual RTT."""
    samples = []
    with socket.socket(type=socket.SOCK_DGRAM) as dst, socket.socket(type=socket.SOCK_DGRAM) as src:
        dst.bind((IP, port))
        src.bind((IP, 0))
        start, sent = clock(), 0
        while clock()-start < count * .0015 + 1.25 and len(samples) < count:
            now = clock()
            if sent < count and now >= start + sent*.0015:
                src.sendto(struct.pack("!Id", sent, now), dst.getsockname())
                sent += 1
            timeout = max(0, start + sent*.0015 - clock()) if sent < count else .015
            for ready in select.select([dst, src], [], [], timeout)[0]:
                packet, addr = ready.recvfrom(256)
                if ready is dst:
                    dst.sendto(packet, addr)
                else:
                    _, t0 = struct.unpack("!Id", packet)
                    samples.append(1000*(clock()-t0))
    if sent != count or len(samples) < count*.7:
        raise RuntimeError("calibration")
    return dict(calibration_n=sent, measured_rtt_ms=round(statistics.mean(samples), 3),
                measured_jitter_ms=round(statistics.pstdev(samples), 3),
                measured_loss_pct=round(100*(1-len(samples)/sent), 3))


class HealthServer(http.server.ThreadingHTTPServer):
    def finish_request(self, request, client_address):
        request.settimeout(6)
        with self.context.wrap_socket(request, server_side=True) as tls:
            super().finish_request(tls, client_address)


def health_context(root):
    ext = ("basicConstraints=critical,CA:FALSE\nextendedKeyUsage=serverAuth\n"
           "subjectAltName=IP:" + smoke.TARGET + "\n")
    (root / "health.ext").write_text(ext, encoding="ascii")
    command(smoke.OPENSSL, "x509", "-req", "-in", "leaf.csr", "-CA", "root.pem", "-CAkey", "root.key",
            "-set_serial", "6", "-days", "1", "-extfile", "health.ext", "-out", "health.pem")
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(root / "health.pem", root / "key.pem")
    return context


def warm_counts(probes, samples, start, deadline, now):
    # Include responses at the boundary, but never the ones that arrive after
    # it, even if scheduling delayed the observer's wakeup.
    end = min(now, deadline)
    return dict(warm_probes=sum(t <= end for t, *_ in probes),
                warm_requests=sum(t <= end and bool(name) for _, t, name in samples),
                warm_ms=round((end-start)*1000, 2))


def history_sample(item, now):
    """Keep at most four numeric observations per route. No controller payload is retained."""
    result = []
    wall = time.time()
    for entry in (item.get("history") or [])[-4:]:
        try:
            stamp = datetime.fromisoformat(entry["time"].replace("Z", "+00:00")).timestamp()
            result.append([round(now+stamp-wall, 3), int(entry["delay"])])
        except (ValueError, TypeError, AttributeError, KeyError, OverflowError, OSError):
            continue
    return result


class Origin(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def do_GET(self):
        health = self.path.endswith("/generate_204")
        code = 503 if health and self.server.broken else 204
        self.send_response(code)
        self.send_header("X-Route", self.server.route)
        self.send_header("Content-Length", "0")
        if health:
            size = len(self.raw_requestline) + len(self.headers.as_bytes()) + sum(map(len, self._headers_buffer)) + 2
            self.server.probes.append((clock(), self.server.route, size))
        try:
            self.end_headers()
        finally:
            if health:
                self.server.receipts.append((clock(), self.server.route, code, int(getattr(self, "reused", False))))
            self.reused = True

    do_HEAD = do_GET


class DNS(socketserver.BaseRequestHandler):
    def handle(self):
        data, sock = self.request
        if self.server.broken:
            self.server.missed += 1
            return
        idx = 12
        while data[idx]:
            idx += data[idx]+1
        a = struct.unpack("!H", data[idx+1:idx+3])[0] == 1
        answer = struct.pack("!HHHIH", 0xc00c, 1, 1, 0, 4) + socket.inet_aton(smoke.TARGET) if a else b""
        sock.sendto(data[:2] + struct.pack("!HHHHH", 0x8180, 1, int(a), 0, 0) + data[12:idx+5] + answer,
                    self.client_address)


def listen(stack, cls, handler):
    server = cls((IP, 0), handler)
    server.broken = False
    server.missed = 0
    threading.Thread(target=server.serve_forever, args=(.05,), daemon=True).start()
    stack.callback(server.server_close)
    stack.callback(server.shutdown)
    return server


def stop(proc):
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()


class Lab:
    def __init__(self, root, stack, item):
        global STAGE
        self.item = item
        self.interval = item["interval_s"]
        self.clients, self.probes, self.servers, self.dns = [], [], {}, {}
        self.samples, self.resources, self.decisions = [], [], []
        self.receipts, self.history, self.health = [], [], {}
        self.study = item.get("study", {})
        self.warm = {}
        self.executors = concurrent.futures.ThreadPoolExecutor(7)
        self.long = None
        self.interrupted = None
        self.lock = threading.Lock()
        self.root = root
        self.next_request, self.next_stat = 0, 0
        self.log = stack.enter_context((root / "worker.log").open("wb"))

        def start(*cmd):
            env = dict(os.environ, HOME=str(root), XDG_CONFIG_HOME=str(root), XDG_DATA_HOME=str(root))
            if STAGE == "client" and self.study.get("probe") == "https":
                env["SSL_CERT_FILE"] = str(root / "root.pem")
            proc = subprocess.Popen(cmd, env=env, cwd=root, stdout=self.log, stderr=self.log)
            stack.callback(stop, proc)
            self.clients.append(proc)
            return proc

        STAGE = "credentials"
        used = set()
        ports = {**p.PORTS, "web": smoke.pick(used)}
        for key in p.RECOMMENDED:
            ports[key] = smoke.pick(used, p.NODES[key][1])
        cfg = dict(host=IP, ports=ports, nodes=list(p.RECOMMENDED), naive=True, naive_port=smoke.pick(used, "tcp udp"))
        smoke.test_certificates(root, IP)
        cert, key = [(root / n).read_text() for n in ("cert.pem", "key.pem")]
        ca = (root / "root.pem").read_text()
        cred = p.credentials(IP, smoke.SB, smoke.OPENSSL, nodes=p.protocols(cfg))
        files = p.render(cfg, cred, cert, key)
        web = json.loads(files["web.json"])
        web["apps"]["http"]["servers"]["subscription"]["listen"] = [f"{IP}:{ports['web']}"]
        (root / "web.json").write_text(json.dumps(web), encoding="utf-8")
        STAGE = "caddy"
        caddy = start(smoke.C, "run", "--config", "web.json")
        smoke.wait_ready(ports["web"], [caddy])
        server = json.loads(files["server.json"])
        incoming = {v["tag"]: dict(v, listen=IP) for v in server.pop("inbounds")}
        naive = incoming.pop("naive")
        incoming["naive-https"] = dict(naive, network="tcp")
        incoming["naive-quic"] = dict(naive, network="udp")
        STAGE = "netem"
        cal = smoke.pick(used, "udp")
        targets = {k: v["listen_port"] for k, v in incoming.items()}
        self.link = Link(item, dict(targets, calibration=cal))
        STAGE = "calibration"
        self.calibration = calibrate(cal)
        if self.calibration["measured_rtt_ms"] < .7 * item["rtt_ms"]:
            raise ValueError("calibration")
        STAGE = "transport"
        tls = self.study.get("probe") == "https"
        if tls:
            if item["fault"] == "dns":
                raise ValueError("HTTPS companion uses an IP test origin")
            context = health_context(root)
            used.add(443)
        dst = smoke.pick(used)
        host = "route.onevpn.test" if item["fault"] == "dns" else smoke.TARGET
        self.url, self.destination = f"http://{host}:{dst}", (host, dst)
        for name, inbound in incoming.items():
            origin = self.servers[name] = listen(stack, http.server.ThreadingHTTPServer, Origin)
            origin.route, origin.probes, origin.receipts = name, self.probes, self.receipts
            if tls:
                health = self.health[name] = listen(stack, HealthServer, Origin)
                health.route, health.probes, health.receipts, health.context = name, self.probes, self.receipts, context
            delivery = {"ip_cidr": [smoke.TARGET + "/32"], "port": [dst], "action": "route",
                        "outbound": "direct", "override_address": IP, "override_port": origin.server_port}
            conf = dict(server, inbounds=[inbound])
            if item["fault"] == "dns":
                dns = self.dns[name] = listen(stack, socketserver.UDPServer, DNS)
                conf["dns"] = {"disable_cache": True, "servers": [{"type": "udp", "tag": "lab",
                               "server": IP, "server_port": dns.server_address[1]}], "final": "lab"}
                conf["route"] = {"default_domain_resolver": "lab", "rules": [
                    {"action": "resolve", "strategy": "ipv4_only"}, delivery, {"action": "reject"}]}
            else:
                checks = [dict(delivery, port=[443], override_port=health.server_port)] if tls else []
                conf["route"] = dict(server["route"], rules=[delivery, *checks, *server["route"]["rules"]])
            (root / (name + ".json")).write_text(json.dumps(conf), encoding="utf-8")
            start(smoke.SB, "run", "-c", name + ".json")
        smoke.wait_ready(ports["reality"], self.clients)
        STAGE = "client"
        concord = item["engine"] == "CONCORD"
        doc = yaml.safe_load(files["clash.yaml"])
        pin = hashlib.sha256(ssl.PEM_cert_to_DER_cert(cert)).hexdigest()
        for node in doc["proxies"]:
            if node["type"] == "naive" and not concord:
                node["ca"] = ca
            elif node["type"] in ("hysteria2", "naive"):
                node["fingerprint"] = pin
        group = next(g for g in doc["proxy-groups"] if g["type"] == item["policy"])
        if group != design.settings()[item["policy"]] or "DIRECT" in group["proxies"]:
            raise ValueError("group")
        probe = f"https://{smoke.TARGET}" if tls else self.url
        group.update(interval=self.interval, url=probe + "/generate_204")
        self.mixed = smoke.pick(used)
        self.api, self.secret = smoke.pick(used), secrets.token_hex(24)
        self.group = group
        self.labels = {p.NODES[n][2]: n for n in p.RECOMMENDED}
        self.labels.update({v: k for k, v in p.NAIVE_NAMES.items()})
        test = {"proxies": doc["proxies"], "proxy-groups": [group], "mixed-port": self.mixed,
                "external-controller": IP + ":" + str(self.api), "secret": self.secret,
                "bind-address": IP, "allow-lan": False, "rules": ["MATCH," + group["name"]],
                "tls": {"custom-certifactes": [ca]}, "log-level": "warning"}
        (root / "client.yaml").write_text(p.yaml_text(test), encoding="utf-8")
        cmd = [os.environ["CONCORD"], "run"] if concord else [smoke.M]
        self.started = clock()
        start(*cmd, "-d", str(root), "-f", "client.yaml")
        smoke.wait_ready(self.mixed, self.clients)
        stack.callback(self.executors.shutdown, True)
        stack.callback(self.close_long)

    def close_long(self):
        if self.long:
            self.long.close()

    def request(self, conn, path):
        try:
            conn.request("GET", path if conn is self.long else self.url + path)
            reply = conn.getresponse()
            reply.read(1024)
            name = reply.getheader("X-Route")
            if reply.status == 204 and name in self.servers:
                return name
        except (OSError, http.client.HTTPException):
            pass
        return None

    def decision(self, now):
        """Sample the engine's own delay history separately from the observed request route."""
        conn = http.client.HTTPConnection(IP, self.api, timeout=.5)
        try:
            conn.request("GET", "/proxies", headers={"Authorization": "Bearer " + self.secret})
            response = conn.getresponse()
            items = json.loads(response.read(1048576))["proxies"]
            chosen = self.labels[items[self.group["name"]]["now"]]
            values = {}
            for label, key in self.labels.items():
                history = items[label].get("history") or []
                values[key] = int(history[-1]["delay"]) if history else None
            self.decisions.append([round(now-self.started, 2), chosen, values])
            if self.study:
                t = clock()-self.started
                self.history.append([round(t, 3), {k: history_sample(items[n], t) for n, k in self.labels.items()}])
        except (OSError, ValueError, TypeError, KeyError, http.client.HTTPException):
            pass
        finally:
            conn.close()

    def probe(self):
        begin = clock()
        conn = http.client.HTTPConnection(IP, self.mixed, timeout=4)
        try:
            name = self.request(conn, "/new")
        finally:
            conn.close()
        with self.lock:
            self.samples.append((begin, clock(), name))

    def observe(self, end, condition=None):
        while clock() < end:
            now = clock()
            if now >= self.next_request:
                self.executors.submit(self.probe)
                self.next_request = now + .75
            if now >= self.next_stat:
                if any(proc.poll() is not None for proc in self.clients):
                    raise RuntimeError("engine stopped")
                stats = [Path(f"/proc/{proc.pid}/stat").read_text().split() for proc in self.clients]
                cpu = sum(int(s[13])+int(s[14]) for s in stats)/os.sysconf("SC_CLK_TCK")
                rss = sum(int(s[23]) for s in stats)*os.sysconf("SC_PAGE_SIZE")/(1 << 20)
                self.resources.append((round(now-self.started, 2), round(cpu, 3), round(rss, 2)))
                if len(self.resources) % 3 == 1:
                    self.decision(now)
                self.next_stat = now + 1
            if condition and condition():
                return
            time.sleep(min(.04, max(0, end-clock())))

    def run(self):
        global STAGE
        STAGE = "warmup"
        start = clock()
        deadline = start + self.interval + 15

        def readiness():
            with self.lock:
                return warm_counts(list(self.probes), self.samples, start, deadline, clock())

        self.observe(deadline, lambda: design.warmup(readiness()) == "full")
        self.warm = readiness()
        if design.warmup(self.warm) == "insufficient":
            return dict(outcome="failed", reason="no_warm_route", **self.calibration, **self.warm)
        self.long = http.client.HTTPConnection(IP, self.mixed, timeout=5)
        self.long.set_tunnel(*self.destination)
        self.long_route = self.request(self.long, "/hold")
        sock = self.long.sock
        interval = self.interval
        anchor = self.probes[0][0]
        target_time = anchor + self.item["phase"]*interval
        while target_time < clock() + .1:
            target_time += interval
        self.observe(target_time)
        initial = [r for _, _, r in self.samples if r]
        victim = initial[-1]
        mode = self.item["fault"]
        tcp = {"naive-https", *(name for name in p.RECOMMENDED if "tcp" in p.NODES[name][1])}
        targets = (set() if mode in ("steady", "probe") else set(self.servers) if mode in ("all", "vps")
                   else tcp if mode == "tcp" else set(self.servers)-tcp if mode == "udp" else {victim})
        STAGE = "fault"
        fault = clock()
        if mode == "probe":
            for server in [*self.servers.values(), *self.health.values()]:
                server.broken = True
        elif mode == "dns":
            self.dns[victim].broken = True
        # Keep the client transports reachable when simulating a shared
        # upstream outage. Drop every VPS -> test-origin TCP flow instead.
        if mode == "vps":
            tc("qdisc", "add", "dev", "lo", "parent", "1:4", "handle", "40:", "netem", "loss", "100%")
            for server in [*self.servers.values(), *self.health.values()]:
                for side in ("dport", "sport"):
                    self.link.classify(server.server_port, side, 4, 1, 6)
        else:
            self.link.impair(targets, mode)
        effective = clock()

        def check_long():
            if self.long_route and sock:
                self.interrupted = not (self.request(self.long, "/hold") == self.long_route and self.long.sock is sock)
        long_task = self.executors.submit(check_long)
        self.observe(effective + 2*interval + 8)
        STAGE = "restore"
        restore_start = clock()
        self.link.restore(targets, mode)
        for server in [*self.servers.values(), *self.health.values(), *self.dns.values()]:
            server.broken = False
        restored = clock()
        long_task.result()
        self.observe(restored + self.study.get("windows", 2)*interval + 6)
        end = clock()
        STAGE = "summarize"
        with self.lock:
            samples = list(self.samples)
        during = [(t, name) for t0, t, name in samples if t0 >= effective and t <= restored]
        valid = set(self.servers) - targets
        recovered = [t for t, name in during if name in valid]
        streak = [during[i+2][0] for i in range(len(during)-2)
                  if all(name in valid for _, name in during[i:i+3])]
        after = [(t, name) for t0, t, name in samples if t0 >= restored and name]
        wanted = "naive-https"
        failback = [t for t, name in after if name == wanted]
        prior = [name for _, t, name in samples if t < fault and name]
        def switches(seq):
            return sum(a != b for a, b in zip(seq, seq[1:]))
        successes = [name for _, name in during if name in valid]
        run, longest = 0, 0
        for _, name in during:
            run = 0 if name else run + 1
            longest = max(longest, run)
        outcome, reason = "ok", ""
        if mode in ("all", "vps"):
            if any(name for t, name in during if t > effective + 4):
                outcome, reason = "failed", "unexpected_route"
        elif not recovered or not streak:
            outcome, reason = "timeout", "no_sustained_alternate"
        if not after:
            outcome, reason = "timeout", "no_post_fault_route"
        if mode == "dns" and not self.dns[victim].missed:
            outcome, reason = "failed", "dns_not_exercised"
        if self.item["policy"] == "fallback" and after and after[-1][1] != wanted:
            outcome, reason = "failed", "no_priority_return"
        # A path changing once when the preferred transport comes back is expected.
        post_switches = switches([n for _, n in after])
        if self.item["policy"] == "fallback" and after and after[0][1] != wanted and after[-1][1] == wanted:
            post_switches = max(0, post_switches - 1)
        selectable = 0
        outside = 0
        if self.item["policy"] == "url-test":
            for stamp, chosen, delays in self.decisions:
                if not delays.get(chosen):
                    continue
                selectable += 1
                outside += int(delays[chosen] > min(d for d in delays.values() if d) + self.group["tolerance"])

        def elapsed(stamp, zero=fault):
            return round(1000*(stamp-zero), 2)

        previous_probes = [t for t, name, _ in self.probes if t <= fault and name == victim]
        traces = dict(receipts=[[elapsed(t), name, code, reuse] for t, name, code, reuse in self.receipts],
                      history=self.history) if self.study else {}
        return dict(outcome=outcome, reason=reason, victim=victim, targets=sorted(targets), **self.calibration,
                    effective_ms=elapsed(effective), restore_start_ms=elapsed(restore_start),
                    restored_ms=elapsed(restored), cutoff_ms=elapsed(end), **self.warm, **traces,
                    phase_since_probe_ms=elapsed(fault, previous_probes[-1]) if previous_probes else None,
                    recovery_ms=elapsed(recovered[0]) if recovered and targets else None,
                    sustained_ms=elapsed(streak[0]) if streak and targets else None,
                    failback_ms=elapsed(failback[0], restored) if failback and self.item["policy"] == "fallback" else None,
                    false_switches=switches(prior) + (switches(successes) if mode == "steady" else 0),
                    oscillations=post_switches, fault_switches=switches(successes),
                    delay_samples=selectable, outside_tolerance=outside, decisions=self.decisions,
                    injection_since_start_s=round(fault-self.started, 3),
                    longest_failed_run=longest, long_interrupted=self.interrupted, long_route=self.long_route,
                    probe_count=len(self.probes), probe_bytes=sum(size for _, _, size in self.probes),
                    cpu_s=self.resources[-1][1], peak_rss_mib=max(r[2] for r in self.resources),
                    dns_drops=sum(d.missed for d in self.dns.values()),
                    probes=[[elapsed(t), name, size] for t, name, size in self.probes],
                    requests=[[elapsed(t0), elapsed(t), name] for t0, t, name in samples],
                    resources=self.resources)


if __name__ == "__main__":
    result = Path(sys.argv[2])
    try:
        design.guard()
        if {n for _, n in socket.if_nameindex()} != {"lo"} or os.path.samefile("/proc/self/ns/net", "/proc/1/ns/net"):
            raise RuntimeError("requires a fresh network namespace")
        command("ip", "link", "set", "lo", "up")
        with contextlib.ExitStack() as stack:
            lab = Lab(Path.cwd(), stack, json.loads(sys.argv[1]))
            payload = lab.run()
    except Exception as exc:
        payload = design.blocked(STAGE, exc)
        if "lab" in globals():
            payload.update(lab.warm)
    result.write_text(json.dumps(payload), encoding="utf-8")
