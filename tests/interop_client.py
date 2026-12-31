"""O01/O04. Import synthetic HTTPS subscriptions using the actual OneClash renderers."""
import argparse
import contextlib
import html
import re
from urllib.parse import parse_qs, urlsplit
import http.client
import itertools
import json
import os
from pathlib import Path
import secrets
import ssl
import subprocess
import tempfile
import time

import yaml

import doctor
import failover
import smoke
import profiles as p

FAMILY = ("ipv4", "ipv6", "dual")
POLICY = ("auto", "ipv4", "dual")


def download(root, port, token):
    tls = ssl.create_default_context(cafile=str(root / "root.pem"))
    with contextlib.closing(http.client.HTTPSConnection(smoke.IP, port, context=tls, timeout=6)) as conn:
        version = os.environ.get("ONECLASH_VERSION", "1.7.1")
        conn.request("GET", f"/s/{token}/clash.yaml", headers={"User-Agent": "OneClash/" + version})
        result = conn.getresponse()
        assert result.status == 200 and "no-store" in result.getheader("Cache-Control", "")
        return result.read(2**20).decode("utf-8")


def bridge(folder, platform):
    if platform == "win":
        cmd = [os.environ["DOTNET"], os.environ["ONECLASH_TESTS"]]
    else:
        cmd = [os.environ["JVM"], "-classpath", os.environ["ONECLASH_CLASSPATH"], "app.oneclash.OneVpnBridge"]
    subprocess.run([*cmd, folder], timeout=90, check=True)


def read(path, platform, local, mode):
    text = Path(f"{path}.{platform}.{local}.{mode}").read_text(encoding="utf-8-sig")
    return json.loads(text) if platform == "android" else yaml.safe_load(text)


def serve(root, settings, cred, cert, key):
    _, web, docs = p.documents(settings, cred, cert, key)
    port = settings["ports"]["web"]
    web["apps"]["http"]["servers"]["subscription"]["listen"] = [f"{smoke.IP}:{port}"]
    smoke.local_assets(web, root / "assets")
    (root / "web.json").write_text(json.dumps(web))
    env = dict(os.environ, XDG_CONFIG_HOME=str(root), XDG_DATA_HOME=str(root), APPDATA=str(root))
    proc = subprocess.Popen([smoke.C, "run", "--config", "web.json"], cwd=root, env=env,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        smoke.wait_ready(port, [proc])
        main = download(root, port, cred["token"])
        assert main == docs["clash.yaml"]
        device = download(root, port, cred["devices"]["lab"]["token"])
        assert device != main
        return main, device
    finally:
        proc.terminate()
        proc.wait(timeout=6)


def check_tun_family(inputs, output):
    """Capture only non-identifying fields from OneClash's 1.8.2 renderer."""
    evidence = {}
    for path, (egress, policy) in inputs.items():
        for kind in ("limited-auto", "limited-dual", "forced-v4"):
            doc = read(path, "win", kind, "tun")
            dns = doc["dns"]
            enabled = kind == "limited-dual"
            assert doc["ipv6"] is dns["ipv6"] is enabled
            assert dns.get("fake-ip-range6") == (p.FAKE6 if enabled else None)
            assert dns["default-nameserver"] == ["system"]
            tun = doc["tun"]
            assert tun["enable"] and tun["strict-route"]
            addresses = tun.get("inet6-address", [])
            assert addresses == (["fdfe:dcba:9876::1/126"] if enabled else [])
            assert doc["rules"][-1] == "MATCH,OneVPN"
            result = dict(ipv6=enabled, dns_ipv6=dns["ipv6"], pool=dns.get("fake-ip-range6"),
                          tun=addresses, strict=tun["strict-route"])
            key = f"{egress}/{policy}/{kind}"
            assert evidence.setdefault(key, result) == result
    assert len(inputs) == 18 and len(evidence) == 27
    output.with_suffix(".family.json").write_text(json.dumps(evidence, indent=2) + "\n")
    print("PASS Windows 54 profile overrides and 36 expected rejections")


def matrix(root, platform, output):
    smoke.test_certificates(root, smoke.IP)
    cert, key = [(root / path).read_text() for path in ("cert.pem", "key.pem")]
    cred = p.credentials(smoke.IP, smoke.SB, smoke.OPENSSL, nodes=[*p.RECOMMENDED, "naive", "https"])
    cred["devices"] = {"lab": p.new_device(3)}
    p.credentials(smoke.IP, smoke.SB, smoke.OPENSSL, existing=cred, nodes=[*p.RECOMMENDED, "naive", "https"])
    inputs = {}
    for egress, client in itertools.product(FAMILY, POLICY):
        cfg = dict(host=smoke.IP, nodes=list(p.RECOMMENDED), ports=dict(p.PORTS, web=smoke.pick(set())),
                   naive=True, naive_port=18762, egress=egress, client_ipv6=client)
        for i, contents in enumerate(serve(root, cfg, cred, cert, key)):
            path = root / f"{egress}-{client}-{i}.input"
            path.write_bytes(contents.encode())
            inputs[path] = (egress, client)
    # Replace a previously downloaded profile in the same renderer process.
    # Keep both identity URLs and the client paths constant, and change the
    # proxy set, filtering policy and address pool between the two fetches.
    changed = dict(cfg, nodes=["hy2", "https"], naive=False, ads=False, client_ipv6="ipv4")
    changed.pop("naive_port")
    for i, data in enumerate(serve(root, changed, cred, cert, key)):
        path = root / f"dual-dual-{i}.input"
        Path(str(path) + ".next").write_bytes(data.encode())
        token = cred["token"] if i == 0 else cred["devices"]["lab"]["token"]
        url = p.subscription_base(changed, token) + "clash.yaml"
        body = p.import_route(changed, token)["handle"][0]["body"]
        links = {html.unescape(raw) for raw in re.findall(r'href="(oneclash://[^"]+)"', body)}
        assert len(links) == 1
        link, = links
        assert parse_qs(urlsplit(link).query) == {"name": ["OneVPN"], "url": [url]}
        Path(str(path) + ".link").write_bytes(link.encode())
        Path(str(path) + ".url").write_bytes(url.encode())
    family = platform == "win" and os.environ.get("ONECLASH_VERSION") == "1.8.2"
    if family:
        for path in inputs:
            Path(str(path) + ".check-family").touch()
    bridge(root, platform)
    if family:
        check_tun_family(inputs, output)
    count, results = 0, {"tun": {}, "local": {}}
    for path, (egress, client) in inputs.items():
        source = yaml.safe_load(path.read_text(encoding="utf-8"))
        for local, mode in itertools.product(FAMILY, ("tun", "local")):
            result = read(path, platform, local, mode)
            allow = local == "ipv6" or local == "dual" and client != "ipv4"
            pool = allow and (mode == "tun" or client == "dual")
            assert str(result["ipv6"]).lower() == str(allow).lower(), (platform, local, client, mode)
            dns = result["dns"]
            assert str(dns["ipv6"]).lower() == str(allow).lower()
            assert dns.get("fake-ip-range6") == (p.FAKE6 if pool else None), (platform, local, client, mode)
            assert dns["default-nameserver"] == ["system"]
            assert [n["name"] for n in result["proxies"]] == [n["name"] for n in source["proxies"]]
            assert len(result["proxies"]) == 5
            assert result["rules"][-1] == "MATCH,OneVPN"
            groups = result["proxy-groups"]
            assert [g["type"] for g in groups] == ["select", "fallback", "url-test"]
            for group, original in zip(groups[1:], source["proxy-groups"][1:]):
                assert group["proxies"] == original["proxies"] and "DIRECT" not in group["proxies"]
            # Only anonymous resolver fields leave the temporary directory.
            key = f"{egress}/{client}/{local}"
            values = dict(ipv6=allow, dns_ipv6=allow, pool=pool, bootstrap=dns["default-nameserver"])
            assert results[mode].setdefault(key, values) == values
            count += 1
    assert count == 108 and all(len(values) == 27 for values in results.values())
    updated = 0
    for i in (0, 1):
        path = root / f"dual-dual-{i}.input.next"
        expected = yaml.safe_load(path.read_bytes())
        assert expected["rules"][-2:] == ["MATCH,OneVPN", "MATCH,REJECT"]
        for local, mode in itertools.product(FAMILY, ("tun", "local")):
            result = read(path, platform, local, mode)
            assert [n["name"] for n in result["proxies"]] == [n["name"] for n in expected["proxies"]]
            assert [n["password"] for n in result["proxies"]] == [n["password"] for n in expected["proxies"]]
            assert result["rules"][-2:] == expected["rules"][-2:]
            assert p.AD_RULESET not in result["rule-providers"]
            assert all(not rule.endswith(",OneVPN") or result["rules"][k+1] == rule.rsplit(",", 1)[0]+",REJECT"
                       for k, rule in enumerate(result["rules"]))
            assert str(result["dns"]["ipv6"]).lower() == str(local == "ipv6").lower()
            updated += 1
    assert updated == 12
    output.write_text(json.dumps(results["tun"], indent=2) + "\n")
    output.with_suffix(".local.json").write_text(json.dumps(results["local"], indent=2) + "\n")
    print("PASS", platform, count, "imports and", updated, "profile replacements with UDP guard")


def e2e(root, stack, platform, output):
    def imported(folder, port, token, expected):
        text = download(folder, port, token)
        assert text == expected
        path = folder / "test.input"
        path.write_bytes(text.encode())
        bridge(folder, platform)
        result = read(path, platform, "dual", "tun")
        assert len(result["proxies"]) == 5
        return result
    failover.main(root, stack, render=imported, bundled=bool(args.bundled_route))
    result = dict(schema=1, client="oneclash-" + ("windows" if platform == "win" else "android"),
                  scope="lab", transport="pass", subscription="pass", request="pass", selection="pass",
                  measured_at=int(time.time()), run_id=secrets.token_hex(8))
    if not args.concord:
        version = subprocess.check_output([smoke.M, "-v"], timeout=10, text=True)
        match = re.search(r"\bMihomo Meta v([0-9]+\.[0-9]+\.[0-9]+)\b", version)
        assert match and (not args.bundled_route or f"OneClash-Route{args.bundled_route}" in version)
        # Doctor accepts numeric core versions. The pinned variant is identified
        # separately by the run manifest, digest and filename, never a free string.
        result["core_version"] = match[1]
    if os.environ.get("ONECLASH_VERSION"):
        result["client_version"] = os.environ["ONECLASH_VERSION"]
    output.write_text(json.dumps(result, indent=2) + "\n")
    assert doctor.read_client(output) == result
    print("PASS", platform, "Caddy HTTPS -> OneClash renderer -> real engine, proxy, fallback and return")


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Cannot produce a client report with assertions disabled")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("matrix", "e2e", "udp"))
    parser.add_argument("platform", choices=("win", "android"))
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--quick", action="store_true")
    engine = parser.add_mutually_exclusive_group()
    engine.add_argument("--concord", action="store_true")
    engine.add_argument("--bundled-route", type=int, choices=(3, 4))
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as td, contextlib.ExitStack() as resources:
        if args.mode == "matrix":
            matrix(Path(td), args.platform, args.output)
        elif args.mode == "udp":
            if not args.bundled_route:
                parser.error("UDP selection restoration requires --bundled-route")
            import oneclash_udp
            oneclash_udp.run(Path(td), resources, args.platform, args.output, serve, bridge, read, args.bundled_route)
        else:
            e2e(Path(td), resources, args.platform, args.output)
