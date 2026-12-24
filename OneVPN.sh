#!/usr/bin/env bash
# OneVPN · Debian 12+ / Ubuntu 22.04+ · x86_64 / arm64
# The standalone installer is built from this local bootstrap and the Python modules.
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
umask 077
preview=0
for opt in "$@"; do
    case "$opt" in --plan|--help|-h) preview=1 ;; esac
done
if (( ! preview )); then
    if (( EUID != 0 )); then
        echo "请使用 sudo bash OneVPN.sh，或在 root 终端执行。" >&2
        exit 1
    fi
    if [[ ! -d /run/systemd/system ]] || ! command -v apt-get >/dev/null; then
        echo "需要使用 systemd 的 Debian 12+ 或 Ubuntu 22.04+ 服务器。" >&2
        exit 1
    fi
    if [[ ! -x /usr/bin/python3 ]] || ! /usr/bin/python3 -EsB -c 'import yaml' 2>/dev/null ||
        [[ ! -x /usr/bin/curl || ! -x /usr/bin/openssl || ! -s /etc/ssl/certs/ca-certificates.crt ]]; then
        echo "正在通过系统软件源安装依赖…"
        (umask 022
         export DEBIAN_FRONTEND=noninteractive
         apt-get update
         apt-get install -y --no-install-recommends python3 python3-yaml curl openssl ca-certificates)
    fi
fi
if ! /usr/bin/python3 -EsB -c 'import sys; assert sys.version_info >= (3, 9)' 2>/dev/null; then
    echo "需要 Python 3.9 或更高版本。" >&2
    exit 1
fi
src=$(cd -- "$(dirname -- "$0")" && pwd -P)
src=$(mktemp -d /tmp/onevpn.XXXXXXXX)
trap 'rm -f -- "$src/profiles.py" "$src/release.py" "$src/services.py" "$src/certs.py" "$src/bbr.py" "$src/onevpn.py"; rmdir -- "$src"' EXIT
cat > "$src/profiles.py" <<'ONEVPN_PROFILES_END'
"""OneVPN profiles. Nothing is written to system paths by this module."""
import base64
import hashlib
import html
import ipaddress
import json
import re
import secrets
import subprocess
import tempfile
import uuid
from pathlib import Path
from urllib.parse import quote, urlencode

# Key -> default public port, transports, display name.
NODES = {
    "reality": (8443, "tcp", "VLESS REALITY Vision"),
    "hy2": (443, "udp", "Hysteria 2"),
    "tuic": (8443, "udp", "TUIC v5"),
    "trojan": (9443, "tcp", "Trojan TLS"),
    "ss": (8388, "tcp udp", "Shadowsocks 2022"),
    "anytls": (10443, "tcp", "AnyTLS"),
    "vmess": (11443, "tcp", "VMess WS TLS"),
    "vless": (12443, "tcp", "VLESS WS TLS"),
    "snell": (13443, "tcp", "Snell v6"),
    "https": (14443, "tcp", "HTTPS CONNECT"),
    "wg": (51820, "udp", "WireGuard"),
    "ovpn": (1194, "udp", "OpenVPN"),
}
PORTS = {"web": 443, **{k: v[0] for k, v in NODES.items()}}
LITE = ("hy2", "reality", "snell", "ss")
COMPAT = {"reality", "hy2", "tuic", "trojan", "ss", "vmess", "vless", "https"}
SS_METHOD = "2022-blake3-aes-256-gcm"
FLOW = "xtls-rprx-vision"
WG_V4, WG_V6 = "10.72.0.2", "fd33:72::2"
DNS = ["1.1.1.1", "9.9.9.9"]
PROXY_DNS = ["1.1.1.1", "8.8.8.8"]
CN_DOH = ["https://223.5.5.5/dns-query#DIRECT", "https://doh.pub/dns-query#DIRECT"]
LAN_SUFFIXES = ("localhost", "lan", "local", "home.arpa")
LAN_CIDRS = ("127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
             "100.64.0.0/10", "169.254.0.0/16", "::1/128", "fc00::/7", "fe80::/10")
GEO_BASE = "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo"
CN_SITE, CN_IP = "onevpn-geosite-cn", "onevpn-geoip-cn"
STEAM_DL, STEAM = "onevpn-steam-download", "onevpn-steam"
# Match the download exceptions before their parent service domains. Only
# dedicated hosts on shared CDNs belong here. Never bypass a CDN wholesale.
STEAM_DOMAINS = {
    STEAM_DL: (
        "+.steamcontent.com", "+.content.steamchina.com",
        "steampipe.akamaized.net", "steampipe-kr.akamaized.net", "steampipe-partner.akamaized.net",
        "dl.steam.clngaa.com", "dl.steam.ksyna.com", "st.dl.bscstorage.net", "st.dl.eccdnx.com",
        "st.dl.pinyuncloud.com", "xz.pphimalayanrt.com", "lv.queniujq.cn",
        "steampipe.steamcontent.tnkjmec.com", "cdn.mileweb.cs.steampowered.com.8686c.com",
        "steam.cdn.on.net", "steam.cdn.orcon.net.nz", "steam.cdn.slingshot.co.nz", "steam.cdn.webra.ru",
        "client-download.steampowered.com", "client-update.steamstatic.com",
        "client-update.akamai.steamstatic.com", "client-update.fastly.steamstatic.com",
        "client-update.cloudflare.steamstatic.com", "client-update.queniuqe.com",
    ),
    STEAM: (
        "+.steampowered.com", "+.steamserver.net", "+.steamcommunity.com", "+.steamstatic.com",
        "+.steamusercontent.com", "+.steam-chat.com", "+.steam-api.com", "+.steamgames.com",
        "+.steamconnecttest.com", "+.steamchina.com", "+.steamdeck.com", "+.steamos.cloud",
        "+.steam.tv", "+.s.team", "+.wmsjsteam.com", "gstore.val.manlaxy.com",
        "steampowered.com.8686c.com", "steamstatic.com.8686c.com",
        "steambroadcast.akamaized.net", "steammobile.akamaized.net", "steamcdn-a.akamaihd.net",
        "steamcommunity-a.akamaihd.net", "steamcommunity-a.akamaihd.net.edgesuite.net",
        "steamstore-a.akamaihd.net", "steamusercontent-a.akamaihd.net", "steamuserimages-a.akamaihd.net",
        "steamvideo-a.akamaihd.net", "steamcloudsweden.blob.core.windows.net", "steamugcquincy.blob.core.windows.net",
    ),
}
STEAM_PROCESSES = ("steam.exe", "steamwebhelper.exe", "steam", "steamwebhelper", "steam_osx")


def is_ip(host):
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def clean_host(value):
    host = value.strip().rstrip(".").lower()
    if is_ip(host):
        ip = ipaddress.ip_address(host)
        if ip.version != 4 or not ip.is_global or ip.is_multicast:
            raise ValueError("IP 模式需要公网 IPv4 地址。")
    elif (len(host) > 253 or "." not in host or not re.search("[a-z]", host.split(".")[-1])
          or not all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
                     for label in host.split("."))):
        raise ValueError("请输入公网 IPv4 或纯域名，不能带协议、端口或路径。")
    return host


def transports(name):
    return ("tcp" if name == "web" else NODES[name][1]).split()


def bindings(settings, pending=()):
    used = {}
    if not settings.get("cert"):
        used["tcp", 443 if settings.get("challenge") == "tls" else 80] = "acme"
    if not settings["nodes"] or len(set(settings["nodes"])) != len(settings["nodes"]):
        raise ValueError("至少选择一个协议，且不能重复。")
    for name in ["web", *settings["nodes"]]:
        if name not in PORTS or name == "web" and name in settings["nodes"]:
            raise ValueError("未知协议 " + name)
        port = settings["ports"][name]
        if not 1 <= port <= 65535:
            raise ValueError(f"{name} 的端口范围是 1 到 65535。")
        if name in pending:
            # Restored protocols may share a saved port with a current listener.
            # Preflight assigns them last, then validates the entire map.
            continue
        for net in transports(name):
            if (net, port) in used:
                raise ValueError(f"{name} 与 {used[net, port]} 的 {port}/{net} 端口冲突。")
            used[net, port] = name
    return used


def random_key():
    return base64.b64encode(secrets.token_bytes(32)).decode()


def keypair(binary, kind):
    data = subprocess.check_output([str(binary), "generate", kind + "-keypair"], text=True)
    obj = dict(row.split(":", 1) for row in data.splitlines() if ":" in row)
    return {"private": obj["PrivateKey"].strip(), "public": obj["PublicKey"].strip()}


def ovpn_identity(host, openssl="openssl"):
    """A dedicated CA for this one client. Discard the signing key immediately."""
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        def run(*args):
            subprocess.run([str(openssl), *args], cwd=tmp, stdin=subprocess.DEVNULL,
                           stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, check=True)
        common = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-sha256"]
        run("req", "-new", "-x509", *common, "-days", "3650", "-subj", "/CN=OneVPN Personal CA",
            "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign", "-keyout", "ca.key", "-out", "ca.crt")
        for kind in ("server", "client"):
            run("req", "-new", *common, "-subj", "/CN=onevpn-" + kind,
                "-keyout", kind + ".key", "-out", kind + ".csr")
            ext = ("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n"
                   f"extendedKeyUsage={kind}Auth\n")
            if kind == "server":
                ext += "subjectAltName=" + ("IP:" if is_ip(host) else "DNS:") + host + "\n"
            (root / "ext").write_text(ext, encoding="ascii")
            run("x509", "-req", "-in", kind + ".csr", "-CA", "ca.crt", "-CAkey", "ca.key",
                "-set_serial", "0x" + secrets.token_hex(16), "-days", "1825", "-sha256",
                "-extfile", "ext", "-out", kind + ".crt")
            run("verify", "-purpose", "ssl" + kind, "-CAfile", "ca.crt", kind + ".crt")
        data = {f: (root / f).read_text(encoding="ascii")
                for f in ("ca.crt", "server.crt", "server.key", "client.crt", "client.key")}
    data["wrap"] = ("-----BEGIN OpenVPN Static key V1-----\n"
                    + "".join(secrets.token_hex(16) + "\n" for _ in range(16))
                    + "-----END OpenVPN Static key V1-----\n")
    return data


def credentials(host, binary, openssl="openssl", *, nodes=NODES, existing=None):
    """Only create identities when first selected. Reuse saved keys across mode changes."""
    cred = existing if existing is not None else {"token": secrets.token_urlsafe(32), "uuid": {}, "pw": {}}
    for name in nodes:
        if name in ("reality", "tuic", "vless", "vmess") and name not in cred["uuid"]:
            cred["uuid"][name] = str(uuid.uuid4())
        if name in ("hy2", "tuic", "trojan", "anytls", "snell", "https") and name not in cred["pw"]:
            cred["pw"][name] = secrets.token_urlsafe(24)
        if name == "ss" and name not in cred:
            cred["ss"] = random_key()
        elif name == "reality" and name not in cred:
            cred["reality"] = keypair(binary, "reality")
            cred["short_id"] = secrets.token_hex(8)
        elif name == "wg" and "wg_server" not in cred:
            cred["wg_server"] = keypair(binary, "wg")
            cred["wg_client"] = keypair(binary, "wg")
            cred["wg_psk"] = random_key()
        elif name == "ovpn" and name not in cred:
            cred["ovpn"] = ovpn_identity(host, openssl)
    return cred


def server_and_clients(settings, cred, cert, key):
    """Build the listener and corresponding Mihomo entry in the same branch."""
    bindings(settings)
    host, ports = settings["host"], settings["ports"]
    pw, ids = cred["pw"], cred["uuid"]
    tls = {"enabled": True, "certificate": cert.splitlines(), "key": key.splitlines()}
    verify = {"sni": host, "skip-cert-verify": False}
    incoming, endpoints, proxies = [], [], {}
    for name in settings["nodes"]:
        port = ports[name]
        server = {"tag": name, "type": name, "listen": "::", "listen_port": port}
        client = {"name": NODES[name][2], "type": name, "server": host, "port": port, "udp": True}
        if name == "reality":
            # Handshake target is our own Caddy, not an unrelated public website.
            sni = "onevpn.invalid" if is_ip(host) else host
            r = cred["reality"]
            server.update(type="vless", users=[{"uuid": ids[name], "flow": FLOW}], tls={
                "enabled": True, "server_name": sni, "reality": {
                    "enabled": True, "handshake": {"server": "127.0.0.1", "server_port": ports["web"]},
                    "private_key": r["private"], "short_id": [cred["short_id"]]}})
            client.update(type="vless", uuid=ids[name], flow=FLOW, network="tcp", tls=True,
                          servername=sni, **{"client-fingerprint": "chrome", "packet-encoding": "xudp",
                          "reality-opts": {"public-key": r["public"], "short-id": cred["short_id"]}})
        elif name in ("hy2", "tuic"):
            kind = "hysteria2" if name == "hy2" else "tuic"
            user = {"password": pw[name]}
            if name == "tuic":
                user["uuid"] = ids[name]
                server.update(congestion_control="bbr", zero_rtt_handshake=False)
                client.update({"congestion-controller": "bbr", "udp-relay-mode": "native",
                               "reduce-rtt": False})
            server.update(type=kind, users=[user], tls={**tls, "alpn": ["h3"]})
            client.update(type=kind, alpn=["h3"], **user, **verify)
        elif name in ("trojan", "anytls"):
            server.update(users=[{"password": pw[name]}], tls=tls.copy())
            client.update(password=pw[name], **verify)
        elif name == "ss":
            server.update(type="shadowsocks", method=SS_METHOD, password=cred["ss"])
            client.update(cipher=SS_METHOD, password=cred["ss"])
        elif name in ("vmess", "vless"):
            path = "/ws/" + name
            server.update(users=[{"uuid": ids[name]}], tls={**tls, "alpn": ["http/1.1"]},
                          transport={"type": "ws", "path": path})
            client.update(uuid=ids[name], tls=True, servername=host, network="ws",
                          **{"ws-opts": {"path": path}, "skip-cert-verify": False})
            if name == "vmess":
                client.update(alterId=0, cipher="auto")
            else:
                client["packet-encoding"] = "xudp"
        elif name == "snell":
            server.update(version=6, psk=pw[name])
            client.update(version=6, psk=pw[name])
        elif name == "https":
            auth = {"username": "onevpn", "password": pw[name]}
            server.update(type="http", users=[auth], tls={**tls, "alpn": ["http/1.1"]})
            client.update(type="http", tls=True, **auth, **verify)
            client["udp"] = False
        elif name == "wg":
            server = {"type": "wireguard", "tag": name, "listen_port": port, "system": False,
                      "address": ["10.72.0.1/24", "fd33:72::1/64"], "mtu": 1380,
                      "private_key": cred["wg_server"]["private"],
                      "peers": [{"public_key": cred["wg_client"]["public"], "pre_shared_key": cred["wg_psk"],
                                 "allowed_ips": [WG_V4 + "/32", WG_V6 + "/128"]}]}
            client.update(type="wireguard", ip=WG_V4, ipv6=WG_V6, mtu=1380,
                          **{"private-key": cred["wg_client"]["private"],
                             "public-key": cred["wg_server"]["public"], "pre-shared-key": cred["wg_psk"],
                             "allowed-ips": ["0.0.0.0/0", "::/0"], "remote-dns-resolve": True, "dns": PROXY_DNS})
        elif name == "ovpn":
            vpn = cred["ovpn"]
            server.update(type="openvpn-server", network="udp", system=False,
                          address=["10.73.0.1/24"], topology="subnet", auth="SHA256",
                          tls={"certificate": vpn["server.crt"].splitlines(),
                               "key": vpn["server.key"].splitlines(),
                               "client_certificate": vpn["ca.crt"].splitlines(),
                               "verify_client_certificate": "require", "client_name": "onevpn-client",
                               "control_wrap": {"type": "tls_crypt", "key": vpn["wrap"].splitlines()}},
                          push={"ping_interval": "10s", "ping_restart": "60s"})
            client.update(type="openvpn", proto="udp", ca=vpn["ca.crt"], cert=vpn["client.crt"],
                          key=vpn["client.key"], auth="SHA256", **{"tls-crypt": vpn["wrap"],
                          "remote-dns-resolve": True, "dns": PROXY_DNS})
        else:
            raise ValueError("未知协议 " + name)
        (endpoints if name in ("wg", "ovpn") else incoming).append(server)
        proxies[name] = client

    # Resolve first, so that a DNS name pointing at a private address is also filtered.
    rules = [{"action": "resolve", "strategy": "prefer_ipv4"},
             {"ip_is_private": True, "action": "reject"},
             {"ip_cidr": ["0.0.0.0/8", "100.64.0.0/10", "169.254.0.0/16", "224.0.0.0/4",
                          "240.0.0.0/4", "::/128", "::1/128", "fe80::/10", "ff00::/8",
                          "fc00::/7", "168.63.129.16/32"], "action": "reject"},
             {"port": [25], "action": "reject"}]
    # Some transports pass the destination hostname on to the server.
    dns = {"servers": [{"type": "https", "tag": tag, "server": ip}
                       for tag, ip in zip(("cloudflare", "google"), PROXY_DNS)],
           "rules": [{"action": "evaluate", "server": "cloudflare", "timeout": "2s"},
                     {"match_response": True, "response_rcode": "NOERROR", "action": "respond"}],
           "final": "google"}
    config = {"log": {"level": "warn", "timestamp": True}, "dns": dns,
              "inbounds": incoming, "endpoints": endpoints,
              "outbounds": [{"type": "direct", "tag": "direct"}],
              "route": {"default_domain_resolver": "cloudflare", "rules": rules, "final": "direct"}}
    return config, proxies


def yaml_text(value):
    import yaml

    class ProfileDumper(yaml.SafeDumper):
        def ignore_aliases(self, value):
            return True

    return yaml.dump(value, Dumper=ProfileDumper, sort_keys=False, width=120, allow_unicode=True)


def cn_ruleset(name, source, behavior):
    return {"type": "http", "format": "mrs", "behavior": behavior,
            "url": f"{GEO_BASE}/{source}/cn.mrs", "path": f"./ruleset/{name}.mrs",
            "interval": 86400, "proxy": "OneVPN"}


def split_dns(inline=True):
    local = ["+." + domain for domain in LAN_SUFFIXES]
    overseas = [f"https://{ip}/dns-query#OneVPN" for ip in PROXY_DNS]
    policy = {pattern: ["system"] for pattern in local}
    for name, domains in STEAM_DOMAINS.items():
        servers = CN_DOH if name == STEAM_DL else overseas
        if inline:
            policy["rule-set:" + name] = servers
        else:
            policy.update(dict.fromkeys(domains, servers))
    policy.update({"+.cn": CN_DOH, "rule-set:" + CN_SITE: CN_DOH})
    # Resolve node hostnames independently so the first proxied DNS request can connect.
    return {"enable": True, "ipv6": True, "enhanced-mode": "fake-ip",
            "fake-ip-filter": local,
            "default-nameserver": ["https://223.5.5.5/dns-query", "https://223.6.6.6/dns-query"],
            "proxy-server-nameserver": CN_DOH,
            "nameserver-policy": policy, "nameserver": overseas}


def priority_rules(inline=False):
    rules = [f"DOMAIN-SUFFIX,{suffix},DIRECT" for suffix in LAN_SUFFIXES]
    for cidr in LAN_CIDRS:
        family = "IP-CIDR6" if ":" in cidr else "IP-CIDR"
        rules.append(f"{family},{cidr},DIRECT,no-resolve")
    for name, domains in STEAM_DOMAINS.items():
        target = "DIRECT" if name == STEAM_DL else "OneVPN"
        if inline:
            rules.append(f"RULE-SET,{name},{target}")
        else:
            # Shadowrocket also needs the rules when inline providers aren't supported.
            for domain in domains:
                kind = "DOMAIN-SUFFIX" if domain.startswith("+.") else "DOMAIN"
                rules.append(f"{kind},{domain.removeprefix('+.')},{target}")
    if inline:
        # A desktop Steam connection manager may connect by IP. Match only
        # the client itself, after LAN and known downloads, never game ports.
        rules.extend(f"PROCESS-NAME,{proc},OneVPN" for proc in STEAM_PROCESSES)
    return [*rules, "DOMAIN-SUFFIX,cn,DIRECT"]


def split_rules():
    # Let the IP set resolve unclassified domains with the default overseas DoH.
    return [*priority_rules(inline=True), f"RULE-SET,{CN_SITE},DIRECT",
            f"RULE-SET,{CN_IP},DIRECT", "MATCH,OneVPN"]


def base_profile(nodes, *, inline):
    names = [p["name"] for p in nodes]
    # Avoid dropping UDP when a TCP-only CONNECT endpoint wins a latency probe.
    candidates = [p["name"] for p in nodes if p.get("udp")] or names
    groups = [{"name": "OneVPN", "type": "select", "proxies": ["自动优选", *names, "DIRECT"]},
              {"name": "自动优选", "type": "url-test", "proxies": candidates,
               "url": "https://www.gstatic.com/generate_204", "expected-status": 204,
               "interval": 60, "timeout": 4000, "tolerance": 15, "lazy": False,
               "max-failed-times": 2}]
    return {"mixed-port": 7890, "allow-lan": False, "mode": "rule", "log-level": "warning",
            "proxies": nodes, "proxy-groups": groups, "dns": split_dns(inline=inline)}


def profile(nodes):
    cfg = base_profile(nodes, inline=True)
    providers = {name: {"type": "inline", "behavior": "domain", "payload": list(domains)}
                 for name, domains in STEAM_DOMAINS.items()}
    providers[CN_SITE] = cn_ruleset(CN_SITE, "geosite", "domain")
    providers[CN_IP] = cn_ruleset(CN_IP, "geoip", "ipcidr")
    cfg.update({"rule-providers": providers, "rules": split_rules()})
    return cfg


def shadowrocket_link(name, node, prefix):
    """Serialize only transports with a corresponding standalone share URI."""
    host, port = node["server"], node["port"]
    title = prefix + " " + node["name"]
    scheme = node["type"]
    query = {}
    if name == "vmess":
        data = {"v": "2", "ps": title, "add": host, "port": str(port), "id": node["uuid"],
                "aid": "0", "scy": "auto", "net": "ws", "type": "none", "host": host,
                "path": node["ws-opts"]["path"], "tls": "tls", "sni": host}
        return "vmess://" + base64.b64encode(json.dumps(data).encode()).decode()
    if name in ("reality", "vless"):
        user = node["uuid"]
        query.update(type=node["network"], sni=node["servername"])
        if name == "reality":
            opts = node["reality-opts"]
            query.update(security="reality", flow=node["flow"], fp=node["client-fingerprint"],
                         pbk=opts["public-key"], sid=opts["short-id"])
        else:
            query.update(security="tls", host=host, path=node["ws-opts"]["path"])
        query["encryption"] = "none"
    elif name == "ss":
        user = node["cipher"] + ":" + quote(node["password"], safe="")
    elif name in ("hy2", "trojan", "anytls", "tuic"):
        user = quote(node["password"], safe="")
        query["sni"] = node["sni"]
        if name in ("hy2", "tuic"):
            query["alpn"] = "h3"
        if name == "tuic":
            user = node["uuid"] + ":" + user
            query.update(congestion_control="bbr", udp_relay_mode="native")
    else:
        return None
    suffix = "?" + urlencode(query) if query else ""
    return f"{scheme}://{user}@{host}:{port}{suffix}#" + quote(title, safe="")


def shadowrocket_profile(proxies, prefix):
    """A single Clash YAML document for Shadowrocket's configuration importer."""
    nodes = []
    for name, original in proxies.items():
        if name == "ovpn":
            continue
        node = dict(original)
        node["name"] = prefix + " " + node["name"]
        if name == "tuic":
            node["version"] = 5
        elif name == "wg":
            node["preshared-key"] = node["pre-shared-key"]
            node["ip"] += "/32"
            node["ipv6"] += "/128"
        nodes.append(node)
    if not nodes:
        return None
    cfg = base_profile(nodes, inline=False)
    # Target the speed test group directly. A previous manual selection in a
    # different profile should not change the default for this configuration.
    auto = cfg["proxy-groups"][1]
    auto["name"] = "OneVPN"
    cfg["proxy-groups"] = [auto]
    # Use a YAML domain list and the app's own GeoIP database, without MRS.
    cfg["rule-providers"] = {CN_SITE: {
        "type": "http", "behavior": "domain", "format": "yaml", "interval": 86400,
        "url": f"{GEO_BASE}/geosite/cn.yaml", "path": "./ruleset/onevpn-geosite-cn.yaml",
        "proxy": "OneVPN"}}
    cfg["rules"] = [*priority_rules(), f"RULE-SET,{CN_SITE},DIRECT", "GEOIP,CN,DIRECT", "MATCH,OneVPN"]
    return cfg


def shadowrocket_docs(proxies):
    # Restrict the optional group to this installation, even with other subscriptions present.
    first = next(iter(proxies.values()))
    prefix = "OneVPN-" + hashlib.sha256(first["server"].encode()).hexdigest()[:10]
    cfg = shadowrocket_profile(proxies, prefix)
    if cfg is None:
        return {}
    docs = {"shadowrocket.yaml": yaml_text(cfg)}
    # Preserve the two explicit legacy endpoints for existing subscriptions.
    links = [uri for name, node in proxies.items() if (uri := shadowrocket_link(name, node, prefix))]
    if not links:
        return docs
    subscription = base64.b64encode("\n".join(links).encode()).decode()
    config = [
        "[General]",
        "dns-server = https://1.1.1.1/dns-query#proxy,https://8.8.8.8/dns-query#proxy",
        "direct-dns-server = https://223.5.5.5/dns-query,https://doh.pub/dns-query",
        "proxy-dns-server = https://223.5.5.5/dns-query,https://doh.pub/dns-query",
        "", "[Proxy Group]",
        f"OneVPN = url-test,policy-regex-filter=^{prefix},interval=60,timeout=4,tolerance=15,"
        "url=https://www.gstatic.com/generate_204",
        "", "[Rule]", *priority_rules(),
        "DOMAIN-SET,https://raw.githubusercontent.com/Loyalsoldier/surge-rules/release/direct.txt,DIRECT",
        "GEOIP,CN,DIRECT", "FINAL,OneVPN", ""]
    return {**docs, "shadowrocket.txt": subscription, "shadowrocket.conf": "\n".join(config)}


def subscriptions(proxies):
    nodes = list(proxies.values())
    docs = {"clash.yaml": yaml_text(profile(nodes)), "proxies.yaml": yaml_text({"proxies": nodes})}
    small = [v for k, v in proxies.items() if k in COMPAT]
    if small:
        docs["compat.yaml"] = yaml_text(profile(small))
    docs.update(shadowrocket_docs(proxies))
    return docs


def native_files(settings, cred):
    host, ports = settings["host"], settings["ports"]
    result = {}
    if "wg" in settings["nodes"]:
        result["wg.conf"] = (
            f"[Interface]\nPrivateKey = {cred['wg_client']['private']}\n"
            f"Address = {WG_V4}/32, {WG_V6}/128\nDNS = {', '.join(DNS)}\nMTU = 1380\n\n"
            f"[Peer]\nPublicKey = {cred['wg_server']['public']}\nPresharedKey = {cred['wg_psk']}\n"
            f"AllowedIPs = 0.0.0.0/0, ::/0\nEndpoint = {host}:{ports['wg']}\nPersistentKeepalive = 25\n")
    if "ovpn" in settings["nodes"]:
        vpn = cred["ovpn"]
        ovpn = ("client\ndev tun\nproto udp\n" + f"remote {host} {ports['ovpn']}\n" +
                "resolv-retry infinite\nnobind\npersist-key\npersist-tun\nremote-cert-tls server\n"
                "verify-x509-name onevpn-server name\ntls-version-min 1.2\nauth SHA256\n"
                "data-ciphers AES-256-GCM:AES-128-GCM\nifconfig-ipv6 fd33:73::2/64 fd33:73::1\n"
                "redirect-gateway def1 ipv6\nblock-ipv6\n"
                + "".join("dhcp-option DNS " + ip + "\n" for ip in DNS))
        for tag, filename in (("ca", "ca.crt"), ("cert", "client.crt"),
                              ("key", "client.key"), ("tls-crypt", "wrap")):
            ovpn += f"<{tag}>\n{vpn[filename]}</{tag}>\n"
        result["client.ovpn"] = ovpn
    return result


def subscription_base(settings, token):
    port = settings["ports"]["web"]
    suffix = "" if port == 443 else f":{port}"
    return f"https://{settings['host']}{suffix}/s/{token}/"


def ios_import_route(settings, token):
    # Build the destination from the installed address, never a request header.
    url = html.escape(subscription_base(settings, token) + "shadowrocket.yaml", quote=True)
    count = sum(n != "ovpn" for n in settings["nodes"])
    page = f"""<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="referrer" content="no-referrer"><title>OneVPN · 导入配置</title></head>
<body style="margin:0;background:#edf5f4;color:#0c2935;font:16px/1.6 system-ui,sans-serif">
<main style="max-width:400px;margin:12vh auto;padding:24px">
<div style="font-weight:750;color:#086b60;letter-spacing:1px">OneVPN</div>
<h1 style="font-size:28px;margin:24px 0 8px">导入小火箭配置</h1>
<p style="margin:0 0 28px">{count} 个节点 · 中国大陆直连 · 自动优选</p>
<a href="shadowrocket://config/add/{url}" rel="noreferrer"
style="display:block;padding:15px;background:#086b60;color:white;text-align:center;border-radius:14px;font-weight:650;text-decoration:none">导入 Shadowrocket ↗</a>
<p>在小火箭里确认下载并使用配置即可。</p>
<p style="font-size:14px;color:#405b65">未能打开时，长按<a href="{url}" rel="noreferrer"
style="color:#086b60">复制配置地址</a>，粘贴到小火箭的「配置 → ＋」。</p>
<p style="font-size:13px;color:#405b65">链接包含个人凭据，请勿分享。</p>
</main></body></html>"""
    return {
        "match": [{"method": ["GET", "HEAD"], "path": [f"/s/{token}/clash.yaml"],
                   "header_regexp": {"User-Agent": {"pattern": "(?i)(iphone|ipad|ipod|macintosh.*mobile/)"},
                                     "Accept": {"pattern": "(?i)text/html"}}}],
        "handle": [{"handler": "static_response", "status_code": 200, "body": page, "headers": {
            "Content-Type": ["text/html; charset=utf-8"], "Cache-Control": ["private, no-store"],
            "Vary": ["User-Agent, Accept"], "Referrer-Policy": ["no-referrer"],
            "Content-Security-Policy": ["default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; "
                                        "form-action 'none'; frame-ancestors 'none'"],
            "X-Content-Type-Options": ["nosniff"], "X-Robots-Tag": ["noindex, nofollow"]}}],
        "terminal": True}


def web_config(settings, token, cert, key, docs):
    routes = []
    if "shadowrocket.yaml" in docs:
        routes.append(ios_import_route(settings, token))
    for filename, body in docs.items():
        if "{" in body or "}" in body:
            raise ValueError("订阅包含 Caddy 占位符。")
        match = [{"method": ["GET", "HEAD"], "path": [f"/s/{token}/{filename}"]}]
        mime = "text/yaml" if filename.endswith(".yaml") else "text/plain"
        if filename == "shadowrocket.yaml":
            match.append({"method": ["GET", "HEAD"], "path": [f"/s/{token}/clash.yaml"],
                          "header_regexp": {"User-Agent": {"pattern": "(?i)shadowrocket"}}})
        route = {
            "match": match,
            "handle": [{"handler": "static_response", "status_code": 200, "body": body, "headers": {
                "Content-Type": [mime + "; charset=utf-8"], "Cache-Control": ["private, no-store"],
                "Vary": ["User-Agent, Accept"],
                "X-Content-Type-Options": ["nosniff"], "Content-Disposition": ["attachment; filename=" + filename]}}],
            "terminal": True}
        if filename == "shadowrocket.yaml":
            routes.insert(0, route)
        else:
            routes.append(route)
    routes.append({"handle": [{"handler": "static_response", "status_code": 404}]})
    web = {"listen": [f":{settings['ports']['web']}"], "protocols": ["h1", "h2"],
           "tls_connection_policies": [{"default_sni": settings["host"], "fallback_sni": settings["host"]}],
           "automatic_https": {"disable": True}, "routes": routes,
           "read_header_timeout": "10s", "idle_timeout": "45s", "max_header_bytes": 16384}
    return {"admin": {"disabled": True, "config": {"persist": False}},
            "logging": {"logs": {"default": {"writer": {"output": "discard"}}}},
            "apps": {"tls": {"certificates": {"load_pem": [{"certificate": cert, "key": key}]}},
                     "http": {"servers": {"subscription": web}}}}


def render(settings, cred, cert, key):
    config, proxies = server_and_clients(settings, cred, cert, key)
    docs = subscriptions(proxies)
    web = web_config(settings, cred["token"], cert, key, docs)
    return {"server.json": json.dumps(config, indent=2), "web.json": json.dumps(web, indent=2),
            **docs, **native_files(settings, cred)}
ONEVPN_PROFILES_END
cat > "$src/release.py" <<'ONEVPN_RELEASE_END'
"""Pinned upstream archives. Verify before reading or executing any member."""
import hashlib
import os
import platform
import shutil
import subprocess
import tarfile
import tempfile
from pathlib import Path


# SHA-256 as published in GitHub Releases, indexed by the architecture of the server.
PACKAGES = {
    "sing-box": (
        "SagerNet/sing-box", "1.14.10", "sing-box-{v}-linux-{arch}.tar.gz",
        {"amd64": "735c69efe07748af75f29ab5cb6c75b233980cc8591cb8439b037e2d1d1d00ef",
         "arm64": "93eb704158172adbc85b44670a3dc547db43efd4613a99400e84fdc079de7578"}),
    "caddy": (
        "caddyserver/caddy", "2.11.9", "caddy_{v}_linux_{arch}.tar.gz",
        {"amd64": "5b8cb7faf8726a2028ad96a66e54e6e81e8f361bc6175e5d22bbd997cc5177fb",
         "arm64": "5e377cff994fc9362a6fcf695c53f226cfca3a3ef85bd3a3687cf252d6310165"}),
    "lego": (
        "go-acme/lego", "5.10.3", "lego_v{v}_linux_{arch}.tar.gz",
        {"amd64": "7cc659e72831edb002a772269b8c23eddb258f620ab2b3406bda52ea3223aa24",
         "arm64": "0332bfe7917da3799c1d0e0cba9e4720bdcb757cd7bd2d25495580079be42999"}),
}


def digest(path):
    result = hashlib.sha256()
    with path.open("rb") as src:
        for part in iter(lambda: src.read(1024 * 1024), b""):
            result.update(part)
    return result.hexdigest()


def extract(archive, expected, name, dest):
    if digest(archive) != expected:
        raise RuntimeError(f"{name} 的 SHA-256 不匹配，已拒绝安装。")
    with tarfile.open(archive, "r:gz") as tar:
        matches = [x for x in tar if x.isfile() and Path(x.name).name == name]
        if len(matches) != 1:
            raise RuntimeError(f"{name} 发布包结构不符。")
        with tar.extractfile(matches[0]) as src, dest.open("xb") as dst:
            shutil.copyfileobj(src, dst)
    dest.chmod(0o755)


def install_bins(folder, cache=None):
    arch = {"amd64": "amd64", "x86_64": "amd64", "aarch64": "arm64", "arm64": "arm64"}.get(
        platform.machine().lower())
    if not arch:
        raise ValueError("目前支持 x86_64 和 arm64 Linux。")
    folder.mkdir(exist_ok=True)
    folder.chmod(0o755)
    for name, (repo, version, pattern, sums) in PACKAGES.items():
        filename = pattern.format(v=version, arch=arch)
        dest = folder / name
        stamp = folder / (name + ".sha256")
        if dest.is_file() and stamp.is_file() and stamp.read_text() == sums[arch] + " " + digest(dest):
            continue
        print(f"准备 {name} {version} ({arch})", flush=True)
        with tempfile.TemporaryDirectory(dir=folder) as tmp:
            if cache:
                archive = Path(cache).resolve() / filename
            else:
                archive = Path(tmp) / filename
                url = f"https://github.com/{repo}/releases/download/v{version}/{filename}"
                subprocess.run(["curl", "-q", "--proto", "=https", "--proto-redir", "=https", "-fsSL",
                                "--connect-timeout", "15", "--max-time", "240", "--retry", "3",
                                "--output", str(archive), url], check=True)
            binary = Path(tmp) / name
            extract(archive, sums[arch], name, binary)
            os.replace(binary, dest)
            stamp.write_text(sums[arch] + " " + digest(dest))
ONEVPN_RELEASE_END
cat > "$src/services.py" <<'ONEVPN_SERVICES_END'
"""Linux service lifecycle, socket ownership and local HTTPS verification."""
import errno
import http.client
import os
import socket
import ssl
import subprocess
import time
from pathlib import Path

from profiles import bindings, transports

APP = Path("/opt/onevpn")
BIN = APP / "bin"
DATA = Path("/var/lib/onevpn")
LIVE = DATA / "current"
CLI = Path("/usr/local/sbin/onevpn")
UNITS = Path("/etc/systemd/system")
WEB = "onevpn-web.service"
CORE = "onevpn-core.service"
TIMER = "onevpn-renew.timer"
RENEW = "onevpn-renew.service"
MARKER = "# OneVPN managed file"
CREDENTIALS = "$" + "{CREDENTIALS_DIRECTORY}"


def service(which):
    web = which == WEB
    config = "web.json" if web else "server.json"
    cmd = "caddy run --config" if web else "sing-box run -c"
    name = which.removesuffix(".service")
    return f"""{MARKER}
[Unit]
Description=OneVPN {"subscription (Caddy)" if web else "VPN (sing-box)"}
After=network-online.target{"" if web else " " + WEB}
Wants=network-online.target

[Service]
Type=simple
DynamicUser=yes
RuntimeDirectory={name}
RuntimeDirectoryMode=0700
WorkingDirectory=/run/{name}
Environment=HOME=/run/{name}
LoadCredential={config}:{LIVE}/{config}
ExecStart={BIN}/{cmd} {CREDENTIALS}/{config}
Restart=on-failure
RestartSec=5s
TimeoutStopSec=20
LimitNOFILE=1048576
LimitCORE=0
UMask=0077
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectSystem=strict
ProtectHome=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictSUIDSGID=yes
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK

[Install]
WantedBy=multi-user.target
"""


def service_files():
    return {WEB: service(WEB), CORE: service(CORE), RENEW: f"""{MARKER}
[Unit]
Description=Check OneVPN TLS certificate and activate renewed certificate
After=network-online.target
Wants=network-online.target
StartLimitIntervalSec=3h
StartLimitBurst=3

[Service]
Type=oneshot
ExecStart={CLI} renew
TimeoutStartSec=10min
Restart=on-failure
RestartSec=30min
UMask=0077
""", TIMER: f"""{MARKER}
[Unit]
Description=Check OneVPN certificates every six hours

[Timer]
OnCalendar=*-*-* 00,06,12,18:00:00
RandomizedDelaySec=15min
Persistent=true

[Install]
WantedBy=timers.target
"""}


def ctl(*args, check=True):
    return subprocess.run(["systemctl", *args], check=check)


def active(unit):
    return ctl("is-active", "--quiet", unit, check=False).returncode == 0


def proc_ports():
    """Map listening sockets to inodes, without parsing ss/lsof output."""
    result = {}
    for net, state in (("tcp", "0A"), ("udp", "07")):
        for suffix in ("", "6"):
            table = Path("/proc/net") / (net + suffix)
            if not table.is_file():
                continue
            for line in table.read_text().splitlines()[1:]:
                row = line.split()
                if row[3] == state:
                    port = int(row[1].split(":")[1], 16)
                    result.setdefault((net, port), set()).add(row[9])
    return result


def service_sockets(unit):
    pid = subprocess.check_output(["systemctl", "show", "-p", "MainPID", "--value", unit],
                                  text=True).strip()
    if not pid.isdigit() or pid == "0":
        return set()
    inodes = set()
    for fd in Path("/proc", pid, "fd").glob("*"):
        try:
            link = os.readlink(fd)
        except FileNotFoundError:
            continue
        if link.startswith("socket:["):
            inodes.add(link[8:-1])
    return inodes


def ports_for(settings):
    return bindings(settings)


def format_ports(ports):
    return "  ".join(net.upper() + " " + ",".join(map(str, sorted(p for proto, p in ports if proto == net)))
                     for net in ("tcp", "udp") if any(n == net for n, _ in ports))


def port_summary(settings):
    return format_ports(ports_for(settings))


def bindable(net, port):
    """Check wildcard binds, including bound sockets missing from /proc/net."""
    kind = socket.SOCK_STREAM if net == "tcp" else socket.SOCK_DGRAM
    for family, address in ((socket.AF_INET, "0.0.0.0"), (socket.AF_INET6, "::")):
        try:
            with socket.socket(family, kind) as sock:
                if family == socket.AF_INET6:
                    sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
                if net == "tcp":
                    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                sock.bind((address, port))
        except OSError as exc:
            if family == socket.AF_INET6 and exc.errno in (errno.EAFNOSUPPORT, errno.EADDRNOTAVAIL,
                                                          errno.EPROTONOSUPPORT, errno.ENOPROTOOPT):
                continue
            if exc.errno == errno.EACCES and port < 1024 and os.geteuid() != 0:
                # An unprivileged --plan can inspect /proc but cannot bind a low port.
                continue
            if exc.errno in (errno.EADDRINUSE, errno.EACCES):
                return False
            raise
    return True


def reserved_ports():
    path = Path("/proc/sys/net/ipv4/ip_local_reserved_ports")
    result = set()
    if path.is_file():
        for item in path.read_text().strip().split(","):
            if item:
                bounds = item.split("-")
                result.update(range(int(bounds[0]), int(bounds[-1]) + 1))
    return result


def pending_nodes(settings, previous, fixed):
    if not previous:
        return set()
    return set(settings["nodes"]).difference(previous["nodes"], fixed)


def preflight(settings, previous, fixed=()):
    """Retain available ports and relocate only conflicts. Never stop another listener."""
    taken, own = proc_ports(), set()
    if previous:
        for unit in (WEB, CORE):
            own.update(service_sockets(unit))

    def free(net, port, allow_own=True):
        inodes = taken.get((net, port))
        if inodes:
            return allow_own and inodes.issubset(own)
        return bindable(net, port)

    ports = settings["ports"]
    if not settings.get("cert"):
        # ACME validation happens before OneVPN services are switched. The
        # challenge socket must be free even if OneVPN currently owns it.
        choices = (443, 80) if settings.get("challenge") == "tls" else (80, 443)
        challenge = next((port for port in choices if free("tcp", port, allow_own=False)), None)
        if challenge is None:
            raise RuntimeError("自动签发需要 TCP 80 或 TCP 443，两个端口当前均不可用。"
                               "请释放其中一个或用 --cert 和 --key 提供已有证书。现有服务未被停止。")
        if challenge == 443:
            settings["challenge"] = "tls"
        else:
            settings.pop("challenge", None)
    else:
        settings.pop("challenge", None)
        challenge = None

    # Preserve all later defaults, including TCP/UDP pairs that share a number.
    excluded = set(ports.values()) | {port for _, port in taken} | reserved_ports()
    candidates = (port for port in range(20000, 30000) if port not in excluded)
    pending = pending_nodes(settings, previous, fixed)
    assigned = set()
    for name in ["web", *sorted(settings["nodes"], key=lambda n: n in pending)]:
        current = ports[name]
        nets = transports(name)
        if all((net, current) not in assigned and not (net == "tcp" and current == challenge)
               and free(net, current) for net in nets):
            assigned.update((net, current) for net in nets)
            continue
        if name in fixed:
            raise RuntimeError(f"指定的 {name} 端口 {current} 已占用或用于证书验证。"
                               "去掉该 --port 参数即可自动选择。")
        replacement = next((port for port in candidates if all(free(net, port) for net in nets)), None)
        if replacement is None:
            raise RuntimeError(f"未找到 {name} 可用端口，请检查本机端口占用或用 --port 指定。")
        ports[name] = replacement
        assigned.update((net, replacement) for net in nets)
        print(f"{name} 的 {current}/{'、'.join(nets)} 不可用，已自动改用 {replacement}。", flush=True)
    bindings(settings)


def verify_web(settings, token, documents):
    context = ssl.create_default_context()
    host = settings["host"]
    checks = [(filename, body, "OneVPN") for filename, body in documents.items()]
    if "shadowrocket.yaml" in documents:
        checks.append(("clash.yaml", documents["shadowrocket.yaml"], "Shadowrocket"))
    checks.append(("", None, "OneVPN"))
    for filename, expected, agent in checks:
        path = f"/s/{token}/{filename}" if filename else "/s/invalid/clash.yaml"
        with socket.create_connection(("127.0.0.1", settings["ports"]["web"]), timeout=5) as tcp:
            with context.wrap_socket(tcp, server_hostname=host) as conn:
                conn.sendall((f"GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: {agent}\r\n"
                              "Connection: close\r\n\r\n").encode())
                response = http.client.HTTPResponse(conn)
                response.begin()
                if expected is None:
                    if response.status != 404:
                        raise RuntimeError("无效订阅令牌没有被拒绝。")
                elif (response.status != 200 or "no-store" not in response.getheader("Cache-Control", "")
                      or response.read(1024 * 1024) != expected.encode("utf-8")):
                    raise RuntimeError("HTTPS 订阅校验未通过 " + filename)


def health(settings, token, directory=LIVE, seconds=15, retired=()):
    deadline = time.monotonic() + seconds
    docs = {f.name: f.read_text(encoding="utf-8") for f in directory.glob("*.yaml")}
    for name in ("shadowrocket.txt", "shadowrocket.conf"):
        if (directory / name).is_file():
            docs[name] = (directory / name).read_text(encoding="utf-8")
    if "clash.yaml" not in docs:
        raise RuntimeError("缺少完整订阅。")
    while True:
        try:
            owners = {unit: service_sockets(unit) for unit in (WEB, CORE)}
            table = proc_ports()
            missing = [f"{name} {port}/{net}" for (net, port), name in bindings(settings).items()
                       if name != "acme" and not table.get((net, port), set()).intersection(
                           owners[WEB if name == "web" else CORE])]
            if missing:
                raise RuntimeError("服务尚未监听 " + "、".join(missing))
            owned = owners[WEB] | owners[CORE]
            stale = [(net, port) for net, port in retired if table.get((net, port), set()) & owned]
            if stale:
                raise RuntimeError("OneVPN 仍在监听已停用的端口 " + format_ports(stale))
            verify_web(settings, token, docs)
            return
        except (OSError, RuntimeError, http.client.HTTPException):
            if time.monotonic() > deadline:
                raise
            time.sleep(0.5)


def validate(directory):
    # Parser errors can include credentials. Keep the raw output private.
    for cmd in ([BIN / "sing-box", "check", "-c", directory / "server.json"],
                [BIN / "caddy", "validate", "--config", directory / "web.json"]):
        proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=30,
                              env={**os.environ, "HOME": str(DATA)}, cwd=directory)
        if proc.returncode:
            (DATA / "check-error.log").write_bytes(proc.stdout)
            raise RuntimeError(f"{cmd[0].name} 配置未通过，详见 {DATA}/check-error.log，日志可能含密钥。")
    (DATA / "check-error.log").unlink(missing_ok=True)
ONEVPN_SERVICES_END
cat > "$src/certs.py" <<'ONEVPN_CERTS_END'
"""ACME with Lego v5 or customer-managed certificate files."""
from collections import deque
import os
import queue
import ssl
import subprocess
import threading
import time
from pathlib import Path

from profiles import is_ip

ACME_LIMIT = 240
PROGRESS_INTERVAL = 10


def ovpn_due(identity, openssl="openssl"):
    """Renew this independent identity in its last day of validity."""
    for name in ("ca.crt", "server.crt", "client.crt"):
        probe = subprocess.run([str(openssl), "x509", "-noout", "-checkend", "86400"],
                               input=identity[name], text=True, capture_output=True)
        if probe.returncode:
            # Avoid rotating working credentials just because OpenSSL failed to parse input.
            subprocess.run([str(openssl), "x509", "-noout", "-enddate"],
                           input=identity[name], text=True, capture_output=True, check=True)
            return True
    return False


def acme_args(settings, binary, folder):
    host = settings["host"]
    method = "--tls" if settings.get("challenge") == "tls" else "--http"
    cmd = [str(binary), "--log.level", "info", "run", "--accept-tos", "--server", "letsencrypt",
           "--domains", host, "--cert.name", host, "--key-type", "EC256", method,
           "--cert.timeout", "120", "--http-timeout", "30",
           "--path", str(folder), "--no-random-sleep"]
    if settings.get("email"):
        cmd.extend(["--email", settings["email"]])
    else:
        cmd.extend(["--account-id", "onevpn"])
    if is_ip(host):
        cmd.extend(["--profile", "shortlived"])
    return cmd


def acme_env():
    # Never import shell hooks. Ask lego to retry the same ACME resource if
    # an issuer's replica does not yet have a newly issued certificate.
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith("LEGO_")}
    env["LEGO_EXPERIMENTAL_NOT_FOUND_RETRY"] = "true"
    return env


def acme_error(output, port=80):
    msg = output.lower()
    if "ratelimited" in msg or "too many certificates" in msg or "error: 429" in msg:
        return "签发机构已限流。请按上方 retry after 指定的时间再试，勿反复重装。"
    if "certificate not found" in msg or ("/acme/cert/" in msg and "404" in msg):
        return ("证书下载暂时失败，已尝试重新获取。此时证书可能已签发，请勿连续重新申请。"
                "如尚未安装成功，请稍后再运行一次安装命令。")
    if "404" in msg:
        return "证书服务返回了 404。请稍后重试，勿反复重装。"
    if "address already in use" in msg:
        return f"证书验证端口 TCP {port} 已被占用，请检查占用该端口的服务。"
    if any(item in msg for item in ("http-01", "tls-alpn-01", "invalid authorization",
                                    "invalid response from", "unauthorized")):
        return f"地址验证失败。请检查域名或公网 IP、云安全组和 TCP {port} 入站。"
    if "timeout" in msg or "deadline exceeded" in msg:
        return "证书服务响应超时。请检查服务器的 DNS 和 HTTPS 出站连接，勿连续申请。"
    return "签发过程未完成。请根据上面的证书服务错误检查网络和配置。"


def run_lego(cmd, deadline, port):
    """Report only recognized stages. Keep one lego process throughout validation and issuance."""
    start = time.monotonic()
    next_report = start + PROGRESS_INTERVAL
    stages = (("obtaining bundled san", "正在提交证书申请"),
              ("trying to solve", f"正在等待签发机构验证 TCP {port}"),
              ("validations succeeded", "地址验证通过，正在等待签发并下载证书链"),
              ("server responded with a certificate", "已收到证书，正在保存"),
              ("skip renewal", "现有证书无需续期"))
    stage = "正在连接证书服务"
    events = queue.Queue()
    tail = deque(maxlen=24)
    with subprocess.Popen(cmd, env=acme_env(), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT, text=True, encoding="utf-8", errors="replace") as proc:
        def read_output():
            try:
                for line in proc.stdout:
                    events.put(line)
            finally:
                events.put(None)

        reader = threading.Thread(target=read_output, daemon=True)
        reader.start()
        try:
            while True:
                now = time.monotonic()
                if now >= deadline:
                    raise RuntimeError(f"证书操作超时，已停止等待。最后进度为「{stage}」。"
                                       f"请检查 HTTPS 出站和 TCP {port} 入站，勿连续申请。")
                if now >= next_report:
                    print(f"{stage}，已用时 {int(now - start)} 秒，请勿重复运行。", flush=True)
                    next_report = now + PROGRESS_INTERVAL
                try:
                    line = events.get(timeout=min(deadline, next_report) - now)
                except queue.Empty:
                    continue
                if line is None:
                    if proc.poll() is None:
                        proc.wait(timeout=max(0.1, deadline - time.monotonic()))
                    return proc.returncode, "".join(tail)
                tail.append(line)
                for marker, label in stages:
                    if marker in line.lower() and label != stage:
                        stage = label
                        print(stage + "…", flush=True)
                        break
        finally:
            if proc.poll() is None:
                proc.kill()
            proc.wait()
            reader.join()


def acquire(settings, binary, folder):
    port = 443 if settings.get("challenge") == "tls" else 80
    cmd = acme_args(settings, binary, folder)
    existing = (folder / "certificates" / (settings["host"] + ".crt")).is_file()
    label = "正在检查证书是否需要续期" if existing else "首次申请 TLS 证书，验证和签发可能需要几十秒"
    print(f"{label}。请保持 TCP {port} 入站畅通。", flush=True)
    deadline = time.monotonic() + ACME_LIMIT
    for attempt in range(2):
        code, output = run_lego(cmd, deadline, port)
        if code == 0:
            return
        msg = output.lower()
        # Only retry transient directory discovery failures, before any ACME order.
        if (not attempt and "get directory at" in msg and "429" not in msg and "ratelimit" not in msg
                and any(s in msg for s in ("timeout", "deadline exceeded", "connection reset", "eof",
                                           "temporary failure", "connection refused", "dial tcp"))
                and time.monotonic() + 5 < deadline):
            print("连接签发机构暂时失败，3 秒后自动重试一次…", flush=True)
            time.sleep(3)
            continue
        error = output.rsplit(" ERROR ", 1)[-1].strip()
        raise RuntimeError(error[-1600:] + "\n" + acme_error(error, port))


def obtain(settings, binary, folder):
    if settings.get("cert"):
        print("正在加载自备 TLS 证书和私钥…", flush=True)
        crt = Path(settings["cert"])
        key = Path(settings["key"])
    else:
        acquire(settings, binary, folder)
        base = folder / "certificates"
        crt, key = (base / (settings["host"] + ext) for ext in (".crt", ".key"))
    ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER).load_cert_chain(str(crt), str(key), password="")
    return crt.read_text(encoding="ascii"), key.read_text(encoding="ascii")
ONEVPN_CERTS_END
cat > "$src/bbr.py" <<'ONEVPN_BBR_END'
"""Optional host TCP tuning. Only take ownership of the CUBIC -> BBR change."""
from pathlib import Path
import subprocess
import sys


CURRENT = Path("/proc/sys/net/ipv4/tcp_congestion_control")
AVAILABLE = CURRENT.with_name("tcp_available_congestion_control")
MODULE = Path("/etc/modules-load.d/onevpn-bbr.conf")
SYSCTL = Path("/etc/sysctl.d/99-onevpn-bbr.conf")
MARKER = "# OneVPN managed file\n"
MODULE_TEXT = MARKER + "tcp_bbr\n"
SYSCTL_TEXT = MARKER + "net.ipv4.tcp_congestion_control = bbr\n"


def current():
    try:
        return CURRENT.read_text(encoding="ascii").strip()
    except OSError:
        return "未知"


def _set(algorithm):
    CURRENT.write_text(algorithm + "\n", encoding="ascii")
    if current() != algorithm:
        raise OSError(f"内核未确认切换到 {algorithm}")


def _owned(path, content):
    return not path.is_symlink() and path.is_file() and path.read_bytes() == content.encode("ascii")


def enable():
    """Best effort, after a successful deployment. Never change the queue discipline."""
    before = current()
    if before != "cubic":
        print(f"TCP 拥塞控制  {before}（保留系统设置）")
        return

    created = []
    applied = False
    switching = False
    try:
        files = ((MODULE, MODULE_TEXT), (SYSCTL, SYSCTL_TEXT))
        for path, content in files:
            if path.is_symlink() or (path.exists() and not _owned(path, content)):
                raise OSError(f"保留已有文件 {path}")
        if "bbr" not in AVAILABLE.read_text(encoding="ascii").split():
            subprocess.run(["modprobe", "tcp_bbr"], capture_output=True, timeout=10, check=True)
            if "bbr" not in AVAILABLE.read_text(encoding="ascii").split():
                raise OSError("当前内核未提供 BBR")

        for path, content in files:
            if _owned(path, content):
                continue
            path.parent.mkdir(exist_ok=True)
            with path.open("x", encoding="ascii", newline="\n") as f:
                created.append(path)
                f.write(content)
            path.chmod(0o644)
        if current() != before:
            raise OSError("系统设置已发生变化")
        switching = True
        _set("bbr")
        applied = True
    except (OSError, subprocess.SubprocessError) as exc:
        print(f"未能启用 BBR，VPN 已安装。{exc}", file=sys.stderr)
    finally:
        if not applied:
            if switching and current() == "bbr":
                try:
                    _set(before)
                except OSError as exc:
                    print(f"请检查系统 TCP 拥塞控制。{exc}", file=sys.stderr)
            for path in reversed(created):
                try:
                    path.unlink(missing_ok=True)
                except OSError as exc:
                    print(f"请检查 {path}。{exc}", file=sys.stderr)
    print(f"TCP 拥塞控制  {current()}")


def uninstall():
    """Leave pre-existing and subsequently edited settings in the administrator's hands."""
    try:
        if _owned(SYSCTL, SYSCTL_TEXT):
            SYSCTL.unlink()
            if current() == "bbr":
                _set("cubic")
                print("已恢复安装前的 TCP 拥塞控制 cubic。")
        if _owned(MODULE, MODULE_TEXT):
            MODULE.unlink()
    except OSError as exc:
        print(f"请检查系统 TCP 拥塞控制配置。{exc}", file=sys.stderr)
ONEVPN_BBR_END
cat > "$src/onevpn.py" <<'ONEVPN_ONEVPN_END'
#!/usr/bin/env python3
"""OneVPN command-line entry point, run via install.sh or the installed onevpn wrapper."""
import argparse
import copy
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile

import bbr
import certs
import profiles as p
import release
import services as svc
from services import APP, BIN, DATA, LIVE, CLI, UNITS, WEB, CORE, TIMER, RENEW, MARKER

SOURCE = Path(__file__).resolve().parent
MODULES = ("profiles.py", "release.py", "services.py", "certs.py", "bbr.py", "onevpn.py")
# Keep existing custom menu numbers independent of the lite preset.
CUSTOM_ORDER = tuple(dict.fromkeys(("hy2", "reality", "trojan", "ss", *p.NODES)))


def parser():
    cli = argparse.ArgumentParser(prog="onevpn", description="管理个人 VPN 和 Mihomo 订阅")
    cmds = cli.add_subparsers(dest="action")
    deploy = cmds.add_parser("install", help="初次安装或更新，默认复用现有密钥及设置", prog="bash OneVPN.sh")
    deploy.add_argument("--host", help="已解析的域名或公网 IPv4")
    deploy.add_argument("--email", help="可选的 Let's Encrypt 账户邮箱")
    deploy.add_argument("--accept-tos", action="store_true", help="同意 Let's Encrypt 服务条款")
    deploy.add_argument("--cert", help="自备 PEM 证书完整链的绝对路径，需同时传入 --key")
    deploy.add_argument("--key", help="自备 PEM 私钥的绝对路径")
    deploy.add_argument("--acme", action="store_true", help="从自备证书切换到自动签发")
    deploy.add_argument("--mode", choices=("lite", "full", "custom"),
                        help="精简、完整或自定义。新装和菜单回车默认精简，跳过菜单升级时保留当前协议")
    deploy.add_argument("--only", help="自定义协议，用逗号分隔。all 表示全部。支持 " + ",".join(p.NODES))
    deploy.add_argument("--port", action="append", default=[], metavar="NAME=PORT",
                        help="可选，固定指定端口，如 --port web=7443。省略时自动避开占用")
    deploy.add_argument("--ufw", action="store_true", help="给已启用的 UFW 添加所需入站规则")
    deploy.add_argument("--no-bbr", action="store_true",
                        help="本次不调整系统 TCP 拥塞控制。默认在内核支持时将 CUBIC 切换为 BBR")
    deploy.add_argument("--cache", help="从指定目录读取已下载的三个官方 tar.gz 包")
    deploy.add_argument("--plan", action="store_true", help="只列出所需端口，不安装")
    for cmd, hint in (("url", "显示私密订阅地址"), ("ports", "查看所需入站端口"),
                      ("status", "查看运行状态"), ("check", "核验配置、监听端口、证书及订阅"),
                      ("renew", "检查证书，仅在变更后重启"), ("rotate-link", "只更换订阅 URL"),
                      ("rotate-all", "更换链接和所有节点的认证信息"), ("restart", "重启服务并检查"),
                      ("uninstall", "移除服务和命令，保留私有数据及证书")):
        cmds.add_parser(cmd, help=hint)
    return cli


def default_address():
    """Ask the OS for the outbound IPv4 address. No packet or IP lookup service is needed."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.connect(("192.0.2.1", 9))
            return p.clean_host(sock.getsockname()[0])
    except (OSError, ValueError):
        return ""


def ask_address():
    default = default_address()
    if not sys.stdin.isatty():
        if default:
            return default
        raise ValueError("未检测到公网地址。请登录服务器终端重试，或使用 --host 指定域名或公网 IPv4。")
    if default:
        print(f"检测到公网 IP  {default}")
    while True:
        question = ("按回车使用此 IP，或输入域名、其他公网 IPv4 > " if default
                    else "请输入服务器公网 IPv4 或域名 > ")
        try:
            return p.clean_host(input(question).strip() or default)
        except ValueError as exc:
            print(exc)


def mode_summary(nodes):
    label = ("精简" if set(nodes) == set(p.LITE) else
             "完整" if set(nodes) == set(p.NODES) else "自定义")
    return f"{label}模式（{len(nodes)} 个节点）"


def ask_custom():
    print("\n可用协议")
    choices = {}
    for i, name in enumerate(CUSTOM_ORDER, 1):
        choices[str(i)] = name
        print(f"  {i:2}  {p.NODES[name][2]}")
    while True:
        reply = input("输入协议编号，用空格或逗号隔开，例如 1,2 > ").strip()
        nodes = [choices.get(s, s) for s in re.split(r"[,，\s]+", reply)]
        if all(n in p.NODES for n in nodes) and len(nodes) == len(set(nodes)):
            return nodes
        print("请至少选择一个有效编号，不要重复。按 Ctrl+C 可取消。")


def select_nodes(args, old):
    if args.only is not None:
        if args.mode in ("lite", "full") or (args.mode == "custom" and args.only == "all"):
            raise ValueError("请单独使用 --mode lite、--mode full 或 --only 协议列表。")
        return list(p.NODES) if args.only == "all" else [n.strip() for n in args.only.split(",")]
    mode = args.mode
    interactive = not args.plan and sys.stdin.isatty()
    if mode is None and interactive and not (args.accept_tos or args.cert or args.port or args.acme):
        choices = {"1": "lite", "2": "full", "3": "custom"}
        print("\n选择安装模式")
        print("  1  精简（默认） " + "、".join(p.NODES[name][2] for name in p.LITE))
        print(f"  2  完整   全部 {len(p.NODES)} 个节点")
        print("  3  自定义 自选一个或多个协议")
        if old:
            print("  4  保留当前协议   " + mode_summary(old["nodes"]))
            choices["4"] = None
        while True:
            answer = input(f"输入 {'、'.join(choices)}，回车使用精简模式 > ").strip() or "1"
            if answer in choices:
                mode = choices[answer]
                break
            print("请输入有效的编号，或直接回车。")
    if mode == "custom":
        if not interactive:
            raise ValueError("自定义模式需要选择协议，请使用 --only hy2,reality 等。")
        return ask_custom()
    if mode == "full":
        return list(p.NODES)
    if mode == "lite" or not old:
        return list(p.LITE)
    return list(old["nodes"])


def fixed_ports(args):
    return {item.split("=")[0] for item in args.port}


def check_params(args, old):
    cfg = copy.deepcopy(old or {"ports": p.PORTS})
    cfg["nodes"] = select_nodes(args, old)
    for item in args.port:
        name, eq, port = item.partition("=")
        if name not in p.PORTS or not eq or not port.isdecimal():
            raise ValueError("端口格式错误，请使用 --port reality=8443 等。")
        if name != "web" and name not in cfg["nodes"]:
            raise ValueError(f"本次没有启用 {name}，请去掉对应 --port 或先在 --only 中选择该协议。")
        cfg["ports"][name] = int(port)
    if args.cert or args.key:
        if not args.cert or not args.key or args.acme:
            raise ValueError("请同时提供 --cert 和 --key，且不要同时使用 --acme。")
        if not all(Path(f).is_absolute() for f in (args.cert, args.key)):
            raise ValueError("自备证书及私钥需要绝对路径。")
        cfg.update(cert=args.cert, key=args.key)
    if args.acme:
        cfg.pop("cert", None)
        cfg.pop("key", None)
    p.bindings(cfg, svc.pending_nodes(cfg, old, fixed_ports(args)))
    if not args.plan or args.host:
        cfg["host"] = p.clean_host(args.host or cfg.get("host") or ask_address())
    if not args.plan and not cfg.get("cert"):
        email = args.email or cfg.get("email", "")
        if email and (not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", email) or email.startswith("-")):
            raise ValueError("证书账户邮箱格式错误。")
        if not args.accept_tos and (not old or old.get("cert") or old.get("email", "") != email):
            print("证书将自动申请并续期。Let's Encrypt 条款见 https://letsencrypt.org/repository/")
            if not sys.stdin.isatty() or input("同意条款并开始安装？[y/N] ").strip().lower() not in ("y", "yes", "是", "同意"):
                raise ValueError("自动签发需同意条款，或提供已有的 --cert 和 --key。")
        cfg["email"] = email
    return cfg


def show_ports(cfg):
    print(mode_summary(cfg["nodes"]))
    print("\n需要允许的入站端口")
    print(svc.port_summary(cfg))
    for (net, port), name in svc.ports_for(cfg).items():
        method = "TLS-ALPN-01" if cfg.get("challenge") == "tls" else "HTTP-01"
        label = {"web": "HTTPS 订阅", "acme": method + " 证书签发与续期"}.get(name)
        print(f"  {port:5}/{net}   {name:<9} {label or p.NODES[name][2]}")
    print("请同时检查云安全组与主机防火墙。")


def urls(cfg, cred, brief=False):
    base = p.subscription_base(cfg, cred["token"])
    if brief:
        print("\n在 Clash Verge、FlClash 或 Clash Meta 导入或刷新下方订阅，选择「规则」和「自动优选」。")
        if (LIVE / "shadowrocket.yaml").is_file():
            print("小火箭请用 iPhone 的 Safari 打开同一链接，点「导入 Shadowrocket」并确认使用。")
        print(base + "clash.yaml")
        print("\n请勿分享链接。再次查看或获取兼容订阅，请运行 sudo onevpn url")
        return
    print("\n订阅链接包含全部连接凭据，请勿分享。")
    for name, label in (("clash.yaml", "主链接，Clash 直接导入，小火箭用 iPhone 的 Safari 打开"),
                        ("shadowrocket.yaml", "小火箭完整配置（配置 → ＋，一次导入节点、分流与自动优选）"),
                        ("compat.yaml", "Clash 兼容订阅"),
                        ("shadowrocket.txt", "旧版小火箭纯节点链接（保留兼容）"),
                        ("shadowrocket.conf", "旧版小火箭单独分流配置（保留兼容）"),
                        ("proxies.yaml", "仅节点，供 proxy-providers 使用")):
        if (LIVE / name).exists():
            print(label + "\n" + base + name)
    for name in ("wg.conf", "client.ovpn"):
        if (LIVE / name).exists():
            print("原生客户端配置  " + str(LIVE / name))


def atomic(path, text, mode=0o600):
    with tempfile.NamedTemporaryFile("w", dir=path.parent, encoding="utf-8", delete=False) as tmp:
        tmp.write(text)
        tmp.flush()
        os.fsync(tmp.fileno())
    source = Path(tmp.name)
    source.chmod(mode)
    source.replace(path)


def check_owned():
    for path in (CLI, *(UNITS / name for name in svc.service_files())):
        if path.is_symlink() or (path.exists() and MARKER not in path.read_text(encoding="utf-8")[:100]):
            raise RuntimeError(f"发现非本项目的同名文件 {path}，不会覆盖。")
    for root in (APP, DATA):
        if root.is_symlink() or (root.exists() and any(root.iterdir()) and not (root / ".onevpn").is_file()):
            raise RuntimeError(f"目录 {root} 不是受管目录。")


def setup_dirs():
    for root in (APP, DATA):
        root.mkdir(mode=0o700, exist_ok=True, parents=True)
        root.chmod(0o755 if root == APP else 0o700)
        (root / ".onevpn").touch(mode=0o600, exist_ok=True)


def install_files():
    for name in MODULES:
        atomic(APP / name, (SOURCE / name).read_text(encoding="utf-8"), 0o644)
    CLI.parent.mkdir(parents=True, exist_ok=True, mode=0o755)
    atomic(CLI, f'#!/bin/sh\n{MARKER}\nexec /usr/bin/python3 -EsB {APP}/onevpn.py "$@"\n', 0o755)
    for name, body in svc.service_files().items():
        atomic(UNITS / name, body, 0o644)
    svc.ctl("daemon-reload")


def read_state():
    if not LIVE.exists():
        if LIVE.is_symlink():
            raise RuntimeError("current 指向的配置已丢失，请先恢复备份。")
        return None, None
    state = json.loads((LIVE / "state.json").read_text(encoding="utf-8"))
    return state["settings"], state["credentials"]


def live_pem():
    web = json.loads((LIVE / "web.json").read_text(encoding="utf-8"))
    return web["apps"]["tls"]["certificates"]["load_pem"][0]


def expiry(pem):
    result = subprocess.run(["openssl", "x509", "-noout", "-enddate"], input=pem,
                            text=True, capture_output=True, check=True)
    return result.stdout.strip().split("=", 1)[-1]


def switch_to(directory):
    link = DATA / (".link-" + secrets.token_hex(6))
    link.symlink_to(directory.name, target_is_directory=True)
    link.replace(LIVE)


def activate(cfg, cred, files, install=False, web_only=False, retired=(), enable_bbr=False):
    """Stage all artifacts; keep previous configuration until both services are healthy."""
    old = LIVE.resolve(strict=True) if LIVE.exists() else None
    candidate = Path(tempfile.mkdtemp(prefix="set-", dir=DATA))
    changed = False
    try:
        for name, body in files.items():
            atomic(candidate / name, body)
        atomic(candidate / "state.json", json.dumps({"settings": cfg, "credentials": cred}, indent=2))
        svc.validate(candidate)
        if install:
            print("配置校验通过，正在启动订阅和节点服务…", flush=True)
            install_files()
        switch_to(candidate)
        changed = True
        svc.ctl("restart", WEB)
        if not web_only:
            svc.ctl("restart", CORE)
        if install:
            print("正在自检本机端口和 HTTPS 订阅…", flush=True)
        svc.health(cfg, cred["token"], retired=retired)
        if install:
            svc.ctl("enable", WEB, CORE, TIMER)
            svc.ctl("start", TIMER)
    except BaseException:
        if changed:
            if old:
                switch_to(old)
                svc.ctl("restart", WEB, CORE, check=False)
                print("启动或自检失败，已切回上一次配置。", file=sys.stderr)
            else:
                svc.ctl("disable", "--now", TIMER, CORE, WEB, check=False)
                LIVE.unlink(missing_ok=True)
        shutil.rmtree(candidate)
        raise
    if old and old.parent == DATA and old.name.startswith("set-"):
        shutil.rmtree(old)
    if install and enable_bbr:
        bbr.enable()


def firewall(ports):
    if not shutil.which("ufw"):
        raise RuntimeError("没有找到 UFW。请去掉 --ufw，并自行检查主机防火墙。")
    status = subprocess.check_output(["ufw", "status"], env={**os.environ, "LC_ALL": "C"}, text=True)
    if "Status: active" not in status:
        print("UFW 未启用，未添加规则。")
        return
    for net, port in sorted(ports):
        subprocess.run(["ufw", "allow", f"{port}/{net}", "comment", "OneVPN"], check=True)


def uninstall():
    check_owned()
    svc.ctl("disable", "--now", TIMER, CORE, WEB)
    svc.ctl("stop", RENEW, check=False)
    for name in svc.service_files():
        (UNITS / name).unlink(missing_ok=True)
    svc.ctl("daemon-reload")
    bbr.uninstall()
    CLI.unlink(missing_ok=True)
    for name in MODULES:
        (APP / name).unlink(missing_ok=True)
    for name in release.PACKAGES:
        (BIN / name).unlink(missing_ok=True)
        (BIN / (name + ".sha256")).unlink(missing_ok=True)
    print(f"服务已移除，密钥和证书保留在 {DATA}。请检查云安全组和防火墙的旧规则。")


def execute(args):
    if args.action == "install" and args.plan:
        previous = read_state()[0] if sys.platform.startswith("linux") and os.geteuid() == 0 else None
        cfg = check_params(args, previous)
        if sys.platform.startswith("linux"):
            svc.preflight(cfg, previous, fixed_ports(args))
        show_ports(cfg)
        print("TCP 拥塞控制  " + ("保留系统设置" if args.no_bbr else "内核支持时将系统默认 CUBIC 切换为 BBR"))
        return
    previous, cred = read_state()
    op = args.action
    if op == "uninstall":
        uninstall()
        return
    retired = set()
    if op == "install":
        cfg = check_params(args, previous)
        print("OneVPN  ·  " + mode_summary(cfg["nodes"]) + "  ·  自动优选线路")
        if not args.no_bbr:
            print("自检通过后，如内核支持，将系统默认 TCP 拥塞控制从 CUBIC 切换为 BBR。")
        print("启用协议  " + "、".join(p.NODES[n][2] for n in cfg["nodes"]))
        if not p.is_ip(cfg["host"]):
            socket.getaddrinfo(cfg["host"], None, type=socket.SOCK_STREAM)
        svc.preflight(cfg, previous, fixed_ports(args))
        old_ports = set(svc.ports_for(previous)) if previous else set()
        ports = set(svc.ports_for(cfg))
        retired = old_ports - ports
        if cfg.get("challenge") == "tls":
            print("已为证书签发和续期预留 TCP 443，订阅使用 TCP " + str(cfg["ports"]["web"]) + "。")
        print("请在云安全组放行  " + svc.port_summary(cfg), flush=True)
        release.install_bins(BIN, args.cache)
        if args.ufw:
            firewall(ports)
        elif ports - old_ports and not args.accept_tos and sys.stdin.isatty() and shutil.which("ufw"):
            status = subprocess.check_output(["ufw", "status"], env={**os.environ, "LC_ALL": "C"}, text=True)
            if "Status: active" in status:
                prompt = "检测到 UFW，允许放行新增端口 " + svc.format_ports(ports - old_ports) + "？[y/N] "
                if input(prompt).strip().lower() in ("y", "yes", "是"):
                    firewall(ports - old_ports)
    elif not previous:
        raise RuntimeError("尚未安装，请先运行 sudo bash OneVPN.sh。")
    else:
        cfg = previous

    if op == "url":
        urls(cfg, cred)
    elif op == "ports":
        show_ports(cfg)
    elif op in ("status", "check", "restart"):
        if op == "restart":
            svc.ctl("restart", WEB, CORE)
        print(f"{cfg['host']}  ·  {mode_summary(cfg['nodes'])}")
        print(f"系统默认 TCP 拥塞控制  {bbr.current()}")
        print(svc.port_summary(cfg))
        for unit in (CORE, WEB, TIMER):
            print(("运行中  " if svc.active(unit) else "未运行  ") + unit)
        print("HTTPS 证书到期  " + expiry(live_pem()["certificate"]))
        if "ovpn" in cfg["nodes"]:
            print("OpenVPN 证书到期  " + expiry(cred["ovpn"]["client.crt"]))
        if op != "status":
            svc.validate(LIVE)
            svc.health(cfg, cred["token"])
            if not svc.active(TIMER):
                raise RuntimeError("证书定时器未运行，请检查 onevpn-renew.timer。")
            print("本机检查通过，包含配置、端口归属、TLS 证书、订阅内容与无效令牌。")
    else:
        if op in ("rotate-all", "rotate-link"):
            old_pem = live_pem()
            cert, key = old_pem["certificate"], old_pem["key"]
        else:
            cert, key = certs.obtain(cfg, BIN / "lego", DATA / "acme")
            if op == "install":
                print("TLS 证书和私钥已就绪，正在生成并校验节点配置…", flush=True)
        if op == "rotate-all":
            cred = None
        if op == "rotate-link":
            cred["token"] = secrets.token_urlsafe(32)
        if cred and previous["host"] != cfg["host"]:
            # Never reuse an old OpenVPN server identity under a new hostname.
            cred.pop("ovpn", None)
            if "ovpn" in cfg["nodes"]:
                print("域名或 IP 变更，正在重新生成 OpenVPN 专用证书。")
        elif (cred and op != "rotate-link" and "ovpn" in cfg["nodes"] and "ovpn" in cred
              and certs.ovpn_due(cred["ovpn"])):
            cred["ovpn"] = p.ovpn_identity(cfg["host"])
            print("OpenVPN 独立证书即将到期，正在更新。请刷新订阅或重新导入 client.ovpn。")
        cred = p.credentials(cfg["host"], BIN / "sing-box", nodes=cfg["nodes"], existing=cred)
        files = p.render(cfg, cred, cert, key)
        if op == "renew" and all((LIVE / name).is_file() and
                                 (LIVE / name).read_text(encoding="utf-8") == body
                                 for name, body in files.items()):
            print("运行配置未变，无需重启。")
            return
        activate(cfg, cred, files, install=op == "install", web_only=op == "rotate-link", retired=retired,
                 enable_bbr=op == "install" and not args.no_bbr)
        print(f"已启用 {len(cfg['nodes'])} 个节点，本机检查通过。")
        if op == "install":
            print("请确认云安全组已放行  " + svc.port_summary(cfg))
            if retired:
                print("OneVPN 已不再使用  " + svc.format_ports(retired))
                print("请核对云安全组和主机防火墙，确认其他服务也不需要后再移除旧放行规则。")
            if previous and previous["ports"]["web"] != cfg["ports"]["web"]:
                print("订阅端口已变更，客户端请重新导入下方新地址。")
        if op != "renew":
            urls(cfg, cred, brief=op == "install")


def main():
    args = parser().parse_args()
    if args.action is None:
        parser().print_help()
        return
    if args.action == "install" and args.plan:
        execute(args)
        return
    if not sys.platform.startswith("linux") or not Path("/run/systemd/system").is_dir():
        raise RuntimeError("请在运行 systemd 的 Debian 或 Ubuntu 服务器上执行。")
    if os.geteuid() != 0:
        raise RuntimeError("需要 sudo 或 root 权限。")
    import fcntl
    os.umask(0o077)
    os.environ["PATH"] = "/usr/sbin:/usr/bin:/sbin:/bin"
    check_owned()
    setup_dirs()
    with (DATA / "lock").open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            print("另一个安装或续期任务正在执行，正在等待它结束…", flush=True)
            fcntl.flock(lock, fcntl.LOCK_EX)
        execute(args)


if __name__ == "__main__":
    try:
        main()
    except (KeyboardInterrupt, EOFError):
        sys.exit("操作已取消。")
    except (ValueError, RuntimeError, OSError, subprocess.SubprocessError) as exc:
        sys.exit(f"OneVPN 执行失败：{exc}")
ONEVPN_ONEVPN_END
/usr/bin/python3 -EsB "$src/onevpn.py" install "$@"
