#!/usr/bin/env bash
# OneVPN · Debian 12+ / Ubuntu 22.04+ · x86_64 / arm64
# The standalone installer is built from this local bootstrap and the Python modules.
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
umask 077

# Ubuntu cloud-init and unattended upgrades can still hold APT locks on first login.
# Retry only a busy index lock. Keep the administrator's locks and service policy intact.
onevpn_dependencies() (
    local -a missing=()
    if [[ ! -x /usr/bin/python3 ]]; then
        missing+=(python3 python3-yaml)
    elif ! /usr/bin/python3 -EsB -c 'import yaml' 2>/dev/null; then
        missing+=(python3-yaml)
    fi
    [[ -x /usr/bin/curl ]] || missing+=(curl)
    [[ -x /usr/bin/openssl ]] || missing+=(openssl)
    [[ -s /etc/ssl/certs/ca-certificates.crt ]] || missing+=(ca-certificates)
    (( ${#missing[@]} )) || return 0

    echo "正在通过系统软件源补齐依赖：${missing[*]}"
    local err attempt
    err=$(mktemp /tmp/onevpn-apt.XXXXXXXX)
    trap 'rm -f -- "$err"' EXIT
    export DEBIAN_FRONTEND=noninteractive LC_ALL=C
    export NEEDRESTART_MODE="${NEEDRESTART_MODE:-l}"
    umask 022
    for ((attempt=0; ; attempt++)); do
        if apt-get update 2>"$err"; then
            cat "$err" >&2
            break
        fi
        if (( attempt >= 12 )) || ! grep -Eq '(Could not get lock|Unable to lock directory) /var/lib/apt/lists' "$err"; then
            cat "$err" >&2
            return 1
        fi
        if (( attempt == 0 )); then echo "系统正在更新软件索引，最多等待 60 秒。"; fi
        sleep 5
    done
    apt-get -o DPkg::Lock::Timeout=60 install -y --no-install-recommends "${missing[@]}"
)

preview=0
for opt in "$@"; do
    case "$opt" in --version|--plan|--help|-h) preview=1 ;; esac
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
    onevpn_dependencies
fi
if ! /usr/bin/python3 -EsB -c 'import sys; assert sys.version_info >= (3, 9)' 2>/dev/null; then
    echo "需要 Python 3.9 或更高版本。" >&2
    exit 1
fi
src=$(cd -- "$(dirname -- "$0")" && pwd -P)
src=$(mktemp -d /tmp/onevpn.XXXXXXXX)
trap 'rm -f -- "$src/profiles.py" "$src/release.py" "$src/services.py" "$src/certs.py" "$src/bbr.py" "$src/kernel.py" "$src/deployment.py" "$src/performance.py" "$src/exposure.py" "$src/downloads.py" "$src/renewal.py" "$src/onevpn.py"; rmdir -- "$src"' EXIT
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
from collections import Counter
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
LITE = ("reality", "hy2")
RECOMMENDED = (*LITE, "trojan", "anytls", "tuic")
# Keep the stable protocol table and state readable by v2.5.6 on downgrade.
# One extra listener exposes two distinct clients in the opt-in Mihomo export.
PROTOCOLS = {**{k: v[2] for k, v in NODES.items()}, "naive": "NaiveProxy"}
BETA_RECOMMENDED = (*RECOMMENDED, "naive")
NAIVE_NAMES = {"naive-https": "Naive HTTPS", "naive-quic": "Naive QUIC"}
CHECK_URLS = {"google": "https://www.gstatic.com/generate_204",
              "cloudflare": "https://cp.cloudflare.com/generate_204"}
# Keep the original PSKs and OpenVPN identity private. Device subscriptions
# require independent authentication without breaking legacy clients or adding ports.
DEVICE_NODES = set(NODES) - {"snell", "ss", "ovpn"}
COMPAT = {"reality", "hy2", "tuic", "trojan", "ss", "vmess", "vless", "https"}
SS_METHOD = "2022-blake3-aes-256-gcm"
FLOW = "xtls-rprx-vision"
WG_V4, WG_V6 = "10.72.0.2", "fd33:72::2"
DNS = ["1.1.1.1", "9.9.9.9"]
PROXY_DNS = ["1.1.1.1", "8.8.8.8"]
PROXY_DNS6 = ["2606:4700:4700::1111", "2001:4860:4860::8888"]
EGRESS = {"dual": "IPv4 + IPv6", "ipv4": "仅 IPv4（禁用 IPv6 出口）",
          "ipv6": "仅 IPv6（禁用 IPv4 出口）"}


def resolvers(family):
    if family not in EGRESS:
        raise ValueError("未知的出口地址族")
    if family == "dual":
        return PROXY_DNS + PROXY_DNS6
    return PROXY_DNS6 if family == "ipv6" else PROXY_DNS


def server_dns(family):
    """Race the two transports per provider. Defer Google until both primary paths fail."""
    servers, rules = [], []
    for i, ip in enumerate(resolvers(family)):
        name = ("cloudflare", "google")[i % 2] + ("6" if i >= 2 else "")
        servers.append(dict(type="https", tag=name, server=ip))
    for provider in ("cloudflare", "google"):
        tags = [s["tag"] for s in servers if s["tag"].startswith(provider)]
        for tag in tags:
            rules.append(dict(action="evaluate", server=tag, tag=tag, timeout="2s"))
        for tag in tags:
            rules.append(dict(match_response=tag, response_rcode="NOERROR", action="respond", race=True))
    # Preserve a genuine negative answer, but never retry a dead default resolver.
    for server in servers:
        rules.append(dict(match_response=server["tag"], response_rcode="NXDOMAIN", action="respond"))
    rules.append(dict(action="predefined", rcode="SERVFAIL"))
    dns = dict(servers=servers, rules=rules, final="google")
    if family != "dual":
        dns["strategy"] = family + "_only"
    return dns


def doh(ip):
    authority = f"[{ip}]" if ":" in ip else ip
    return f"https://{authority}/dns-query"


CN_DOH = ["https://223.5.5.5/dns-query#DIRECT", "https://doh.pub/dns-query#DIRECT"]
LAN_SUFFIXES = ("localhost", "lan", "local", "home.arpa")
LAN_CIDRS = ("127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
             "100.64.0.0/10", "169.254.0.0/16", "::1/128", "fc00::/7", "fe80::/10")
GEO_BASE = "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo"
CN_SITE, CN_IP = "onevpn-geosite-cn", "onevpn-geoip-cn"
DOMESTIC = "onevpn-domestic"
AD_RULESET = "onevpn-ads"
# The legacy .conf importer needs a Surge DOMAIN-SET, not a Mihomo YAML or MRS file.
LEGACY_ADS = ("https://raw.githubusercontent.com/TG-Twilight/AWAvenue-Ads-Rule/main/"
              "Filters/AWAvenue-Ads-Rule-Surge-Only.Ads.list")
# Keep this list small and independent of remote updates. Avoid shared CDN suffixes.
DOMESTIC_DOMAINS = (
    "qq.com", "weixin.com", "servicewechat.com", "tenpay.com", "xiaolianhb.com",
    "alipay.com", "alipayobjects.com", "taobao.com", "tmall.com", "jd.com",
    "meituan.com", "ele.me", "amap.com", "bilibili.com", "chaoxing.com",
)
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


def protocols(settings):
    return [*settings["nodes"], "naive"] if settings.get("naive") else list(settings["nodes"])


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
    if "naive_port" in settings:
        port = settings["naive_port"]
        for net in ("tcp", "udp"):
            if not 1 <= port <= 65535 or (net, port) in used:
                raise ValueError(f"NaiveProxy 端口 {port}/{net} 无效或冲突。")
            used[net, port] = "naive"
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
        if name in ("hy2", "tuic", "trojan", "anytls", "snell", "https", "naive") and name not in cred["pw"]:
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
    for item in cred.get("devices", {}).values():
        # Server keys are shared by reference only during rendering.
        for k in ("reality", "short_id", "wg_server"):
            if k in cred:
                item[k] = cred[k]
        if "wg" in nodes and "wg_client" not in item:
            item["wg_client"] = keypair(binary, "wg")
            item["wg_psk"] = random_key()
        credentials(host, binary, openssl, nodes=[n for n in nodes if n in DEVICE_NODES or n == "naive"], existing=item)
        for k in ("reality", "short_id", "wg_server"):
            item.pop(k, None)
    return cred


def new_device(slot):
    return {"slot": slot, "token": secrets.token_urlsafe(32), "pw": {}, "uuid": {}}


def forget_node(cred, name):
    for obj in (cred, *cred.get("devices", {}).values()):
        obj["pw"].pop(name, None)
        obj["uuid"].pop(name, None)
        for field in {"reality": ("reality", "short_id"), "ss": ("ss",), "ovpn": ("ovpn",),
                      "wg": ("wg_server", "wg_client", "wg_psk")}.get(name, ()):
            obj.pop(field, None)


def server_and_clients(settings, cred, cert, key):
    """Build the listener and corresponding Mihomo entry in the same branch."""
    bindings(settings)
    host, ports = settings["host"], settings["ports"]
    family = settings.get("egress", "dual")
    upstream = resolvers(family)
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
            r = cred["reality"]
            server.update(type="vless", users=[{"uuid": ids[name], "flow": FLOW}], tls={
                "enabled": True, "reality": {
                    "enabled": True, "handshake": {"server": "127.0.0.1", "server_port": ports["web"]},
                    "private_key": r["private"], "short_id": [cred["short_id"]]}})
            # An IP literal is not a DNS host_name (RFC 6066). uTLS omits SNI
            # in this case and sing-box must match the empty name.
            if not is_ip(host):
                server["tls"]["server_name"] = host
            client.update(type="vless", uuid=ids[name], flow=FLOW, network="tcp", tls=True,
                          servername=host, **{"client-fingerprint": "chrome", "packet-encoding": "xudp",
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
                             "allowed-ips": ["0.0.0.0/0", "::/0"], "remote-dns-resolve": True, "dns": upstream})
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
            if family != "ipv4":
                server["address"].append("fd33:73::1/64")
            client.update(type="openvpn", proto="udp", ca=vpn["ca.crt"], cert=vpn["client.crt"],
                          key=vpn["client.key"], auth="SHA256", **{"tls-crypt": vpn["wrap"],
                          "remote-dns-resolve": True, "dns": upstream})
        else:
            raise ValueError("未知协议 " + name)
        (endpoints if name in ("wg", "ovpn") else incoming).append(server)
        proxies[name] = client

    if settings.get("naive_port"):
        port = settings["naive_port"]
        auth = {"username": "onevpn", "password": pw["naive"]}
        # Omitting network lets sing-box accept HTTPS and QUIC on the same number.
        incoming.append({"type": "naive", "tag": "naive", "listen": "::", "listen_port": port,
                         "users": [auth], "tls": tls.copy()})
        for name, label in NAIVE_NAMES.items():
            proxies[name] = {"name": label, "type": "naive", "server": host, "port": port,
                             "protocol": name.split("-")[1], "udp": True, "udp-over-tcp": True,
                             "udp-over-tcp-version": 2, **auth}

    # Resolve first, so that a DNS name pointing at a private address is also filtered.
    strategy = "prefer_ipv4" if family == "dual" else family + "_only"
    rules = [{"action": "resolve", "strategy": strategy},
             {"ip_is_private": True, "action": "reject"},
             {"ip_cidr": ["0.0.0.0/8", "100.64.0.0/10", "169.254.0.0/16", "224.0.0.0/4",
                          "240.0.0.0/4", "::/128", "::1/128", "fe80::/10", "ff00::/8",
                          "fc00::/7", "168.63.129.16/32"], "action": "reject"},
             {"port": [25], "action": "reject"}]
    # Resolution alone cannot filter literal destinations or tunneled IP packets.
    if family != "dual":
        blocked = ["::/0"] if family == "ipv4" else ["0.0.0.0/0", "::ffff:0:0/96"]
        rules.append({"ip_cidr": blocked, "action": "reject"})
    # Some transports pass the destination hostname on to the server.
    dns = server_dns(family)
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


def split_dns(inline=True, family="dual"):
    local = ["+." + domain for domain in LAN_SUFFIXES]
    overseas = [doh(ip) + "#OneVPN" for ip in resolvers(family)]
    policy = {pattern: ["system"] for pattern in local}
    if inline:
        policy["rule-set:" + DOMESTIC] = CN_DOH
    else:
        policy.update({"+." + domain: CN_DOH for domain in DOMESTIC_DOMAINS})
    for name, domains in STEAM_DOMAINS.items():
        servers = CN_DOH if name == STEAM_DL else overseas
        if inline:
            policy["rule-set:" + name] = servers
        else:
            policy.update(dict.fromkeys(domains, servers))
    policy.update({"+.cn": CN_DOH, "rule-set:" + CN_SITE: CN_DOH})
    # Resolve node hostnames independently so the first proxied DNS request can connect.
    return {"enable": True, "ipv6": family != "ipv4", "enhanced-mode": "fake-ip",
            "fake-ip-filter": local,
            "default-nameserver": ["https://223.5.5.5/dns-query", "https://223.6.6.6/dns-query"],
            "proxy-server-nameserver": CN_DOH,
            "nameserver-policy": policy, "nameserver": overseas}


def priority_rules(inline=False, *, legacy=False, policy=None):
    rules = [f"DOMAIN-SUFFIX,{suffix},DIRECT" for suffix in LAN_SUFFIXES]
    for cidr in LAN_CIDRS:
        family = "IP-CIDR6" if ":" in cidr else "IP-CIDR"
        rules.append(f"{family},{cidr},DIRECT,no-resolve")
    if inline:
        rules.append(f"RULE-SET,{DOMESTIC},DIRECT")
    else:
        rules.extend(f"DOMAIN-SUFFIX,{domain},DIRECT" for domain in DOMESTIC_DOMAINS)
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
    # Keep explicit LAN, service and download exceptions ahead of the ad filter.
    if (policy or {}).get("ads", True):
        rules.extend(f"DOMAIN-SUFFIX,{domain},OneVPN" for domain in (policy or {}).get("allow_domains", ()))
        rules.append(f"DOMAIN-SET,{LEGACY_ADS},REJECT" if legacy else f"RULE-SET,{AD_RULESET},REJECT")
    return [*rules, "DOMAIN-SUFFIX,cn,DIRECT"]


def split_rules(policy=None):
    # Let the IP set resolve unclassified domains with the default overseas DoH.
    return [*priority_rules(inline=True, policy=policy), f"RULE-SET,{CN_SITE},DIRECT",
            f"RULE-SET,{CN_IP},DIRECT", "MATCH,OneVPN"]


def checked_nodes(keys, policy="default"):
    """Intersect with this export. Never promote an excluded node as a fallback."""
    if policy == "off":
        return []
    allowed = BETA_RECOMMENDED if policy == "default" else (
        keys if policy == "all" else policy.split(","))
    if "naive" in allowed:
        allowed = (*allowed, *NAIVE_NAMES)
    # Preserve UDP on mixed subscriptions. HTTPS CONNECT is TCP only.
    return [k for k in keys if k in allowed and (k != "https" or len(keys) == 1)]


def check_label(settings):
    policy = settings.get("health_check", "default")
    checked = checked_nodes(protocols(settings), policy)
    if checked == ["naive"]:
        return "仅新版订阅自动优选"
    return "稳定优先" if checked else "手动选择"


def check_url(policy):
    return CHECK_URLS[(policy or {}).get("probe", "google")]


def base_profile(nodes, *, inline, family="dual", health_check="default", prefix="", policy=None):
    names = [p["name"] for p in nodes]
    by_name = {prefix + info[2]: key for key, info in NODES.items()}
    by_name.update({prefix + name: k for k, name in NAIVE_NAMES.items()})
    available = {by_name.get(name, name): name for name in names}
    checked = checked_nodes(available, health_check)
    groups = [{"name": "OneVPN", "type": "select", "proxies": [*names, "DIRECT"]}]
    if checked:
        priority = ("reality", "naive-https", *RECOMMENDED[1:], "naive-quic", "snell", "ss")
        rank = {k: i for i, k in enumerate(priority)}
        ordered = sorted(checked, key=lambda k: rank.get(k, len(rank)))
        stable, fast = prefix + "稳定优先", prefix + "自动优选"
        groups[0]["proxies"][:0] = [stable, fast]
        common = {"url": check_url(policy), "expected-status": 204,
                  "interval": 60, "timeout": 4000, "lazy": True, "max-failed-times": 2}
        groups.extend([
            {**common, "name": stable, "type": "fallback", "proxies": [available[k] for k in ordered]},
            {**common, "name": fast, "type": "url-test", "tolerance": 15,
             "proxies": [available[k] for k in checked]}])
    return {"mixed-port": 7890, "allow-lan": False, "mode": "rule", "log-level": "warning",
            "proxies": nodes, "proxy-groups": groups, "dns": split_dns(inline=inline, family=family),
            "ipv6": family != "ipv4"}


def profile(nodes, family="dual", health_check="default", *, policy=None):
    cfg = base_profile(nodes, inline=True, family=family, health_check=health_check, policy=policy)
    providers = {name: {"type": "inline", "behavior": "domain", "payload": list(domains)}
                 for name, domains in STEAM_DOMAINS.items()}
    providers[DOMESTIC] = {"type": "inline", "behavior": "domain",
                           "payload": ["+." + domain for domain in DOMESTIC_DOMAINS]}
    providers[CN_SITE] = cn_ruleset(CN_SITE, "geosite", "domain")
    providers[CN_IP] = cn_ruleset(CN_IP, "geoip", "ipcidr")
    if (policy or {}).get("ads", True):
        providers[AD_RULESET] = ads_provider("mrs")
    cfg.update({"rule-providers": providers, "rules": split_rules(policy)})
    return cfg


def ads_provider(fmt):
    return {"type": "http", "behavior": "domain", "format": fmt,
            "url": f"{GEO_BASE}/geosite/category-ads.{fmt}",
            "path": f"./ruleset/{AD_RULESET}.{fmt}", "interval": 86400, "proxy": "OneVPN"}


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


def shadowrocket_profile(proxies, prefix, family="dual", health_check="default", *, policy=None):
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
    cfg = base_profile(nodes, inline=False, family=family, health_check=health_check, prefix=prefix + " ",
                       policy=policy)
    # Use a YAML domain list and the app's own GeoIP database, without MRS.
    cfg["rule-providers"] = {CN_SITE: {
        "type": "http", "behavior": "domain", "format": "yaml", "interval": 86400,
        "url": f"{GEO_BASE}/geosite/cn.yaml", "path": "./ruleset/onevpn-geosite-cn.yaml",
        "proxy": "OneVPN"}}
    if (policy or {}).get("ads", True):
        cfg["rule-providers"][AD_RULESET] = ads_provider("yaml")
    cfg["rules"] = [*priority_rules(policy=policy), f"RULE-SET,{CN_SITE},DIRECT",
                    "GEOIP,CN,DIRECT", "MATCH,OneVPN"]
    return cfg


def shadowrocket_docs(proxies, family="dual", health_check="default", *, policy=None):
    # Restrict the optional group to this installation, even with other subscriptions present.
    first = next(iter(proxies.values()))
    prefix = "OneVPN-" + hashlib.sha256(first["server"].encode()).hexdigest()[:10]
    cfg = shadowrocket_profile(proxies, prefix, family, health_check, policy=policy)
    if cfg is None:
        return {}
    docs = {"shadowrocket.yaml": yaml_text(cfg)}
    # Preserve the two explicit legacy endpoints for existing subscriptions.
    links = {k: uri for k, node in proxies.items() if (uri := shadowrocket_link(k, node, prefix))}
    if links:
        docs["shadowrocket.txt"] = base64.b64encode("\n".join(links.values()).encode()).decode()
    checked = checked_nodes(links, health_check)
    group = f"OneVPN = select,policy-regex-filter=^{prefix} .+$"
    if checked:
        labels = "|".join(re.escape(NODES[k][2]).replace(r"\ ", " ") for k in checked)
        group = (f"OneVPN = url-test,policy-regex-filter=^{prefix} (?:{labels})$,"
                 f"interval=60,timeout=4,tolerance=15,url={check_url(policy)}")
    config = [
        "[General]",
        "dns-server = " + ",".join(doh(ip) + "#proxy" for ip in resolvers(family)),
        "direct-dns-server = https://223.5.5.5/dns-query,https://doh.pub/dns-query",
        "proxy-dns-server = https://223.5.5.5/dns-query,https://doh.pub/dns-query",
        "", "[Proxy Group]",
        group,
        "", "[Rule]", *priority_rules(legacy=True, policy=policy),
        "DOMAIN-SET,https://raw.githubusercontent.com/Loyalsoldier/surge-rules/release/direct.txt,DIRECT",
        "GEOIP,CN,DIRECT", "FINAL,OneVPN", ""]
    return {**docs, "shadowrocket.conf": "\n".join(config)}


def subscriptions(proxies, family="dual", hop=None, health_check="default", *, policy=None):
    # Older Mihomo versions reject the entire document on an unknown type.
    naive = [v for v in proxies.values() if v["type"] == "naive"]
    proxies = {k: v for k, v in proxies.items() if v["type"] != "naive"}
    nodes = list(proxies.values())
    if hop and (policy or {}).get("hy2_client") != "fixed":
        # Fixed-port compatibility and iOS exports must not inherit this option.
        nodes = [{**v, "ports": f"{v['port']},{hop[0]}-{hop[1]}", "hop-interval": 30}
                 if k == "hy2" else v for k, v in proxies.items()]
    docs = {"clash.yaml": yaml_text(profile(nodes, family, health_check, policy=policy)),
            "proxies.yaml": yaml_text({"proxies": nodes})}
    if naive:
        docs["mihomo-naive.yaml"] = yaml_text(profile(nodes + naive, family, health_check, policy=policy))
    if "hy2" in proxies:
        # Keep initial windows and all generic / compatibility profiles unchanged.
        optional = [{**n, "max-stream-receive-window": 32 << 20, "max-connection-receive-window": 80 << 20}
                    if n["type"] == "hysteria2" else n for n in nodes]
        docs["mihomo-bdp.yaml"] = yaml_text(profile(optional, family, health_check, policy=policy))
    small = [v for k, v in proxies.items() if k in COMPAT]
    if small:
        docs["compat.yaml"] = yaml_text(profile(small, family, health_check, policy=policy))
    docs.update(shadowrocket_docs(proxies, family, health_check, policy=policy))
    return docs


def native_files(settings, cred):
    host, ports = settings["host"], settings["ports"]
    result = {}
    family = settings.get("egress", "dual")
    dns = PROXY_DNS6 if family == "ipv6" else DNS
    if family == "dual":
        # Interleave families for OS resolvers that cap the nameserver count.
        dns = [DNS[0], PROXY_DNS6[0], DNS[1], "2620:fe::fe"]
    if "wg" in settings["nodes"]:
        result["wg.conf"] = (
            f"[Interface]\nPrivateKey = {cred['wg_client']['private']}\n"
            f"Address = {WG_V4}/32, {WG_V6}/128\nDNS = {', '.join(dns)}\nMTU = 1380\n\n"
            f"[Peer]\nPublicKey = {cred['wg_server']['public']}\nPresharedKey = {cred['wg_psk']}\n"
            f"AllowedIPs = 0.0.0.0/0, ::/0\nEndpoint = {host}:{ports['wg']}\nPersistentKeepalive = 25\n")
    if "ovpn" in settings["nodes"]:
        vpn = cred["ovpn"]
        ovpn = ("client\ndev tun\nproto udp\n" + f"remote {host} {ports['ovpn']}\n" +
                "resolv-retry infinite\nnobind\npersist-key\npersist-tun\nremote-cert-tls server\n"
                "verify-x509-name onevpn-server name\ntls-version-min 1.2\nauth SHA256\n"
                "data-ciphers AES-256-GCM:AES-128-GCM\nredirect-gateway def1 ipv6\n"
                + ("ifconfig-ipv6 fd33:73::2/64 fd33:73::1\nblock-ipv6\n" if family == "ipv4" else "")
                + "".join("dhcp-option " + ("DNS6 " if ":" in ip else "DNS ") + ip + "\n" for ip in dns))
        for tag, filename in (("ca", "ca.crt"), ("cert", "client.crt"),
                              ("key", "client.key"), ("tls-crypt", "wrap")):
            ovpn += f"<{tag}>\n{vpn[filename]}</{tag}>\n"
        result["client.ovpn"] = ovpn
    return result


def subscription_base(settings, token):
    port = settings["ports"]["web"]
    suffix = "" if port == 443 else f":{port}"
    return f"https://{settings['host']}{suffix}/s/{token}/"


COPY_JS = """const button = document.querySelector('aside button');
const input = document.querySelector('aside input');
const more = document.querySelector('details');
function protocol(value) {
  if (/^h3(-|$)/.test(value)) return 'HTTP/3 · QUIC';
  if (value === 'h2') return 'HTTP/2 · TCP';
  if (value === 'http/1.1') return 'HTTP/1.1 · TCP';
  return '协议未报告';
}
const timing = (type) => performance.getEntriesByType?.(type) || [];
const footer = document.querySelector('footer');
const badge = document.createElement('strong');
badge.textContent = '页面连接  ' + protocol(timing('navigation')[0]?.nextHopProtocol);
footer.prepend(badge);

const linux = document.createElement('article');
linux.className = 'linux';
linux.innerHTML = '<h2><span>FlClash<small>Linux · 请核对系统与架构</small></span></h2>' +
  '<label>安装包<select aria-label="安装包"><option value="deb">DEB · Ubuntu / Debian</option>' +
  '<option value="rpm">RPM · Fedora / RHEL</option><option value="appimage">AppImage</option></select></label>' +
  '<label>处理器<select aria-label="处理器"><option value="amd64">x64</option><option value="arm64">ARM64</option></select></label>' +
  '<a download>↓ 下载客户端</a>';
linux.append(document.querySelector('.android a:last-child').cloneNode(true));
document.querySelector('.android').after(linux);
const [format, arch] = linux.querySelectorAll('select');
function choosePackage() {
  linux.querySelector('[download]').href = 'linux-' + arch.value + '-' + format.value;
}
const platform = navigator.platform + ' ' + navigator.userAgent;
if (/aarch64|arm64/i.test(platform)) arch.value = 'arm64';
if (/fedora|red hat|centos|suse/i.test(platform)) format.value = 'rpm';
if (/arch linux|manjaro/i.test(platform)) format.value = 'appimage';
linux.addEventListener('change', choosePackage);
choosePackage();

const cards = Array.from(document.querySelectorAll('article'));
const main = cards.find(card => getComputedStyle(card).order === '-1') || cards[0];
const status = document.createElement('p');
status.setAttribute('role', 'status');
main.append(status);
for (const card of cards) {
  if (card !== main) more.append(card);
}
const extra = document.querySelector('nav');
more.append(extra);
for (const link of document.querySelectorAll('a[download]')) {
  const win = link.getAttribute('href') === 'windows';
  const repo = win ? 'clash-verge-rev/clash-verge-rev' : 'concord-net/FlClash';
  const source = document.createElement('a');
  source.href = 'https://github.com/' + repo + '/releases';
  source.textContent = (win ? 'Clash Verge' : 'FlClash') + ' 源码 · GPLv3 ↗';
  source.rel = 'noreferrer';
  if (!link.closest('.linux')) extra.append(source);
  link.addEventListener('click', () => {
    link.closest('article').append(status);
    status.textContent = '正在准备安装包，首次下载请稍候。上游不可用时使用已校验的缓存版本。';
    setTimeout(() => status.textContent = '', 45000);
  });
}
const speed = document.createElement('button');
speed.textContent = '下载测速 · 2 MiB';
const output = document.createElement('output');
output.setAttribute('aria-live', 'polite');
more.append(speed, output);
speed.onclick = async () => {
  speed.disabled = true;
  output.textContent = '正在从当前服务器下载…';
  const url = new URL('speed', location.href);
  url.searchParams.set('sample', Date.now());
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 60000);
  try {
    const start = performance.now();
    const response = await fetch(url, {cache: 'no-store', signal: controller.signal, redirect: 'error'});
    if (!response.ok) throw Error();
    const bytes = (await response.arrayBuffer()).byteLength;
    const elapsed = performance.now() - start;
    if (bytes !== 2097152 || elapsed <= 0) throw Error();
    const entry = performance.getEntriesByName(url.href).pop();
    output.textContent = (bytes * 8 / elapsed / 1000).toFixed(2) + ' Mbps · ' +
      protocol(entry?.nextHopProtocol) + '（含首包等待）';
  } catch {
    output.textContent = '未完成测速，请稍后再试。';
  } finally {
    clearTimeout(timer);
    speed.disabled = false;
  }
};
more.hidden = false;
button.hidden = false;
button.onclick = async () => {
  const url = new URL('clash.yaml', location.href).href;
  try {
    await navigator.clipboard.writeText(url);
    input.hidden = true;
    button.textContent = '已复制 ✓';
    setTimeout(() => button.textContent = '一键复制链接', 2200);
  } catch {
    input.hidden = false;
    input.value = url;
    input.focus();
    input.select();
    input.setSelectionRange(0, url.length);
    button.textContent = '请手动复制';
  }
};"""
COPY_HASH = "sha256-" + base64.b64encode(hashlib.sha256(COPY_JS.encode()).digest()).decode()

IMPORT_CSS = """
*{box-sizing:border-box}
body{margin:0;display:grid;place-items:center;min-height:100vh;min-height:100svh;
 background:radial-gradient(ellipse at 25% 5%,#dcf1ec,transparent 65%),#eef3f7;
 color:#162f3c;font:15px/1.55 system-ui,"Microsoft YaHei",sans-serif;padding:20px 14px}
main{width:min(100%,452px);min-width:0;background:white;overflow:hidden;border-radius:26px;
 box-shadow:0 20px 64px #17395019,0 2px 6px #17395008}
header{position:relative;isolation:isolate;overflow:hidden;padding:26px 7% 28px;
 background:linear-gradient(120deg,#0e2535,#124956);color:white}
header:before,header:after{content:"";position:absolute;z-index:-1;border-radius:100%}
header:before{top:-42px;right:-107px;width:245px;height:245px;
 background:repeating-radial-gradient(circle,#76f1d44d 0 1px,transparent 1.6px 16px)}
header:after{right:72px;top:42px;width:11px;height:11px;background:#7af9d5;
 box-shadow:0 0 0 6px #74eacc22,0 0 20px #69ffe7}
b{display:flex;align-items:center;gap:10px;font-size:19px;letter-spacing:-.6px}
b:before{content:"";width:13px;height:13px;transform:rotate(45deg);border:5px solid #75ebc5;border-radius:8px 8px 3px}
h1{font-size:28px;line-height:1.3;margin:25px 0 7px}
header span{color:#c4e2e6;font-size:14px}
header small{margin-left:auto;position:relative;font-size:12px;font-weight:500;letter-spacing:0;
 color:#c4fff2;background:#10474d;border:1px solid #31716e;border-radius:16px;padding:3px 10px}
section{display:flex;flex-direction:column;padding:0 7%}
article{display:grid;grid-template-columns:1fr 1fr;gap:18px 12px;padding:26px 0;border-bottom:1px solid #e6ecef}
h2{display:flex;gap:12px;align-items:center;margin:0;grid-column:1/-1;font-size:21px;line-height:1.35}
h2 small{display:block;color:#58707c;font-weight:450;font-size:13px;margin-top:3px}
h2:before{content:"";background:#155d76;border-radius:14px;flex:none;width:48px;height:48px}
.win h2:before{background:linear-gradient(#e8f4ff 0 0) center/2px 100% no-repeat,
 linear-gradient(#e8f4ff 0 0) center/100% 2px no-repeat,#2374be;border:12px solid #e8f4ff;box-sizing:border-box}
.android h2:before{background:radial-gradient(circle at 40% 54%,white 1.4px,transparent 1.6px),
 radial-gradient(circle at 60% 54%,white 1.4px,transparent 1.6px),
 linear-gradient(transparent 60%,#dff6ed 60%),radial-gradient(circle at 50% 60%,#078160 12px,#dff6ed 12.5px)}
.ios h2:before{background:radial-gradient(circle at 50% 73%,#5958ac 1px,transparent 1.5px),#efedff;
 border:2px solid #5958ac;border-radius:5px;width:15px;height:24px;box-shadow:0 0 0 9px #efedff;margin:0 14px}
a{color:#086857;text-underline-offset:3px}
article a,button{display:flex;align-items:center;justify-content:center;border-radius:12px;
 font:inherit;font-weight:600;min-height:48px;text-decoration:none;cursor:pointer;transition:background .15s}
article a{background:#e5f5f0;color:#086653}
article a:hover{background:#d5ede5}
article a+a{background:#08745f;color:white}
article a+a:hover{background:#055d4c}
article p{grid-column:1/-1;font-size:13px;margin:0;color:#4c6977}
p:empty{display:none}
summary{cursor:pointer;display:flex;align-items:center;justify-content:space-between;min-height:56px;color:#405966}
summary::-webkit-details-marker{display:none}
summary:after{content:"";width:7px;height:7px;border:solid currentColor;border-width:0 1.5px 1.5px;transform:rotate(45deg);margin-right:5px}
details[open] summary:after{transform:rotate(225deg)}
details article{padding:16px 0;gap:12px}
details h2{font-size:17px}
nav{display:flex;gap:8px 18px;flex-wrap:wrap;padding:18px 0;font-size:13px}
aside{border-top:1px solid #e6ecef;display:flex;align-items:center;justify-content:space-between;
 gap:6px;flex-wrap:wrap;color:#58707c;font-size:14px;padding:9px 0}
button{background:none;border:0;color:#086653;padding:0}
button[hidden]{display:none}
aside input{width:100%;font-size:16px;border:1px solid #9bbab6;border-radius:8px;padding:8px}
footer strong{display:block;color:#196753;margin-bottom:4px;font-weight:600}
.linux label{color:#53697b;font-size:13px;min-width:0}
select{display:block;box-sizing:border-box;width:100%;min-height:40px;margin-top:4px;
 background:white;border:1px solid #cedde1;border-radius:9px;color:#173a46;font-size:14px}
.linux h2:before{content:"$_";display:grid;place-items:center;font:700 19px monospace;color:#d4ffee;background:#173848}
details>button{border-top:1px solid #e6ecef;border-radius:0;width:100%;justify-content:start;font-size:14px}
output{display:block;color:#20584d;font-size:14px;margin-bottom:12px}
output:empty{display:none}
footer{text-align:center;color:#5b707d;background:#f6f9fb;padding:15px;font-size:13px}
:focus-visible{outline:3px solid #298ac4;outline-offset:3px}
@media(max-width:365px){header span,aside{font-size:13px}h1{font-size:25px}article{gap:14px 8px}}
"""


def import_styles(tokens):
    # Individual private paths share a single response body.
    def asset(name, body, mime, platform=""):
        match = {"method": ["GET", "HEAD"], "path": [f"/s/{t}/{name}" for t in tokens]}
        if platform:
            match["header_regexp"] = {"User-Agent": {"pattern": "(?i)" + platform}}
        return {"match": [match], "handle": [{"handler": "static_response", "status_code": 200,
                "body": body, "headers": {"Content-Type": [mime + "; charset=utf-8"],
                "Cache-Control": ["private, no-store"], "Vary": ["User-Agent"],
                "X-Content-Type-Options": ["nosniff"]}}], "terminal": True}

    yield asset("copy.js", COPY_JS, "text/javascript")
    yield asset("base.css", IMPORT_CSS, "text/css")
    for platform, selector in (("android", ".android"), ("iphone|ipad|ipod|macintosh.*mobile/", ".ios"),
                               ("linux|x11", ".linux"), ("", ".win")):
        styles = selector + "{order:-1;}"
        yield asset("import.css", styles, "text/css", platform)
    # Match the full private path before stripping the credential and forwarding locally.
    for key in ("windows", "android", "linux-*", "speed"):
        # The Unix backend accepts only fixed filenames, never paths or URLs.
        filename = "{http.request.uri.path.file}" if key == "linux-*" else key
        yield {"match": [{"method": ["GET", "HEAD"], "path": [f"/s/{t}/{key}" for t in tokens]}],
               "handle": [{"handler": "rewrite", "uri": "/" + filename + "?"},
                          {"handler": "reverse_proxy", "upstreams": [{"dial": "unix//run/onevpn-download.sock"}],
                           "transport": {"protocol": "http", "keep_alive": {"enabled": False}}}],
               "terminal": True}


def import_route(settings, token):
    base = subscription_base(settings, token)
    url = html.escape(base + "shadowrocket.yaml", quote=True)
    clash = quote(base + "clash.yaml", safe="")
    count = sum(n != "ovpn" for n in settings["nodes"])
    beta = ""
    if settings.get("naive_port"):
        extra = quote(base + "mihomo-naive.yaml", safe="")
        # The first nav moves into the optional client list. Leave this second
        # one visible without changing the browser assets on stable upgrades.
        beta = f"""<nav aria-label="NaiveProxy"><strong>NaiveProxy · 仅限 Mihomo 1.19.36+</strong>
<a href="clash://install-config?url={extra}">导入含 Naive 的订阅</a>
<a href="mihomo-naive.yaml">查看 YAML</a></nav>"""
    ios = ""
    if count:
        ios = f"""<article class="ios"><h2><span>Shadowrocket<small>iPhone · iPad</small></span></h2>
<a href="https://apps.apple.com/app/id932747118" rel="noreferrer">App Store ↗</a>
<a href="shadowrocket://config/add/{url}">一键导入</a></article>"""
    page = f"""<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="referrer" content="no-referrer"><title>OneVPN · 下载与导入</title>
<link rel="stylesheet" href="base.css"><link rel="stylesheet" href="import.css"></head>
<body><main><header><b>OneVPN<small>{'广告过滤' if settings.get('ads', True) else '过滤已关'}</small></b>
<h1>连接你的设备</h1><span>{len(protocols(settings))} 个协议 · 中国大陆直连 · {check_label(settings)}</span></header>
<section><article class="win"><h2><span>Clash Verge Rev<small>Windows · x64</small></span></h2>
<a download href="windows">↓ 下载客户端</a>
<a href="clash://install-config?url={clash}">一键导入</a></article>
{ios}
<article class="android"><h2><span>FlClash<small>Android · ARM64</small></span></h2>
<a download href="android">↓ 下载 APK</a>
<a href="flclash://install-config?url={clash}">一键导入</a></article>
<details hidden><summary>其他设备与客户端</summary></details>
<nav><a href="clashmeta://install-config?url={clash}">导入 Clash Meta</a></nav>{beta}
<aside>没有列出你的客户端？<button hidden aria-live="polite">一键复制链接</button>
<input hidden readonly aria-label="订阅链接"><noscript>请复制地址栏链接</noscript></aside></section>
<script src="copy.js" integrity="{COPY_HASH}" defer></script>
<footer>此链接包含个人凭据，请勿分享</footer></main></body></html>"""
    page = page.replace(">\n<", "><")
    return {
        "match": [{"method": ["GET", "HEAD"], "path": [f"/s/{token}/clash.yaml", f"/s/{token}/clash-ads.yaml"],
                   "header_regexp": {"User-Agent": {"pattern": "(?i)(iphone|ipad|ipod|macintosh.*mobile/|^mozilla/.*(windows nt|android|linux|x11))"},
                                     "Accept": {"pattern": "(?i)text/html"}}}],
        "handle": [{"handler": "static_response", "status_code": 200, "body": page, "headers": {
            "Content-Type": ["text/html; charset=utf-8"], "Cache-Control": ["private, no-store"],
            "Vary": ["User-Agent, Accept"], "Referrer-Policy": ["no-referrer"],
            "Content-Security-Policy": [f"default-src 'none'; script-src '{COPY_HASH}'; style-src 'self'; connect-src 'self'; base-uri 'none'; "
                                        "form-action 'none'; frame-ancestors 'none'"],
            "X-Content-Type-Options": ["nosniff"], "X-Robots-Tag": ["noindex, nofollow"]}}],
        "terminal": True}


def subscription_bodies(docs, common=None):
    """Share literal policy sections across devices and private sections only within a token.

    Only literal, byte-identical sections are shared. Caddy substitutes them in the
    response from request-local variables, never from a header or query parameter.
    """
    parts = {}
    # Split the optional suffix so the regular proxy list can be shared
    # with the Naive export, still strictly within this token.
    split = r"(?m)(?=^(?:[a-z][a-z-]*:|- name: Naive HTTPS$))"
    for name, body in docs.items():
        if "{" in body or "}" in body:
            raise ValueError("订阅包含 Caddy 占位符。")
        parts[name] = re.split(split, body) if name.endswith(".yaml") else [body]
    # These sections contain policy, names and destinations only. Never hoist
    # proxies, URI lists, device paths or download pages into the common handler.
    def policy_only(part):
        return common is not None and (part.startswith(("dns:", "rules:", "rule-providers:", "proxy-groups:"))
                                       or (part.startswith("[General]\n") and part == docs.get("shadowrocket.conf")))
    counts = Counter(part for sections in parts.values() for part in sections if len(part) > 128
                     and not policy_only(part))
    shared = {part: f"ov{i}" for i, (part, count) in enumerate(counts.items()) if count > 1}

    def literal(part):
        if policy_only(part):
            key = common.setdefault(part, f"ovpolicy{len(common)}")
            return "{http.vars." + key + "}"
        return "{http.vars." + shared[part] + "}" if part in shared else part

    return ({key: part for part, key in shared.items()},
            {name: "".join(map(literal, sections)) for name, sections in parts.items()})


def web_config(settings, token, cert, key, docs, common=None):
    variables, bodies = subscription_bodies(docs, common)
    page = import_route(settings, token)
    routes = [page]
    # Existing beta clients can refresh the same content without duplicate documents.
    main_paths = page["match"][0]["path"]
    for filename, body in bodies.items():
        paths = [f"/s/{token}/{filename}"]
        if filename == "clash.yaml":
            paths = main_paths
        elif filename == "shadowrocket.yaml":
            paths.append(f"/s/{token}/shadowrocket-ads.yaml")
        match = [{"method": ["GET", "HEAD"], "path": paths}]
        mime = "text/yaml" if filename.endswith(".yaml") else "text/plain"
        if filename == "shadowrocket.yaml":
            match.append({"method": ["GET", "HEAD"], "path": main_paths,
                          "header_regexp": {"User-Agent": {"pattern": "(?i)shadowrocket"}}})
        route = {
            "match": match,
            "handle": [{"handler": "static_response", "status_code": 200, "body": body, "headers": {
                "Content-Type": [mime + "; charset=utf-8"], "Content-Disposition": ["attachment; filename=" + filename]}}],
            "terminal": True}
        if filename == "shadowrocket.yaml":
            routes.insert(0, route)
        else:
            routes.append(route)
    if variables:
        routes.insert(0, {"match": [{"path": [f"/s/{token}/*.yaml"]}],
                          "handle": [{"handler": "vars", **variables}]})
    routes.append({"handle": [{"handler": "static_response", "status_code": 404}]})
    web = {"listen": [f":{settings['ports']['web']}"], "protocols": ["h1", "h2"],
           "tls_connection_policies": [{"default_sni": settings["host"], "fallback_sni": settings["host"]}],
           "automatic_https": {"disable": True}, "routes": routes,
           "read_header_timeout": "10s", "idle_timeout": "45s", "max_header_bytes": 16384}
    return {"admin": {"disabled": True, "config": {"persist": False}},
            "logging": {"logs": {"default": {"writer": {"output": "discard"}}}},
            "apps": {"tls": {"certificates": {"load_pem": [{"certificate": cert, "key": key}]}},
                     "http": {"servers": {"subscription": web}}}}


def device_profiles(settings, cred, cert, key, config, proxies):
    nodes = [n for n in settings["nodes"] if n in DEVICE_NODES]
    if not nodes:
        return
    cfg = {**settings, "nodes": nodes}
    inbound = {i["tag"]: i for i in config["inbounds"] + config["endpoints"]}
    for name, item in cred.get("devices", {}).items():
        identity = {**item, **{k: cred[k] for k in ("reality", "short_id", "wg_server") if k in cred}}
        other, client = server_and_clients(cfg, identity, cert, key)
        for obj in other["inbounds"] + other["endpoints"]:
            k = obj["tag"]
            if k == "wg":
                n = item["slot"]
                ip, ip6 = f"10.72.0.{n}", f"fd33:72::{n:x}"
                peer = obj["peers"][0]
                peer["allowed_ips"] = [ip + "/32", ip6 + "/128"]
                inbound[k]["peers"].append(peer)
                client[k].update(ip=ip, ipv6=ip6)
                continue
            user = obj["users"][0]
            if k == "naive":
                user["username"] = "device-" + name
                for client_key in NAIVE_NAMES:
                    client[client_key]["username"] = user["username"]
            elif k == "https":
                user["username"] = client[k]["username"] = "device-" + name
            else:
                user["name"] = "device-" + name
            if k in ("vmess", "vless"):
                client[k]["ws-opts"] = proxies[k]["ws-opts"]
            inbound[k]["users"].append(user)
        yield cfg, item["token"], subscriptions(client, cfg.get("egress", "dual"), cfg.get("hy2_hop"),
                                                cfg.get("health_check", "default"), policy=cfg)


CREDENTIAL_LIMIT = 1024 * 1024
CREDENTIAL_RESERVE = 8 * 1024


def budget(name):
    return CREDENTIAL_LIMIT - CREDENTIAL_RESERVE - len(name.encode("utf-8"))


def compact(obj):
    return json.dumps(obj, separators=(",", ":"), ensure_ascii=False)


def credential_json(name, obj):
    """Each service loads one credential. systemd also charges its ID."""
    text = compact(obj)
    size = len(text.encode("utf-8"))
    if size > budget(name):
        raise ValueError(f"{name} 为 {size} 字节，超过 systemd 单服务凭据预算 {budget(name)} 字节"
                         "（预留 8 KiB）。请减少独立设备或协议。")
    return text


def documents(settings, cred, cert, key):
    config, proxies = server_and_clients(settings, cred, cert, key)
    docs = subscriptions(proxies, settings.get("egress", "dual"), settings.get("hy2_hop"),
                         settings.get("health_check", "default"), policy=settings)
    common = {} if cred.get("devices") else None
    web = web_config(settings, cred["token"], cert, key, docs, common)
    routes = web["apps"]["http"]["servers"]["subscription"]["routes"]
    tokens = [cred["token"]]
    for cfg, token, extra in device_profiles(settings, cred, cert, key, config, proxies):
        tokens.append(token)
        other = web_config(cfg, token, cert, key, extra, common)
        routes[-1:-1] = other["apps"]["http"]["servers"]["subscription"]["routes"][:-1]
    # Share static document headers across devices to stay within the credential limit.
    routes.insert(0, {"match": [{"path": [f"/s/{t}/*" for t in tokens]}],
                      "handle": [{"handler": "headers", "response": {"set": {
                          "Cache-Control": ["private, no-store"], "Vary": ["User-Agent, Accept"],
                          "X-Content-Type-Options": ["nosniff"]}}}]})
    if common:
        routes[0]["handle"].append({"handler": "vars", **{key: part for part, key in common.items()}})
    routes[-1:-1] = import_styles(tokens)
    return config, web, docs


def render(settings, cred, cert, key):
    config, web, docs = documents(settings, cred, cert, key)
    return {"server.json": credential_json("server.json", config), "web.json": credential_json("web.json", web),
            **docs, **native_files(settings, cred)}


def estimate(settings, credentials, pem):
    """Measure the real renderer without generating keys, making requests or staging files.

    Only byte counts leave this function. Fixed-width substitutes cover new protocols.
    Price the first device separately because it enables cross-device deduplication.
    """
    cfg = {"host": "vpn.example.org", **settings}
    saved = credentials or {}
    cert = pem.get("certificate", ("C" * 64 + "\n") * 36)
    key = pem.get("key", ("K" * 64 + "\n") * 4)

    def pair(n):
        return {"private": "s" * n, "public": "p" * n}

    def identity(index, item):
        return {"token": f"placeholder{index:032d}", "slot": index, "ss": "x" * 44,
                "short_id": "x" * 16, "reality": pair(43), "wg_server": pair(44),
                "wg_client": pair(44), "wg_psk": "x" * 44,
                "ovpn": {k: ("x" * 64 + "\n") * (4 if k.endswith(".key") else 12)
                         for k in ("ca.crt", "server.crt", "server.key", "client.crt", "client.key", "wrap")},
                **item,
                "pw": {**dict.fromkeys(PROTOCOLS, "x" * 32), **item.get("pw", {})},
                "uuid": {**dict.fromkeys(NODES, "u" * 36), **item.get("uuid", {})}}

    master = identity(0, saved)
    existing = {name: identity(i, obj) for i, (name, obj) in enumerate(saved.get("devices", {}).items(), 3)}
    names = ("server.json", "web.json")

    def sizes(devices):
        server, web, _ = documents(cfg, {**master, "devices": devices}, cert, key)
        return {k: len(compact(v).encode("utf-8")) for k, v in zip(names, (server, web))}

    current = sizes(existing)
    if not DEVICE_NODES.intersection(cfg["nodes"]) or len(existing) >= 32:
        return current, 0
    # Two-digit slots and long names conservatively price additional peers.
    sample = {"a" * 32: identity(32, {})}
    first = sizes(sample)
    second = sizes({**sample, "b" * 32: identity(33, {})})
    room = 32 - len(existing)
    for name in names:
        step = max(1, second[name] - first[name])
        count = ((budget(name) - current[name]) // step if existing
                 else 1 + (budget(name) - first[name]) // step)
        room = min(room, max(0, count))
    return current, room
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


def install_bins(folder, cache=None, reuse=None):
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
        previous = (reuse or folder) / name
        recorded = previous.with_name(stamp.name)
        if (previous.is_file() and recorded.is_file() and not previous.is_symlink() and not recorded.is_symlink()
                and recorded.read_text() == sums[arch] + " " + digest(previous)):
            if previous != dest:
                os.link(previous, dest)
                os.link(recorded, stamp)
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
import json
import os
import random
import socket
import ssl
import subprocess
import time
from pathlib import Path
import kernel

from profiles import NODES, PORTS, bindings, transports

APP = Path("/opt/onevpn")
BIN = APP / "bin"
DATA = Path("/var/lib/onevpn")
LIVE = DATA / "current"
CLI = Path("/usr/local/sbin/onevpn")
UNITS = Path("/etc/systemd/system")
WEB = "onevpn-web.service"
CORE = "onevpn-core.service"
DOWNLOAD_SOCKET = "onevpn-download.socket"
DOWNLOAD_SERVICE = "onevpn-download.service"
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
After=network-online.target{" " + DOWNLOAD_SOCKET if web else " " + WEB + " onevpn-hop.service"}
Wants=network-online.target{" " + DOWNLOAD_SOCKET if web else " onevpn-hop.service"}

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
    return {**kernel.unit_files(), WEB: service(WEB), CORE: service(CORE),
            DOWNLOAD_SOCKET: f"""{MARKER}
[Unit]
Description=OneVPN client downloads (local socket)
PartOf={WEB}
StopWhenUnneeded=yes

[Socket]
ListenStream=/run/onevpn-download.sock
SocketMode=0666
RemoveOnStop=yes
""",
            DOWNLOAD_SERVICE: f"""{MARKER}
[Unit]
Description=OneVPN verified client downloads
BindsTo={DOWNLOAD_SOCKET}
After={DOWNLOAD_SOCKET}

[Service]
ExecStart=/usr/bin/python3 -I -B {APP}/downloads.py
DynamicUser=yes
CacheDirectory=onevpn-download
CacheDirectoryMode=0700
UMask=0077
NoNewPrivileges=yes
CapabilityBoundingSet=
PrivateTmp=yes
PrivateDevices=yes
ProtectSystem=strict
ProtectHome=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictSUIDSGID=yes
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
LimitCORE=0
MemoryMax=256M
TasksMax=24
TimeoutStopSec=10
""",
            "onevpn-hop.service": f"""{MARKER}
[Unit]
Description=Restore optional OneVPN Hysteria 2 UDP redirects
After=network-online.target nftables.service ufw.service
ConditionPathExists={LIVE}/hop.json
ConditionPathExists=!{DATA}/.transaction/pending.json

[Service]
Type=oneshot
ExecStart=/usr/bin/python3 -EsB {APP}/exposure.py
CapabilityBoundingSet=CAP_NET_ADMIN
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
UMask=0077
""", RENEW: f"""{MARKER}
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


def running_matches(unit, candidate, binaries):
    """Reuse only a running stock unit with the same executable and loaded credential.

    Files under 'current' alone do not tell us what systemd gave the process.
    Unavailable /proc views and custom units take the normal restart path.
    """
    program, document = ("caddy", "web.json") if unit == WEB else ("sing-box", "server.json")
    try:
        if not (candidate / document).is_file() or not (LIVE / document).is_file():
            return False
        info = subprocess.check_output(["systemctl", "show", unit, "-p",
                                        "MainPID,ActiveState,FragmentPath,DropInPaths,NeedDaemonReload"],
                                       text=True, timeout=10)
        fields = dict(line.split("=", 1) for line in info.splitlines() if "=" in line)
        pid = fields.get("MainPID", "")
        if (not pid.isdigit() or pid == "0" or fields.get("ActiveState") != "active" or
                fields.get("NeedDaemonReload") != "no" or fields.get("DropInPaths", "") or
                fields.get("FragmentPath") != str(UNITS / unit) or
                (UNITS / unit).read_text(encoding="utf-8") != service(unit)):
            return False
        proc = Path("/proc", pid)
        loaded = proc / "root/run/credentials" / unit / document
        return ((proc / "exe").samefile(binaries / program) and
                loaded.read_bytes() == (candidate / document).read_bytes() == (LIVE / document).read_bytes())
    except (OSError, ValueError, subprocess.SubprocessError):
        return False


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


def ephemeral():
    try:
        lo, hi = map(int, Path("/proc/sys/net/ipv4/ip_local_port_range").read_text().split())
    except (OSError, ValueError):
        lo, hi = 32768, 60999
    return range(lo, hi + 1)


def port_order():
    # Linux chooses a fresh random boot ID. Preview never writes a seed to disk.
    # Persist actual choices in state.json. Ports are public, never credentials.
    values = list(range(10000, 30000))
    try:
        seed = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    except OSError:
        seed = None
    random.Random(seed or None).shuffle(values)
    return values


def used_nodes(previous, credentials=None):
    if not previous:
        return set()
    used = set(previous["nodes"])
    if "port_history" in previous:
        return used | set(previous["port_history"]).intersection(NODES)
    # Older versions wrote every template port, even for unused protocols.
    # A saved custom number or a surviving identity is evidence of prior use.
    used.update(k for k in NODES if previous["ports"].get(k, PORTS[k]) != PORTS[k])
    cred = credentials or {}
    used.update(set(cred.get("pw", {})).union(cred.get("uuid", {})).intersection(NODES))
    used.update(k for k, field in (("ss", "ss"), ("wg", "wg_client"), ("ovpn", "ovpn")) if field in cred)
    return used


def random_nodes(settings, previous, fixed, credentials=None):
    return set(settings["nodes"]).difference(fixed, used_nodes(previous, credentials))


def random_hop(settings):
    """Pick eight adjacent ports after allocating every ordinary listener."""
    excluded = set(settings["ports"].values()) | reserved_ports() | {p for _, p in proc_ports()}
    if settings.get("naive_port"):
        excluded.add(settings["naive_port"])
    dynamic = ephemeral()
    for start in port_order():
        if start + 7 >= 30000:
            continue
        span = range(start, start + 8)
        if any(n in excluded or n in dynamic for n in span):
            continue
        if all(bindable(net, n) for n in span for net in ("udp", "tcp")):
            return [start, start + 7]
    raise RuntimeError("找不到 8 个连续可用的跳跃端口，请指定 --hy2-hop 范围或使用 --no-hy2-hop。")


def preflight(settings, previous, fixed=(), credentials=None):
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
    reserved = reserved_ports()
    dynamic = ephemeral()
    extras = set()
    fresh = random_nodes(settings, previous, fixed, credentials)
    pending = pending_nodes(settings, previous, fixed)
    if settings.get("hy2_hop"):
        lo, hi = settings["hy2_hop"]
        extras.update(range(lo, hi + 1))
        for port in sorted(extras):
            if (port in reserved or port in dynamic or any(
                    ports[k] == port for k in ["web", *settings["nodes"]] if k not in fresh and k not in pending)
                    or not free("udp", port, allow_own=False)):
                raise RuntimeError(f"跳跃端口 {port} 与当前服务、保留端口或临时端口范围冲突。")
    excluded = set(ports.values()) | {port for _, port in taken} | reserved | extras
    old_naive = (previous or {}).get("naive_port")
    requested = settings.get("naive_port") if "naive" in fixed else None
    if settings.get("naive") and (requested or old_naive):
        excluded.add(requested or old_naive)
    order = port_order()
    candidates = (port for port in order if port not in excluded and port not in dynamic)
    assigned = set()
    for name in ["web", *sorted(settings["nodes"], key=lambda n: (n not in fixed, n in fresh, n in pending))]:
        current = ports[name]
        nets = transports(name)
        if name not in fresh and current not in extras and current != requested and all(
                (net, current) not in assigned and not (net == "tcp" and current == challenge)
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
        print(f"{name} 随机分配 {replacement}/{'、'.join(nets)}。" if name in fresh else
              f"{name} 的 {current}/{'、'.join(nets)} 不可用，已自动改用 {replacement}。", flush=True)
    if settings.get("naive"):
        def available(port):
            return (port not in reserved and port not in extras and port != challenge
                    and all((net, port) not in assigned and free(net, port, allow_own=port == old_naive)
                            for net in ("tcp", "udp")))

        if requested is not None and not available(requested):
            raise RuntimeError(f"指定的 NaiveProxy 端口 {requested} 必须同时可用 TCP 和 UDP，且不能与跳跃范围冲突。")
        port = requested or (old_naive if old_naive and available(old_naive) else None)
        port = port or next((n for n in candidates if available(n)), None)
        if not port:
            raise RuntimeError("找不到同时可用的 NaiveProxy TCP 和 UDP 端口。")
        settings["naive_port"] = port
        print(f"NaiveProxy 使用 {port}/tcp（HTTPS）和 {port}/udp（QUIC）。")
    settings.pop("web_h3", None)  # Drop the legacy web transport on upgrade.
    bindings(settings)
    settings["port_history"] = sorted(used_nodes(previous, credentials).union(settings["nodes"]))


def verify_web(settings, token, documents, *, leaf=None):
    context = ssl.create_default_context()
    host = settings["host"]
    checks = [(filename, body, "OneVPN") for filename, body in documents.items()]
    if "shadowrocket.yaml" in documents:
        checks.append(("clash.yaml", documents["shadowrocket.yaml"], "Shadowrocket"))
    checks.append(("clash.yaml", None, "OneVPN"))
    if "mihomo-naive.yaml" in documents:
        checks.append(("mihomo-naive.yaml", None, "OneVPN"))
    for filename, expected, agent in checks:
        path = f"/s/{token if expected is not None else 'invalid'}/{filename}"
        with socket.create_connection(("127.0.0.1", settings["ports"]["web"]), timeout=5) as tcp:
            with context.wrap_socket(tcp, server_hostname=host) as conn:
                if leaf is not None and conn.getpeercert(binary_form=True) != leaf:
                    raise RuntimeError("当前 HTTPS 服务证书与部署记录不一致。")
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
    if bool(settings.get("naive_port")) != ("mihomo-naive.yaml" in docs):
        raise RuntimeError("NaiveProxy 监听与订阅文件不一致。")
    leaf = None
    if (directory / "web.json").is_file():
        web = json.loads((directory / "web.json").read_text(encoding="utf-8"))
        chain = web["apps"]["tls"]["certificates"]["load_pem"][0]["certificate"]
        _, begin, chain = chain.partition("-----BEGIN CERTIFICATE-----")
        pem, end, _ = chain.partition("-----END CERTIFICATE-----")
        leaf = ssl.PEM_cert_to_DER_cert(begin + pem + end)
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
            verify_web(settings, token, docs, leaf=leaf)
            return
        except (OSError, RuntimeError, http.client.HTTPException):
            if time.monotonic() > deadline:
                raise
            time.sleep(0.5)


def validate(directory, binaries=BIN):
    # Parser errors can include credentials. Keep the raw output private.
    for cmd in ([binaries / "sing-box", "check", "-c", directory / "server.json"],
                [binaries / "caddy", "validate", "--config", directory / "web.json"]):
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
cat > "$src/kernel.py" <<'ONEVPN_KERNEL_END'
"""Optional BBRv3 kernel on BIOS/GRUB virtio guests. Never replace the distro kernel."""
import base64
import email.utils
import gzip
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time

import bbr

GRUB = Path("/boot/grub")
CUSTOM = GRUB / "custom.cfg"
STATE = Path("/var/lib/onevpn/kernel.json")
IMAGES = Path("/boot/onevpn")
MODULES = Path("/lib/modules")
ENTRY = "onevpn-bbr3"
TIMER = "onevpn-boot-check.timer"
WINDOW = 600
KEY_ID = "D38D7D1DA1349567ADED882D86F7D09EE734E623"
KEY_SHA = "ed26eb39330fd296cd037b8229adccea0197b21989ec0a1ad4f4f74f5a41c7a7"
BASE = "https://deb.xanmod.org/"
VERSION = r"\d+\.\d+(?:\.\d+)?-x64v2-xanmod\d+"
DEFAULT = (
    'if [ -z "$boot_once" ]; then\n'
    '  if [ "$default" = "0" ]; then\n'
    '    set default=' + ENTRY + '\n'
    '  fi\n'
    'fi\n'
)
ERRORS = (OSError, RuntimeError, ValueError, subprocess.SubprocessError, EOFError)


def run(*args, timeout=30, **kwargs):
    proc = subprocess.run(args, check=True, timeout=timeout, stdin=subprocess.DEVNULL,
                          env={**os.environ, "LC_ALL": "C"}, stdout=subprocess.PIPE,
                          text=True, **kwargs)
    return proc.stdout.strip()


def checked(ok, reason):
    if not ok:
        raise RuntimeError(reason)


def optional(*args):
    try:
        return run(*args, stderr=subprocess.DEVNULL)
    except ERRORS:
        return ""


def text(path):
    try:
        return Path(path).read_text(encoding="utf-8").strip()
    except OSError:
        return ""


def version():
    # v1 often exports no version. Do not equate an absent field with v1.
    value = text("/sys/module/tcp_bbr/version")
    if not value:
        value = optional("modinfo", "-k", platform.release(), "-F", "version", "tcp_bbr")
    if value:
        return value if value in ("1", "2", "3") else "?"
    try:
        with open("/proc/kallsyms", encoding="ascii", errors="ignore") as symbols:
            if any(" bbr_lt_bw_sampling" in line for line in symbols):
                return "1"
    except OSError:
        pass
    return "?"


def read_state():
    if not STATE.exists():
        return {}
    return json.loads(STATE.read_text(encoding="utf-8"))


def atomic(path, data, mode=0o600):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
        tmp = Path(f.name)
        f.write(data.encode("utf-8"))
        os.fchmod(f.fileno(), mode)
        f.flush()
        os.fsync(f.fileno())
    try:
        tmp.replace(path)
        fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    finally:
        tmp.unlink(missing_ok=True)


def save(state):
    atomic(STATE, json.dumps(state, indent=2) + "\n")


def boot_id():
    value = text("/proc/sys/kernel/random/boot_id")
    checked(value, "无法读取启动标识")
    return value


def status():
    current = bbr.current()
    extra = ""
    if current == "bbr":
        label = version()
        extra = "（版本未确认）" if label == "?" else f"（BBRv{label}）"
    print(f"系统默认 TCP 拥塞控制  {current}{extra}")
    state = read_state()
    if state:
        phase = {"trial": "待确认", "active": "已设为长期默认", "rollback": "已恢复系统默认启动项"}
        print("OneVPN 内核  " + state["version"] + "  " + phase[state["phase"]])
        if state["phase"] == "trial":
            print("重启并从外网重新登录后，10 分钟内运行 sudo onevpn kernel confirm。")
        if state["phase"] == "active":
            if (platform.release() != state["version"] or CUSTOM.is_symlink()
                    or text(CUSTOM) != (state["menu"] + DEFAULT).strip()):
                print("当前内核或长期启动项与已验证的记录不符，请核对 GRUB。")
            print("独立内核不随系统软件包升级，请定期检查上游安全更新。")


def entry(grub, old, new):
    """Copy only the existing default entry, retaining its root, console and device discovery."""
    checked(re.fullmatch(VERSION, new), "不支持的目标内核版本")
    first = re.search(r"^menuentry [^\n]*\{\n(.*?)^\}", grub, re.S | re.M)
    checked(first and 'set default="0"' in grub and 'set boot_once=true' in grub
            and "save_env next_entry" in grub and re.search(r"source [^\n]*/custom\.cfg", grub),
            "需要标准 GRUB 默认项、单次启动和 custom.cfg 支持")
    body = first[1]
    kernel = "/boot/vmlinuz-" + old
    initrd = "/boot/initrd.img-" + old
    checked(re.search(r"^\s*linux\s+" + re.escape(kernel) + r"\s+root=", body, re.M)
            and re.search(r"^\s*initrd\s+" + re.escape(initrd) + r"\s*$", body, re.M)
            and body.count(kernel) == body.count(initrd) == 1, "当前内核与默认启动项不匹配或引导布局特殊")
    body = re.sub(r"^[ \t]*echo[ \t].*\n", "", body, flags=re.M)
    body = body.replace(kernel, f"/boot/onevpn/{new}/vmlinuz").replace(initrd, f"/boot/onevpn/{new}/initrd.img")
    body = re.sub(r"^([ \t]*linux\s+[^\n]+)", r"\1 panic=20", body, flags=re.M)
    return (f"# OneVPN managed file\nmenuentry 'OneVPN BBRv3 {new}' --id {ENTRY} {{\n"
            + body + "}\n")


def grub_env():
    return dict(line.split("=", 1) for line in run("grub-editenv", "-", "list").splitlines() if "=" in line)


def distro():
    items = dict(x.split("=", 1) for x in text("/etc/os-release").splitlines() if "=" in x)
    system = items.get("ID", "").strip('"')
    code = items.get("VERSION_CODENAME", "").strip('"')
    supported = {"debian": ("bookworm", "trixie"), "ubuntu": ("noble", "resolute")}
    checked(code in supported.get(system, ()), "此发行版暂不支持自动换核")
    return code


def preflight():
    checked(sys.platform == "linux" and platform.machine() == "x86_64", "自动换核仅支持 AMD64")
    code = distro()
    checked(optional("systemd-detect-virt") in ("kvm", "qemu"), "仅在可自行引导的 KVM/QEMU 服务器上提供换核")
    checked(not Path("/sys/firmware/efi").exists(), "UEFI 或安全启动环境保留原内核")
    checked(not Path("/run/reboot-required").exists(), "系统已有待重启的更新")
    checked(not any(Path("/var/lib/dkms").glob("*/[0-9]*")), "检测到 DKMS 模块")
    checked(text("/proc/sys/kernel/modules_disabled") == "0", "系统禁止加载模块")
    tools = ("grub-probe grub-script-check grub-editenv grub-reboot gpgv curl dpkg-deb "
             "mkinitramfs lsinitramfs modinfo depmod systemctl findmnt ip").split()
    missing = [cmd for cmd in tools if not shutil.which(cmd)]
    checked(not missing, "缺少工具 " + " ".join(missing))
    flags = re.findall(r"^flags\s*:\s*(.*)$", text("/proc/cpuinfo"), re.M)
    required = set("cx16 lahf_lm popcnt pni ssse3 sse4_1 sse4_2".split())
    checked(flags and all(required <= set(f.split()) for f in flags), "CPU 未提供完整 x86-64-v2 指令集")
    checked(re.fullmatch(r"/dev/vd[a-z]\d*\s+ext4", run("findmnt", "-n", "-o", "SOURCE,FSTYPE", "/"))
            and not os.path.ismount("/boot") and not run("grub-probe", "-t", "abstraction", str(GRUB)),
            "需要 virtio 根盘、普通 ext4 分区且 /boot 位于根分区")
    for folder in ("/boot", "/var/tmp", "/lib/modules"):
        checked(shutil.disk_usage(folder).free >= 3 * 1024**3, f"{folder} 需要 3 GiB 可用空间")
    checked(not IMAGES.is_symlink() and not CUSTOM.exists() and not CUSTOM.is_symlink(),
            "已有自定义启动配置，保留原设置")
    checked((GRUB / "grubenv").is_file() and not (GRUB / "grubenv").is_symlink()
            and (GRUB / "grubenv").stat().st_size == 1024, "无法确认 GRUB 环境块")
    env = grub_env()
    checked(not any(env.get(k) for k in ("next_entry", "prev_saved_entry", "env_block", "initrdfail")),
            "已有待处理的 GRUB 任务")
    route = run("ip", "-4", "route", "show", "default")
    nic = re.search(r"\bdev ([a-zA-Z0-9_.-]+)", route)
    checked(nic and (Path("/sys/class/net") / nic[1] / "device/driver").resolve().name == "virtio_net",
            "未检测到使用 virtio_net 的默认 IPv4 路由")
    checked(optional("systemctl", "is-failed", "networking.service") != "failed" and
            not (text("/proc/sys/net/ipv6/conf/all/disable_ipv6") == "1" and
                 re.search(r"^iface\s+\S+\s+inet6\s+(static|auto|dhcp)", text("/etc/network/interfaces"), re.M)),
            "存在网络配置冲突，请先核对 IPv6 和网卡启动配置")
    checked(ssh_ready(), "未检测到正常的 SSH 服务")
    for unit in ("onevpn-core.service", "onevpn-web.service", "onevpn-renew.timer"):
        checked(optional("systemctl", "is-enabled", unit) == "enabled" and
                optional("systemctl", "is-active", unit) == "active", unit + " 需要运行并启用自启动")
    checked(bbr.current() in ("cubic", "bbr"), "保留管理员配置的 TCP 算法")
    old = platform.release()
    checked((Path("/boot") / ("vmlinuz-" + old)).is_file() and
            (Path("/boot") / ("initrd.img-" + old)).is_file(), "原内核或 initrd 不完整")
    grub = text(GRUB / "grub.cfg")
    entry(grub, old, "0.0.0-x64v2-xanmod1")
    run("grub-script-check", str(GRUB / "grub.cfg"))
    return code, grub


def ssh_ready():
    return any(optional("systemctl", "is-active", unit) == "active"
               for unit in ("ssh.service", "sshd.service", "ssh.socket"))


def sha(path):
    h = hashlib.sha256()
    with path.open("rb") as f:
        for part in iter(lambda: f.read(1024*1024), b""):
            h.update(part)
    return h.hexdigest()


def fetch(url, path, limit):
    run("curl", "-q", "-fsSL", "--proto", "=https", "--proto-redir", "=https",
        "--retry", "2", "--max-filesize", str(limit), "--connect-timeout", "12",
        "--max-time", "300", url, "-o", str(path), timeout=930)
    checked(path.stat().st_size <= limit, "内核下载文件超出大小限制")


def packages(index, code, archive):
    checked(f"Codename: {code}" in index.splitlines(), "软件源发行版不符")
    stamp = re.search(r"^Date: (.+)$", index, re.M)
    checked(stamp and -86400 < time.time()-email.utils.parsedate_to_datetime(stamp[1]).timestamp() < 45*86400,
            "仓库时间不正确或元数据已过期")
    match = re.search(r"^ ([0-9a-f]{64}) (\d+) main/binary-amd64/Packages\.gz$", index, re.M)
    checked(match and archive.stat().st_size == int(match[2]) and sha(archive) == match[1],
            "内核索引摘要不符")
    with gzip.open(archive) as f:
        raw = f.read(16*1024*1024)
        checked(not f.read(1), "内核索引解压后过大")
    data = {}
    for block in raw.decode().split("\n\n"):
        fields = dict(x.split(": ", 1) for x in block.splitlines() if not x.startswith(" ") and ": " in x)
        if fields.get("Architecture") == "amd64":
            data[fields.get("Package")] = fields
    for meta in ("linux-xanmod-x64v2", "linux-xanmod-lts-x64v2"):
        deps = data.get(meta, {}).get("Depends", "")
        found = re.search(r"(?:^|, )linux-image-(" + VERSION + r")(?=,|$| \()", deps)
        if found and "linux-image-" + found[1] in data:
            return found[1], data["linux-image-" + found[1]]
    raise RuntimeError("官方源未提供可用的稳定版内核")


def download(root, code):
    # Authenticate before parsing the signed contents. Never add a global APT trust key.
    asc, key = root / "archive.asc", root / "archive.gpg"
    signed, index = root / "InRelease", root / "Packages.gz"
    fetch("https://dl.xanmod.org/archive.key", asc, 65536)
    checked(sha(asc) == KEY_SHA, "XanMod 仓库公钥已变化，请等待 OneVPN 更新")
    armor = asc.read_text(encoding="ascii").split("\n\n", 1)[1].split("\n=", 1)[0]
    key.write_bytes(base64.b64decode(armor))
    fetch(BASE + f"dists/{code}/InRelease", signed, 1024*1024)
    plain = root / "Release"
    result = run("gpgv", "--keyring", str(key), "--status-fd", "1", "--output", str(plain), str(signed))
    checked("[GNUPG:] VALIDSIG " + KEY_ID + " " in result, "无法确认内核仓库签名")
    fetch(BASE + f"dists/{code}/main/binary-amd64/Packages.gz", index, 4*1024*1024)
    ver, record = packages(plain.read_text(), code, index)
    filename = record.get("Filename", "")
    checked(re.fullmatch(r"pool/[a-zA-Z0-9_./+~-]+\.deb", filename) and ".." not in filename, "内核包路径有误")
    deb = root / "linux.deb"
    print("已验证仓库签名，下载内核 " + ver, flush=True)
    fetch(BASE + filename, deb, 384*1024*1024)
    checked(str(deb.stat().st_size) == record.get("Size") and sha(deb) == record.get("SHA256"),
            "内核包大小或 SHA-256 不符")
    checked(run("dpkg-deb", "-f", str(deb), "Package") == "linux-image-" + ver, "内核包名不符")
    return ver, deb


def image_hashes(image):
    return {name: sha(image / name) for name in ("vmlinuz", "config", "initrd.img", "System.map")}


def prepare(root, ver, deb):
    """Stage the package outside dpkg's boot hooks, retaining the distribution's entire boot path."""
    checked(re.fullmatch(VERSION, ver), "内核版本无效")
    modules, image = MODULES / ver, IMAGES / ver
    config = Path("/boot") / ("config-" + ver)
    # A previous rollback retains the exact signed image and its generated initrd.
    record = image / ".onevpn.json"
    if record.is_file() and not image.is_symlink() and not modules.is_symlink():
        saved = json.loads(text(record))
        checked(saved.get("package") == sha(deb) and saved.get("files") == image_hashes(image)
                and run("modinfo", "-k", ver, "-F", "version", "tcp_bbr") == "3",
                "试用镜像已变化，停止以免覆盖")
        return image
    for path in (modules, image, config):
        checked(not path.exists() and not path.is_symlink(), f"已存在 {path}，停止以免覆盖")
    extracted = root / "unpack"
    run("dpkg-deb", "-x", str(deb), str(extracted), timeout=480)
    files = extracted / "boot"
    options = set(text(files / ("config-" + ver)).splitlines())
    for feature in ("BLK_DEV_INITRD", "EXT4_FS", "VIRTIO_BLK", "VIRTIO_PCI", "EFI_PARTITION",
                    "TCP_CONG_BBR", "DEFAULT_BBR"):
        checked("CONFIG_" + feature + "=y" in options, "新内核缺少内建支持 " + feature)
    source = extracted / "lib/modules" / ver
    if not source.is_dir():
        source = extracted / "usr/lib/modules" / ver
    checked(b"tcp_bbr.version=3" in (source / "modules.builtin.modinfo").read_bytes().split(b"\0"),
            "无法确认新内核包含 BBRv3")
    IMAGES.mkdir(mode=0o700, exist_ok=True)
    image.mkdir(mode=0o700)
    copied = False
    try:
        for prefix, dest in (("vmlinuz", "vmlinuz"), ("config", "config"), ("System.map", "System.map")):
            original = files / (prefix + "-" + ver)
            shutil.copyfile(original, image / dest)
            checked(sha(original) == sha(image / dest), "内核复制校验失败")
        modules.mkdir(mode=0o755)
        copied = True
        shutil.copytree(source, modules, symlinks=True, dirs_exist_ok=True)
        run("depmod", "-a", ver, timeout=240)
        checked(run("modinfo", "-k", ver, "-F", "version", "tcp_bbr") == "3", "模块版本校验失败")
        config.symlink_to(image / "config")
        try:
            initrd = image / "initrd.img"
            run("mkinitramfs", "-o", str(initrd), ver, timeout=600)
        finally:
            if config.is_symlink() and config.readlink() == image / "config":
                config.unlink()
        listing = run("lsinitramfs", str(initrd), timeout=180)
        checked("init" in listing.splitlines(), "initrd 缺少 init")
        checked("CONFIG_VIRTIO_NET=y" in options or re.search(r"/virtio_net\.ko(\.\w+)?$", listing, re.M),
                "initrd 缺少 virtio_net，取消试启动")
        atomic(record, json.dumps({"package": sha(deb), "files": image_hashes(image)}))
    except BaseException:
        if copied:
            shutil.rmtree(modules)
        shutil.rmtree(image)
        raise
    return image


def unit_files():
    return {"onevpn-boot-check.service": """# OneVPN managed file
[Unit]
Description=Verify the first OneVPN kernel boot or restore the original default
After=local-fs.target

[Service]
Type=oneshot
ExecStart=/usr/bin/python3 -EsB /opt/onevpn/kernel.py guard
TimeoutStartSec=100
UMask=0077
""", TIMER: """# OneVPN managed file
[Unit]
Description=Guard the first OneVPN kernel boot

[Timer]
OnBootSec=45s
OnUnitInactiveSec=25s
AccuracySec=2s

[Install]
WantedBy=timers.target
"""}


def managed(state):
    checked(not CUSTOM.is_symlink() and CUSTOM.is_file(), "未找到受管的 GRUB 配置")
    contents = CUSTOM.read_text()
    checked(contents in (state["menu"], state["menu"] + DEFAULT),
            "GRUB 自定义配置已被修改，停止自动操作")
    return contents


def verify_menu(contents):
    with tempfile.TemporaryDirectory(dir=GRUB) as folder:
        test = Path(folder) / "menu.cfg"
        test.write_text(contents)
        run("grub-script-check", str(test))


def write_menu(contents):
    verify_menu(contents)
    atomic(CUSTOM, contents)


def arm(ver, grub):
    checked(not CUSTOM.exists() and not CUSTOM.is_symlink() and grub == text(GRUB / "grub.cfg"),
            "引导配置已变化，取消启动")
    checked(not grub_env().get("next_entry"), "已有单次启动项")
    menu = entry(grub, platform.release(), ver)
    verify_menu(menu + DEFAULT)
    pending = dict(phase="trial", version=ver, original=platform.release(), boot=boot_id(),
                   uid=os.environ.get("SUDO_UID", str(os.getuid())), menu=menu)
    run("systemctl", "enable", TIMER)
    try:
        checked(run("systemctl", "is-enabled", TIMER) == "enabled", "启动保护定时器未启用")
        save(pending)
        write_menu(menu)
        run("grub-reboot", ENTRY)
        checked(grub_env().get("next_entry") == ENTRY, "GRUB 无法写入单次启动项")
        os.sync()
    except BaseException:
        rollback(pending)
        raise


def rollback(state, reboot=False):
    # Restore the distribution default BEFORE any restart. Never retry a reboot in a loop.
    if CUSTOM.exists() or CUSTOM.is_symlink():
        managed(state)
        CUSTOM.unlink()
    if grub_env().get("next_entry") == ENTRY:
        run("grub-editenv", "-", "unset", "next_entry")
    save(dict(state, phase="rollback"))
    os.sync()
    optional("systemctl", "disable", "--now", TIMER)
    print("已恢复原系统默认启动项，保留原内核和试用镜像。", flush=True)
    if reboot:
        run("systemctl", "--no-block", "reboot")


def healthy(state):
    checked(platform.release() == state["version"] and version() == "3" and bbr.current() == "bbr",
            "运行内核、BBRv3 或默认算法不符合预期")
    with socket.socket() as probe:
        algo = probe.getsockopt(socket.IPPROTO_TCP, socket.TCP_CONGESTION, 32)
        checked(algo.rstrip(b"\0") == b"bbr", "新 TCP 连接未使用 BBR")
    checked(ssh_ready() and run("ip", "-4", "route", "show", "default"), "SSH 或默认路由未恢复")
    checked(optional("systemctl", "is-failed", "networking.service") != "failed", "网络服务启动失败")
    checked(not grub_env().get("next_entry"), "GRUB 没有清除单次启动项")
    import onevpn
    import services as svc
    settings, cred = onevpn.read_state()
    checked(settings and all(svc.active(unit) for unit in (svc.WEB, svc.CORE, svc.TIMER)), "OneVPN 未就绪")
    onevpn.check_egress(settings.get("egress", "dual"))
    svc.health(settings, cred["token"])


def confirm(state):
    checked(state.get("phase") == "trial" and state["boot"] != boot_id(), "需要先启动待验证的内核")
    healthy(state)
    managed(state)
    write_menu(state["menu"] + DEFAULT)
    try:
        save(dict(state, phase="active"))
    except BaseException:
        write_menu(state["menu"])
        raise
    os.sync()
    optional("systemctl", "disable", "--now", TIMER)
    print("BBRv3 已通过验证并设为长期默认。原系统内核仍可从 GRUB 选择。")


def remote_login(uid):
    for line in optional("loginctl", "list-sessions", "--no-legend", "--no-pager").splitlines():
        parts = line.split()
        if len(parts) < 2 or parts[1] != uid or not re.fullmatch(r"[0-9a-zA-Z_-]+", parts[0]):
            continue
        info = optional("loginctl", "show-session", parts[0], "-p", "Remote", "-p", "Service",
                        "-p", "Active").splitlines()
        if {"Remote=yes", "Service=sshd", "Active=yes"} <= set(info):
            return True
    return False


def guard():
    state = read_state()
    if state.get("phase") != "trial" or boot_id() == state["boot"]:
        return
    if platform.release() != state["version"]:
        rollback(state)
        return
    if float(text("/proc/uptime").split()[0]) >= WINDOW:
        print("未在时限内验证远程访问和 OneVPN，恢复原内核。", flush=True)
        rollback(state, reboot=True)
    elif remote_login(state["uid"]):
        confirm(state)


def check_uninstall():
    checked(read_state().get("phase") != "trial", "有待确认的内核，请先执行 onevpn kernel confirm 或 rollback")
    if read_state().get("phase") == "active":
        print("将保留正在使用的内核和 GRUB 设置。如需恢复原启动项，请在卸载前执行 onevpn kernel rollback。")


def prompt(question):
    return input(question + " [y/N] ").strip().lower() in ("y", "yes", "是")


def install(menu):
    checked(sys.stdin.isatty(), "更换内核需交互确认。可通过 sudo onevpn kernel install 主动安装。")
    code, grub = preflight()
    print("\n当前内核未确认支持 BBRv3。安装 XanMod 后需重启整台服务器。")
    if menu:
        print("  1  BBRv3（进阶）另装内核，验证后设为长期默认")
        print("  2  保留当前内核（推荐，默认），无需重启")
        while True:
            answer = input("输入 1 或 2，回车选择 2 > ").strip() or "2"
            if answer == "2":
                print("已保留系统内核及当前 TCP 设置。")
                return
            if answer == "1":
                break
    print("原内核会保留。重启会中断 SSH 和 VPN，早期启动失败可能需要服务商控制台恢复。")
    print("首次重启后请在 10 分钟内用原管理员账号重新 SSH 登录并执行 sudo onevpn kernel confirm。")
    print("验证通过会长期使用新内核。超时将尝试回退并重启。独立内核不随系统软件包自动升级。")
    if not prompt("确认能使用服务商控制台，安装第三方内核并设置下次启动？"):
        print("保留当前内核。")
        return
    with tempfile.TemporaryDirectory(prefix="onevpn-", dir="/var/tmp") as folder:
        root = Path(folder)
        ver, deb = download(root, code)
        prepare(root, ver, deb)
        # Do not overwrite a pending change made during the download or initrd build.
        checked((code, grub) == preflight(), "系统配置已变化，请重新预检")
        arm(ver, grub)
    print("准备完成。重启后 10 分钟内登录，执行 sudo onevpn kernel confirm。")
    if prompt("现在重启整台服务器？"):
        run("systemctl", "--no-block", "reboot")
    else:
        print("请在维护时间手动重启。取消待启动任务可运行 sudo onevpn kernel rollback。")


def command(operation, installed):
    if operation == "status":
        status()
    elif operation == "plan":
        status()
        if version() == "3":
            print("当前内核已提供 BBRv3，无需更换。")
        else:
            print(f"{preflight()[0]} 通过本机预检，安装时还会验证仓库、内核和驱动。")
    elif operation == "rollback":
        state = read_state()
        checked(state.get("phase") in ("active", "trial"), "没有受管的启动项")
        rollback(state)
        print("当前内核不变，正常重启后恢复系统内核。")
    elif operation == "confirm":
        state = read_state()
        if state.get("phase") == "active":
            managed(state)
            status()
        else:
            confirm(state)
    elif operation == "install":
        checked(installed, "请先安装并自检 OneVPN")
        if version() == "3":
            bbr.enable()
            status()
        else:
            checked(read_state().get("phase") not in ("active", "trial"), "已有受管启动项，请先查看 kernel status")
            install(False)


def offer(policy, fresh):
    try:
        status()
        if policy == "system" or not (fresh or policy == "v3") or version() == "3":
            return
        if policy == "auto" and bbr.current() == "bbr" and version() == "?":
            print("无法确认已启用的 BBR 版本，保留原内核。可用 sudo onevpn kernel plan 单独预检。")
            return
        if read_state().get("phase") in ("active", "trial"):
            return
        install(policy == "auto")
    except ERRORS as exc:
        print(f"OneVPN 已安装。BBRv3 内核操作未完成，请查看 sudo onevpn kernel status。{exc}", file=sys.stderr)


if __name__ == "__main__" and sys.argv[1:] == ["guard"]:
    import fcntl
    with (STATE.parent / "lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        guard()
ONEVPN_KERNEL_END
cat > "$src/deployment.py" <<'ONEVPN_DEPLOYMENT_END'
"""Durable undo log. A frozen copy runs under systemd, independent of the installed modules."""
import contextlib
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import ssl
import subprocess
import sys
import tempfile
import time

DATA = Path("/var/lib/onevpn")
LIVE = DATA / "current"
TX = DATA / ".transaction"
JOURNAL = TX / "pending.json"
GUARD = Path("/etc/systemd/system/onevpn-recover.service")
UNITS = ("onevpn-web.service", "onevpn-core.service", "onevpn-renew.timer")
EXPIRED = 75
TLS_REPAIRED = "tls-repaired"
WATCH = f"""# OneVPN managed file
[Unit]
Description=Recover interrupted OneVPN deployment
After=local-fs.target network-online.target
ConditionPathExists={JOURNAL}

[Service]
Type=simple
ExecStart=/usr/bin/python3 -EsB {TX}/deployment.py
UMask=0077

[Install]
WantedBy=multi-user.target
"""


def ctl(*args):
    subprocess.run(["systemctl", *args], check=True, timeout=100)


def sync(path):
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def atomic(path, text, mode=0o600, exclusive=False):
    fd, name = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as f:
            f.write(text)
            f.flush()
            os.fchmod(fd, mode)
            os.fsync(fd)
        if exclusive:
            # An administrator can create the path after our ownership check.
            os.link(name, path)
            os.unlink(name)
        else:
            os.replace(name, path)
        sync(path.parent)
    finally:
        Path(name).unlink(missing_ok=True)


def fingerprint(path):
    if path.is_symlink():
        raise RuntimeError(f"拒绝覆盖软链接 {path}")
    if not path.exists():
        return None
    h = hashlib.sha256()
    with path.open("rb") as f:
        for block in iter(lambda: f.read(1024*1024), b""):
            h.update(block)
    return [h.hexdigest(), path.stat().st_mode & 0o7777]


def snapshot(directory):
    """Each set contains only regular files. Never follow links during recovery."""
    if directory.is_symlink() or not directory.is_dir():
        raise RuntimeError("恢复目录缺失或被替换。")
    result = {}
    for path in directory.iterdir():
        if path.is_symlink() or not path.is_file():
            raise RuntimeError("恢复目录包含非普通文件。")
        result[path.name] = fingerprint(path)
    return result


def switch_to(candidate):
    if candidate is None:
        LIVE.unlink(missing_ok=True)
    else:
        link = DATA / (".link-" + secrets.token_hex(6))
        link.symlink_to(candidate.name, target_is_directory=True)
        link.replace(LIVE)
    sync(DATA)


def current():
    if not LIVE.is_symlink() and not LIVE.exists():
        return None
    path = LIVE.resolve(strict=True)
    if not LIVE.is_symlink() or path.parent != DATA or not path.name.startswith("set-"):
        raise RuntimeError("配置目录不属于 OneVPN，已停止切换。")
    return path.name


def guard_owned():
    if GUARD.is_symlink() or (GUARD.exists() and GUARD.read_text() != WATCH):
        raise RuntimeError(f"不会覆盖其他配置 {GUARD}")
    return GUARD.exists()


def clear():
    """Only called under the installer lock and without a pending record."""
    if JOURNAL.exists():
        raise RuntimeError("升级仍在恢复中。")
    if guard_owned():
        ctl("disable", GUARD.name)
        GUARD.unlink()
        ctl("daemon-reload")
    if TX.exists():
        if (TX / "dirs").exists():
            for name in (TX / "dirs").read_text().splitlines():
                path = Path(name)
                if path.name.startswith(".onevpn-swap-") and path.exists():
                    shutil.rmtree(path)
        shutil.rmtree(TX)


def gc():
    """The latest successful configuration is the only rollback source."""
    active = current()
    for d in DATA.glob("set-*"):
        if d.name != active and re.fullmatch(r"set-[0-9a-z_]{8}", d.name) and d.is_dir() and not d.is_symlink():
            shutil.rmtree(d)


def close():
    # Durable commit point. Never resurrect an older identity after this unlink.
    JOURNAL.unlink()
    sync(TX)
    try:
        gc()
        clear()
    except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
        print(f"事务已结束，清理将在下次运行时重试。{exc}", file=sys.stderr)


def arm(log):
    for name in ("deployment.py", "performance.py", "exposure.py"):
        atomic(TX / name, Path(__file__).with_name(name).read_text(encoding="utf-8"))
    sync(DATA)
    atomic(GUARD, WATCH, 0o644)
    ctl("daemon-reload")
    ctl("enable", GUARD.name)
    atomic(JOURNAL, json.dumps(log))
    # The helper blocks on the same flock and cannot race this transaction.
    ctl("restart", GUARD.name)
    ctl("is-active", "--quiet", GUARD.name)


@contextlib.contextmanager
def challenge(rules):
    """Cover ACME and candidate preparation without restarting the old services."""
    if not rules:
        yield
        return
    import exposure
    guard_owned()
    TX.mkdir(mode=0o700)
    try:
        arm({"challenge": rules})
        exposure.allow_diff({}, rules)
        yield
    finally:
        # prepare() promotes the same journal atomically. A successful commit
        # already removed it, and a failed full rollback retains its evidence.
        if JOURNAL.exists() and "challenge" in json.loads(JOURNAL.read_text()):
            recover()
        elif not JOURNAL.exists() and TX.exists():
            clear()


def prepare(candidate, files, udp, *, web_only=False):
    guard_owned()
    early = JOURNAL.exists()
    if early:
        challenge_rules = json.loads(JOURNAL.read_text())["challenge"]
    else:
        TX.mkdir(mode=0o700)
    log = dict(old=current(), new=candidate.name, files=[], udp=udp, udp_id=secrets.token_hex(16) if udp else None,
               installed=Path("/opt/onevpn/onevpn.py").is_file())
    if log["old"]:
        log["baseline"] = snapshot(DATA / log["old"])
    if web_only:
        if not log["old"] or files or udp or fingerprint(candidate / "server.json") != log["baseline"].get("server.json"):
            raise RuntimeError("代理核心配置已变，不能只更新订阅。")
        log["web_only"] = True
    scratch = {}
    for target, source, mode in files:
        before = fingerprint(target)
        if target.parent not in scratch:
            d = target.parent / (".onevpn-swap-" + secrets.token_hex(10))
            scratch[target.parent] = d
            atomic(TX / "dirs", "\n".join(map(str, scratch.values())))
            d.mkdir(mode=0o700)
            sync(target.parent)
        d = scratch[target.parent]
        new, backup = d / target.name, d / (target.name + ".original")
        if isinstance(source, Path):
            os.link(source, new)
            sync(new)
        else:
            atomic(new, source, mode)
        after = fingerprint(new)
        if before == after:
            continue
        if before:
            os.link(target, backup)
        sync(d)
        log["files"].append(dict(target=str(target), staged=str(new), before=before, after=after))
    import exposure
    target_network = exposure.load(candidate)
    network = [exposure.current_network(LIVE, target_network), target_network]
    if early:
        lines = exposure.ufw_state()
        for key, tag in challenge_rules.items():
            if network[1].get("ufw", {}).get(key) != tag or not exposure.owned(lines, key, tag):
                raise RuntimeError("证书验证规则与部署目标不一致。")
            network[0].get("ufw", {}).pop(key, None)
    if web_only and network[0] != network[1]:
        raise RuntimeError("防火墙状态变化，不能只更新订阅。")
    if any(network) and not web_only:
        log["network"] = network
    sync(candidate)
    if early:
        sync(DATA)
        atomic(JOURNAL, json.dumps(log))
    else:
        arm(log)
    return log


def publish(log):
    for item in log["files"]:
        target, stage = Path(item["target"]), Path(item["staged"])
        if fingerprint(target) != item["before"]:
            raise RuntimeError(f"部署期间文件被修改 {target}")
        stage.replace(target)
        sync(target.parent)
    if log["files"]:
        ctl("daemon-reload")


def restored_check():
    """Child interpreter. Only an expired TLS chain gets a dedicated exit code."""
    sys.path.insert(0, "/opt/onevpn")
    import onevpn
    import services
    cfg, cred = onevpn.read_state()
    services.validate(LIVE)
    try:
        services.health(cfg, cred["token"])
    except ssl.SSLCertVerificationError as exc:
        if exc.verify_code == 10:  # X509_V_ERR_CERT_HAS_EXPIRED
            return EXPIRED
        raise
    if cred.get("devices"):
        onevpn.verify_devices(cfg, cred)
    if hasattr(services, "DOWNLOAD_SOCKET"):
        ctl("is-active", "--quiet", services.DOWNLOAD_SOCKET)
    return 0


def verify_chain(host, pem, expired=False):
    """Verify issuer, server purpose and identity offline. Live TLS always checks time."""
    import ipaddress
    try:
        ipaddress.ip_address(host)
    except ValueError:
        identity = "-verify_hostname"
    else:
        identity = "-verify_ip"
    with tempfile.TemporaryDirectory(dir=DATA) as folder:
        path = Path(folder) / "chain.pem"
        path.write_text(pem, encoding="ascii")
        args = ["openssl", "verify", "-purpose", "sslserver", identity, host, "-untrusted", str(path)]
        if expired:
            # Only classify a *leaf* expiry, never a bad name, issuer, or not-yet-valid leaf.
            end = subprocess.run(["openssl", "x509", "-in", str(path), "-noout", "-enddate"],
                                 capture_output=True, check=True, text=True, timeout=10)
            until = ssl.cert_time_to_seconds(end.stdout.strip().split("=", 1)[1])
            if until > time.time():
                raise RuntimeError("旧证书未确认过期，保留恢复记录。")
            args.extend(["-attime", str(until - 1)])
        result = subprocess.run([*args, str(path)], capture_output=True, timeout=10)
        if result.returncode:
            raise RuntimeError("TLS 证书未通过主机名、有效期或信任链校验，请检查证书完整链和服务器时间。")


def stage_certificate(candidate):
    """Use the *restored* renderer, credentials and issuer. Never reinstall under this lock."""
    sys.path.insert(0, "/opt/onevpn")
    import onevpn
    import profiles
    import services
    import certs
    import exposure
    cfg, cred = onevpn.read_state()
    pem = onevpn.live_pem()
    verify_chain(cfg["host"], pem["certificate"], expired=True)
    exposure.verify()
    original = profiles.render(cfg, cred, pem["certificate"], pem["key"])
    other = {"state.json", "ufw.json", "hop.json"}
    if any(p.name not in other and p.name not in original for p in LIVE.iterdir()):
        raise RuntimeError("旧配置目录有未知文件，已停止恢复。")
    for name, text in original.items():
        if (LIVE / name).read_bytes() != text.encode("utf-8"):
            raise RuntimeError("恢复的配置与原身份不符，已停止自动修复。")
    cert, key = certs.obtain(cfg, services.BIN / "lego", DATA / "acme")
    verify_chain(cfg["host"], cert)
    updated = profiles.render(cfg, cred, cert, key)
    if updated.keys() != original.keys() or any(
            updated[n] != original[n] for n in original if n not in ("web.json", "server.json")):
        raise RuntimeError("证书修复会改变订阅，保留恢复记录。")
    for name in other:
        if (LIVE / name).exists():
            updated[name] = (LIVE / name).read_text(encoding="utf-8")
    for name, text in updated.items():
        atomic(candidate / name, text)
    services.validate(candidate)
    sync(candidate)


def helper(*args, timeout):
    # The guard may run from .transaction, the upgrade from /tmp. Import the old modules
    # only after restoring them. A stale process must never reuse its own module cache.
    return subprocess.run(["/usr/bin/python3", "-IB", str(TX / "verify.py"), *args],
                          timeout=timeout)


def old_health():
    result = helper("--restored-check", timeout=150)
    if result.returncode == EXPIRED:
        return False
    result.check_returncode()
    for unit in UNITS:
        ctl("is-active", "--quiet", unit)
    return True


def repair_certificate(log):
    old = DATA / log["old"]
    before = snapshot(old)
    if before != log.get("baseline", before) or current() != log["old"]:
        raise RuntimeError("旧配置已被修改，不能自动修复证书。")
    candidate = Path(tempfile.mkdtemp(prefix="set-", dir=DATA))
    try:
        helper("--stage-certificate", str(candidate), timeout=330).check_returncode()
        if snapshot(old) != before or current() != log["old"]:
            raise RuntimeError("证书修复期间检测到外部修改。")
        sync(DATA)
        log.update(baseline=before, repair=candidate.name, repaired_files=snapshot(candidate))
        atomic(JOURNAL, json.dumps(log))
    except BaseException:
        if current() == log["old"] and not (JOURNAL.exists() and
                json.loads(JOURNAL.read_text()).get("repair") == candidate.name):
            shutil.rmtree(candidate, ignore_errors=True)
        raise
    switch_to(candidate)
    ctl("restart", *UNITS)
    if not old_health():
        raise RuntimeError("替换后的证书仍然过期。")


def rollback(repair_tls=False):
    log = json.loads(JOURNAL.read_text())
    if "challenge" in log:
        import exposure
        exposure.allow_diff(log["challenge"], {})
        close()
        print("已撤销本次证书验证的临时放行。", file=sys.stderr)
        return
    active = current()
    if active not in (log["new"], log["old"]) and not (log.get("repair") and active == log["repair"]):
        raise RuntimeError("current 在部署期间被外部修改。")
    if "baseline" in log and snapshot(DATA / log["old"]) != log["baseline"]:
        raise RuntimeError("旧配置被外部修改，保留恢复记录。")
    repaired = bool(log.get("repair") and active == log["repair"])
    if repaired and snapshot(DATA / active) != log["repaired_files"]:
        raise RuntimeError("证书修复目录已被修改，保留恢复记录。")
    restart = log["old"] and log["installed"]
    if restart:
        # Publishing the original files below may even replace this interpreter's
        # source with an older deployment.py that does not understand helper mode.
        atomic(TX / "verify.py", Path(__file__).read_text(encoding="utf-8"))
    if not restart and current() == log["new"]:
        ctl("disable", "--now", *UNITS)
    for item in reversed(log["files"]):
        target = Path(item["target"])
        now = fingerprint(target)
        if now == item["before"]:
            continue
        if now != item["after"]:
            raise RuntimeError(f"检测到外部修改，保留文件 {target}")
        if item["before"]:
            backup = Path(item["staged"] + ".original")
            if fingerprint(backup) != item["before"]:
                raise RuntimeError(f"备份不完整 {target}")
            backup.replace(target)
        else:
            target.unlink()
        sync(target.parent)
    if log["udp"]:
        import performance
        performance.undo(log["udp"], log.get("udp_id"))
    if log.get("network"):
        import exposure
        exposure.transition(*reversed(log["network"]), restoring=True)
    if not repaired:
        switch_to(DATA / log["old"] if log["old"] else None)
    ctl("daemon-reload")
    if restart:
        units = UNITS[:1] if log.get("web_only") and not repaired else UNITS
        ctl("reset-failed", *units)
        if units == UNITS:
            ctl("enable", *UNITS)
        ctl("restart", *units)
        if not old_health():
            if not repair_tls:
                raise RuntimeError("回滚目标证书已过期。修复验证端口或更新自备证书后运行 sudo onevpn renew。")
            if repaired:
                switch_to(DATA / log["old"])
            repair_certificate(log)
            repaired = True
        if log.get("network"):
            import exposure
            exposure.verify()
    close()
    print("已恢复上一套程序及配置，旧版健康检查通过。" if restart else "已撤销本次部署。", file=sys.stderr)
    return TLS_REPAIRED if repaired else True


def recover(repair_tls=False):
    if JOURNAL.exists():
        try:
            return rollback(repair_tls=repair_tls) or True
        except Exception as exc:
            raise RuntimeError(f"联合回滚失败，保留 {TX}。请排除故障后运行 systemctl restart {GUARD.name} 并检查日志。{exc}") from exc
    return False


if __name__ == "__main__":
    if sys.argv[1:] == ["--restored-check"]:
        sys.exit(restored_check())
    if len(sys.argv) == 3 and sys.argv[1] == "--stage-certificate":
        stage_certificate(Path(sys.argv[2]))
        sys.exit(0)
    import fcntl
    with (DATA / "lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        recover()
ONEVPN_DEPLOYMENT_END
cat > "$src/performance.py" <<'ONEVPN_PERFORMANCE_END'
"""Read-only observations and opt-in socket limits. Recovery must work with just the stdlib."""
import json
import os
from pathlib import Path
import platform
import re
import secrets
import stat
import subprocess
import time

PROC = Path("/proc")
SYS = Path("/sys")
KEYS = ("rmem_max", "wmem_max")
LIMIT = 8 << 20
CONF = Path("/etc/sysctl.d/90-onevpn-udp.conf")
STATE = Path("/var/lib/onevpn/udp.json")
FIELDS = ("InDatagrams", "OutDatagrams", "InErrors", "RcvbufErrors", "SndbufErrors", "NoPorts")
UNKNOWN = "未确认"


def read(path):
    try:
        return path.read_text(encoding="utf-8").strip()
    except (OSError, UnicodeError):
        return ""


def number(s):
    return int(s) if s.isascii() and s.isdigit() else None


def run(*cmd):
    try:
        p = subprocess.run(cmd, text=True, capture_output=True, timeout=4, env={**os.environ, "LC_ALL": "C"})
        if not p.returncode:
            return p.stdout.strip()
    except (OSError, subprocess.SubprocessError, UnicodeError):
        pass
    return ""


def knobs():
    return {k: PROC / "sys/net/core" / k for k in KEYS}


def limits():
    return {k: number(read(path)) for k, path in knobs().items()}


def memory():
    m = re.search(r"^MemTotal:\s*(\d+) kB", read(PROC / "meminfo"), re.M)
    if not m:
        return None
    total = int(m[1])*1024
    for name in ("memory.max", "memory/memory.limit_in_bytes"):
        cap = number(read(SYS / "fs/cgroup" / name))
        if cap is not None:
            total = min(total, cap)
    return total


def body(values, nonce=""):
    marker = f"# transaction {nonce}\n" if nonce else ""
    return "# OneVPN managed file\n" + marker + "".join(f"net.core.{k} = {LIMIT}\n" for k in KEYS if k in values)


def boot_id():
    return read(PROC / "sys/kernel/random/boot_id")


def present(path):
    try:
        mode = path.lstat().st_mode
    except FileNotFoundError:
        return False
    if not stat.S_ISREG(mode):
        raise ValueError(f"拒绝处理软链接或非常规文件 {path}")
    return True


def originals(values):
    return (type(values) is dict and bool(values) and
            all(k in KEYS and type(v) is int and 0 < v < LIMIT for k, v in values.items()))


def record():
    """Read and validate the journal without repairing or acquiring a write lock."""
    if not present(STATE):
        if present(CONF):
            raise ValueError("只有同名配置，缺少原始参数记录")
        return None
    data = json.loads(STATE.read_text(encoding="utf-8"))
    if originals(data):
        # A flat 2.1.0 record has no intent marker. Require the exact legacy file.
        data = dict(schema=2, phase="legacy", before=data, armed=list(data), boot="", nonce="")
    elif (not isinstance(data, dict) or set(data) != {"schema", "phase", "before", "armed", "boot", "nonce"}
          or data["schema"] != 2 or not originals(data["before"]) or not isinstance(data["boot"], str)
          or not isinstance(data["nonce"], str) or not isinstance(data["armed"], list)
          or data["phase"] not in ("pending", "applying", "committed", "restoring", "unlinking")
          or data["armed"] != list(data["before"])[:len(data["armed"])]
          or (data["phase"] == "pending" and data["armed"])
          or (data["phase"] == "committed" and data["armed"] != list(data["before"]))
          or not (re.fullmatch("[0-9a-f]{32}", data["nonce"]) or
                  (not data["nonce"] and data["phase"] in ("restoring", "unlinking")))):
        raise ValueError("无法识别 UDP 记录")
    if present(CONF):
        if CONF.read_bytes() != body(data["before"], data["nonce"]).encode():
            raise ValueError("持久化配置被修改或不属于该事务")
    elif data["phase"] not in ("pending", "unlinking"):
        raise ValueError("持久化配置缺失，无法区分手工删除和旧版中断")
    return data


def incomplete(data):
    return bool(data and data["phase"] not in ("legacy", "committed"))


def guidance(data):
    changed = data["boot"] and data["boot"] != boot_id()
    return (f"UDP 调整未完成（{data['phase']}" + ("，曾重启" if changed else "") +
            "）。请运行 sudo onevpn performance restore 恢复，或运行 apply 恢复后重新评估。")


def conflict(exc):
    return f"保留现场，无法确认归属（{exc}）。请核对 {CONF} 和 {STATE}。"


def notice(deployment_only=False):
    import deployment
    try:
        if deployment.JOURNAL.exists():
            print("软件部署事务尚未完成，相关 UDP 调整须随部署恢复。请检查 onevpn-recover.service。")
        if deployment_only:
            return
        data = record()
    except PermissionError:
        print("权限不足，无法核对部署和 UDP 调整记录。请用 sudo 复查。")
        return
    except (ValueError, OSError) as exc:
        print(conflict(exc))
        return
    if incomplete(data):
        print(guidance(data))


def saved():
    data = record()
    if incomplete(data):
        raise ValueError(guidance(data))
    return data["before"] if data else {}


def custom(key):
    # Do not override explicit admin settings on this or the next boot.
    paths = [Path("/etc/sysctl.conf")]
    for root in (CONF.parent, Path("/run/sysctl.d"), Path("/usr/local/lib/sysctl.d"), Path("/usr/lib/sysctl.d")):
        paths.extend(root.glob("*.conf"))
    return any(p != CONF and re.search(r"(?m)^\s*-?net[./]core[./](" + key + r"|\*)\s*=", read(p))
               for p in paths)


def plan(cfg, protected=()):
    try:
        data = record()
        if incomplete(data):
            return {}, guidance(data)
        if data:
            return {}, "已有受管配置，保留实时值"
    except (ValueError, OSError) as exc:
        return {}, conflict(exc)
    if not set(cfg.get("nodes", ())).intersection(("hy2", "tuic")):
        return {}, "未启用 Hysteria 2 或 TUIC"
    values = limits()
    if None in values.values():
        return {}, "无法读取完整参数"
    if min(values.values()) >= LIMIT:
        return {}, "上限已充足"
    if (memory() or 0) < 1 << 30:
        return {}, "可确认的内存不足 1 GiB"
    try:
        vm = subprocess.run(["systemd-detect-virt", "--container"], capture_output=True, timeout=3)
        if vm.returncode != 1 or vm.stdout.strip() != b"none":
            return {}, "容器环境或隔离状态未知"
        if any(not os.access(path, os.W_OK) or os.statvfs(path).f_flag & os.ST_RDONLY for path in knobs().values()):
            return {}, "只读或权限不足"
        delta = {k: v for k, v in values.items() if k not in protected and 0 < v < LIMIT and not custom(k)}
    except (OSError, subprocess.SubprocessError, AttributeError):
        return {}, "系统不支持或权限不足"
    return delta, "、".join(f"{k} {v} → {LIMIT}" for k, v in delta.items()) or "已存在用户配置"


def set_value(key, value):
    path = knobs()[key]
    path.write_text(str(value)+"\n", encoding="ascii")
    if number(read(path)) != value:
        raise OSError(f"无法确认 net.core.{key}")


def save(data, phase):
    import deployment
    data["phase"] = phase
    deployment.atomic(STATE, json.dumps(data), 0o600, phase == "pending")


def remove(path):
    import deployment
    path.unlink()
    if os.name == "posix":
        deployment.sync(path.parent)


def rollback_keys(data):
    # sysctl.d may have loaded *all* managed parameters on a subsequent boot.
    if not present(CONF):
        return ()
    if data["boot"] != boot_id():
        return tuple(data["before"])
    return tuple(data["armed"])


def revert(data):
    """Called under the same lock as deployment. Keep a retryable state until both unlinks."""
    if data != record():
        raise ValueError("恢复期间记录已变化")
    if present(CONF):
        armed = rollback_keys(data)
        if data["phase"] != "unlinking" or data["boot"] != boot_id():
            save(data, "restoring")
            for key in armed:
                if record() != data:
                    raise ValueError("恢复期间配置已变化")
                now = limits()[key]
                if now is None:
                    raise OSError(f"无法核对 net.core.{key}，暂缓恢复")
                if now == LIMIT:
                    set_value(key, data["before"][key])
                elif now != data["before"][key]:
                    print(f"{key} 实时值已变化，保留 {now}。")
            if data != record():
                raise ValueError("恢复期间配置已变化")
            save(data, "unlinking")
        if data != record():
            raise ValueError("清理期间记录已变化")
        remove(CONF)
    if data != record() or present(CONF):
        raise ValueError("清理期间出现其他配置")
    remove(STATE)


def undo(values, nonce=None):
    """Roll back only the adjustment made by this installation, including legacy logs."""
    try:
        data = record()
        if data and values:
            if data["before"] != values or (nonce is not None and data["nonce"] != nonce):
                raise ValueError("回滚事务与现存记录不匹配")
            revert(data)
    except ValueError as exc:
        # Never prevent a software rollback just because the admin edited sysctl.d.
        print(conflict(exc))


def recover(protected=None):
    """Finish interrupted standalone operations before planning a new write."""
    try:
        data = record()
        if incomplete(data):
            print(guidance(data))
            revert(data)
            # A new apply in the same command must not immediately raise a value
            # we just left untouched because another writer changed it.
            if protected is not None:
                current = limits()
                protected.update(k for k, v in data["before"].items() if current[k] != v)
                if protected:
                    print("本次跳过外部变更的参数", "、".join(sorted(protected)))
            print("已撤销上次未完成的 UDP 调整。")
    except ValueError as exc:
        print(conflict(exc))
        return False
    return True


def apply(values, nonce=None):
    if not values:
        return False
    import deployment
    if not originals(values):
        raise ValueError("原始参数无效")
    data = dict(schema=2, phase="pending", before=values, armed=[], boot=boot_id(),
                nonce=nonce or secrets.token_hex(16))
    try:
        if record() or any(limits()[k] != v or custom(k) for k, v in values.items()):
            print("UDP 参数已变更，跳过。")
            return False
        save(data, "pending")
        deployment.atomic(CONF, body(values, data["nonce"]), 0o644, True)
        for k in values:
            if limits()[k] != values[k] or custom(k) or data != record():
                raise OSError("应用期间参数或文件已改变")
            data["armed"].append(k)
            save(data, "applying")
            if limits()[k] != values[k] or data != record():
                raise OSError("写入前参数或文件已改变")
            set_value(k, LIMIT)
        if data != record() or any(limits()[k] != LIMIT for k in values):
            raise OSError("提交前 UDP 配置校验失败")
        save(data, "committed")
    except BaseException as exc:
        undo(values, data["nonce"])
        if not isinstance(exc, (OSError, ValueError)):
            raise
        print(f"UDP 上限未应用。{exc}")
        return False
    print("已提高 Socket 上限。仅对新申请的缓冲区生效。")
    return True


def restore(preview=False):
    try:
        data = record()
        if not data:
            print("没有受管 UDP 参数。")
            return
        if incomplete(data):
            print(guidance(data))
        for k in rollback_keys(data):
            v = data["before"][k]
            print(k, f"{LIMIT} → {v}" if limits()[k] == LIMIT else "保留实时值（已变更或不可读）")
        if not preview:
            revert(data)
            print("已移除受管 UDP 配置，保留其他系统设置。")
    except (ValueError, OSError) as exc:
        print(conflict(exc))
        if not preview and isinstance(exc, OSError):
            raise


def counters():
    lines = [s.split()[1:] for s in read(PROC / "net/snmp").splitlines() if s.startswith("Udp:")]
    v4 = dict(zip(*lines)) if len(lines) == 2 else {}
    v6 = {s[4:]: v for s, v in (row.split() for row in read(PROC / "net/snmp6").splitlines()
                                if row.startswith("Udp6") and len(row.split()) == 2)}
    return {prefix: {k: number(table.get(k, "")) for k in FIELDS}
            for prefix, table in (("Udp", v4), ("Udp6", v6))}


def sample():
    boot = read(PROC / "sys/kernel/random/boot_id")
    return boot, counters()


def delta(before, after):
    old, new = before[1], after[1]
    def diff(a, b):
        if not before[0] or before[0] != after[0] or a is None or b is None or b < a:
            return None
        return b-a
    return {p: {k: diff(old[p][k], new[p][k]) for k in FIELDS} for p in new}


def show(table):
    for p, stats in table.items():
        print(p, "  ".join(f"{k}={v if v is not None else '?'}" for k, v in stats.items()))


def sockets(cfg):
    for proto in ("hy2", "tuic", "ss"):
        if proto not in cfg.get("nodes", ()):
            continue
        port = cfg["ports"][proto]
        out = run("ss", "-Huanm", "sport", "=", ":" + str(port))
        matches = re.findall(r"skmem:\(r(\d+),rb(\d+),t(\d+),tb(\d+),[^)]*?,d(\d+)\)", out)
        if not matches:
            print(f"{proto} UDP/{port}  套接字内存和丢弃数未确认")
        for r, rb, t, tb, drops in matches[:8]:
            print(f"{proto} UDP/{port}  接收 {r}/{rb}  发送 {t}/{tb} 字节  累计 drops={drops}（按端口观察）")


def network_startup():
    """Inspect ifupdown and both Ubuntu Netplan backends, without reading private network files."""
    units = ("networking.service", "systemd-networkd-wait-online.service", "NetworkManager-wait-online.service")
    start, end = "ExecMainStartTimestampMonotonic", "ExecMainExitTimestampMonotonic"
    details = run("systemctl", "show", "--no-pager", "-p", f"Id,LoadState,ActiveState,Result,{start},{end}", *units)
    for block in details.split("\n\n"):
        fields = dict(line.split("=", 1) for line in block.splitlines() if "=" in line)
        unit = fields.get("Id")
        if unit not in units or fields.get("LoadState") != "loaded":
            continue
        a, b = number(fields.get(start, "")), number(fields.get(end, ""))
        elapsed = (b-a)/1e6 if a and b and b >= a else None
        failed = fields.get("ActiveState") == "failed" or fields.get("Result") == "timeout"
        if elapsed is not None or failed:
            print("最近一次网络启动任务", unit, f"{elapsed:.1f} 秒" if elapsed is not None else UNKNOWN)
        if failed or (elapsed is not None and elapsed >= 30):
            print("[建议关注] 网络启动失败或等待较长。请核对 DHCP、地址族和必需网卡。查看 journalctl -b -u", unit)


def devices():
    print("虚拟化", run("systemd-detect-virt") or UNKNOWN)
    network_startup()
    seen = set()
    for family in ("4", "6"):
        try:
            routes = json.loads(run("ip", "-j", "-" + family, "route", "show", "default"))
            names = {i["dev"] for route in routes for i in [route, *route.get("nexthops", [])] if i.get("dev")}
        except (ValueError, TypeError, AttributeError):
            names = None
        print("IPv" + family + " 默认路由", UNKNOWN if names is None else "、".join(sorted(names)) or "主表无默认路由")
        for dev in sorted((names or set()) - seen):
            if not re.fullmatch(r"[a-zA-Z0-9_.:-]{1,15}", dev):
                continue
            seen.add(dev)
            base = SYS / "class/net" / dev
            print(dev, "MTU", read(base / "mtu") or UNKNOWN, "qdisc", run("tc", "qdisc", "show", "dev", dev) or UNKNOWN)
            features = run("ethtool", "-k", dev)
            for key in ("tx-udp-segmentation", "generic-receive-offload", "rx-udp-gro-forwarding", "rx-gro-list"):
                value = re.search("^" + key + r":\s*(on|off)(.*)$", features, re.M)
                detail = UNKNOWN
                if value:
                    detail = ("已开" if value[1] == "on" else "关闭") + ("，固定" if "[fixed]" in value[2] else "，可配置")
                print(" ", key, detail)
            print("  网卡累计", *(k+"="+(read(base / "statistics" / k) or "?")
                                   for k in ("rx_errors", "tx_errors", "rx_dropped", "tx_dropped")))
    print("设备开关仅反映内核报告的能力。QUIC 实际使用 GSO/GRO 或批量收发情况未确认。")


def status(cfg, managed_kernel):
    import bbr
    import kernel
    import profiles
    algo = bbr.current()
    print("TCP", algo, "BBR 版本", kernel.version() if algo == "bbr" else "未使用或未知",
          "内核", platform.release(), "OneVPN 管理", managed_kernel)
    display_limits()
    show_capacity()
    print("上限与实际 Socket 内存不同，Linux 可能报告双倍记账值。")
    nodes = cfg.get("nodes", ())
    print("QUIC（按发布配置，实际客户端未确认）", ", ".join(n for n in nodes if n in ("hy2", "tuic")) or ("无" if nodes else UNKNOWN))
    if "hy2" in nodes:
        print("Hysteria 2  未指定带宽，服务端与配套 Mihomo 默认自适应 BBR。接收流/连接窗口初始及上限 8/20 MiB。")
        print("可选 mihomo-bdp.yaml 仅将客户端上限提高到 32/80 MiB，初始值不变。客户端实际采用情况未确认。")
    if "tuic" in nodes:
        print("TUIC v5  服务端与订阅均为 bbr。流/连接接收窗口自动调节，服务端 2/3 至 6/15 MiB，"
              "配套 Mihomo 1.5/6.4 至 15/64 MiB。运行时窗口未确认。")
    print("代理出口策略", profiles.EGRESS[cfg.get("egress", "dual")] if cfg else UNKNOWN)
    devices()
    print("本网络命名空间 UDP 累计值（? 表示未知）")
    show(counters())
    sockets(cfg)


def display_limits():
    try:
        owned = saved()
    except (OSError, ValueError):
        owned = None
    for k, v in limits().items():
        label = UNKNOWN if owned is None else ("受管" if k in owned else "非受管")
        if owned and k in owned and v != LIMIT:
            label += "，实时值已变化"
        print("net.core." + k, v if v is not None else UNKNOWN, "字节", label)


def show_capacity():
    total = memory()
    print("内存上限 MiB", total // (1 << 20) if total else UNKNOWN)
    for resource in ("cpu", "memory"):
        match = re.search(r"^some avg10=([\d.]+)", read(PROC / "pressure" / resource), re.M)
        print(resource, "系统压力 PSI some avg10", match[1] if match else UNKNOWN)


def softnet():
    rows = read(PROC / "net/softnet_stat").splitlines()
    try:
        return [int(row.split()[1], 16) for row in rows] or None
    except (IndexError, ValueError):
        return None


def diagnose(cfg, seconds):
    first = sample()
    queued = softnet()
    print(f"被动采样 {seconds} 秒，不发送测速流量。", flush=True)
    start = time.monotonic()
    time.sleep(seconds)
    last = sample()
    changes = delta(first, last)
    print(f"实际间隔 {time.monotonic() - start:.2f} 秒。以下为当前网络命名空间的计数增量。")
    show(changes)
    display_limits()
    show_capacity()
    now = softnet()
    if (last[0] and first[0] == last[0] and queued and now and len(queued) == len(now)
            and all(y >= x for x, y in zip(queued, now))):
        dropped = sum(now) - sum(queued)
        print("[建议关注]" if dropped else "[正常]", "所有协议 softnet 丢弃增量", dropped)
    else:
        print("[无法确认] softnet 丢弃增量")
    sockets(cfg)
    for p, row in changes.items():
        r, s = row["RcvbufErrors"], row["SndbufErrors"]
        if r or s:
            print(f"[检测到问题] {p} 本地缓冲区错误增加。核对端口、CPU 和内存后可预览 performance apply --plan。")
        if row["InErrors"] or row["NoPorts"]:
            print(f"[建议关注] {p} 入站错误或无监听端口计数增加。检查监听与其他应用。")
        if None in row.values():
            print(f"[无法确认] {p} 计数缺失、重置或启动标识变化。")
        elif not r and not s:
            if row["InDatagrams"] or row["OutDatagrams"]:
                print(f"[正常] {p} 采样期间有流量，未观察到缓冲区错误增加。")
            else:
                print(f"[无法确认] {p} 无数据报活动，建议在有流量时复测。")
    print("统计包含其他应用，InErrors 可能与子项重叠。计数不代表公网丢包率或 OneVPN 独占丢包。")


# One request per target, no redirects. The transfer test is deliberately small.
SPEED_TARGETS = (
    ("Google", "https://www.gstatic.com/generate_204", 204, 0),
    ("Cloudflare", "https://cp.cloudflare.com/generate_204", 204, 0),
    ("Apple", "https://www.apple.com/library/test/success.html", 200, 68),
    ("Cloudflare 下载", "https://speed.cloudflare.com/__down?bytes=1048576", 200, 1048576),
)


def probe(target, family, port=None):
    label, url, status, size = target
    args = ["curl", "-q", "--silent", "--connect-timeout", "4", "--max-time", "12",
            "--max-filesize", str(max(1024, size)), "--output", os.devnull,
            "--write-out", "%{http_code} %{size_download} %{time_starttransfer} %{time_total}"]
    if port is not None:
        if not 1 <= port <= 65535:
            raise ValueError("无效的本机 HTTP 代理端口")
        args.extend(["--noproxy", "", "--proxy", f"http://127.0.0.1:{port}"])
    else:
        args.extend(["--noproxy", "*"])
        args.extend({"ipv4": ["-4"], "ipv6": ["-6"], "dual": []}[family])
    try:
        result = subprocess.run([*args, url], capture_output=True, timeout=15, check=False)
        if result.returncode:
            print(f"{label} 请求失败，curl 错误码 {result.returncode}")
            return None
        code, count, ttfb, total = result.stdout.split()
        if int(code) != status or int(count) != size:
            print(f"{label} 响应不符，HTTP {int(code)}，收到 {int(count)} 字节")
            return None
        ms, elapsed = float(ttfb) * 1000, float(total)
        if not 0 <= ms <= elapsed * 1000 or elapsed <= 0:
            raise ValueError
    except (OSError, ValueError, subprocess.TimeoutExpired):
        print(f"{label} 超时或无法读取 curl 结果")
        return None
    detail = f"，1 MiB 全程 {elapsed:.2f} s，{size * 8 / elapsed / 1e6:.2f} Mbps" if size >= 1048576 else ""
    print(f"{label} 首字节 {ms:.0f} ms{detail}", flush=True)
    return ms


def connectivity(family, url):
    """Compare the configured 204 endpoint with a second one, only on explicit request."""
    print(f"VPS 直出（{family}）将各访问一次 Google 和 Cloudflare，未测试客户端到 VPS 的链路。", flush=True)
    targets = sorted(SPEED_TARGETS[:2], key=lambda item: item[1] != url)
    primary, other = targets
    print("当前自动组检测目标  " + primary[0] if url else "当前订阅未开启自动检查组。")
    first, second = [probe(t, family) is not None for t in targets]
    if first and second:
        print("两个目标均可用。若客户端仍全部超时，请核对客户端日志、服务器入站端口及本地网络。")
    elif not first and not second:
        print("两个目标均失败，请检查 VPS 出口、DNS 和 TLS。")
    elif url and not first:
        print(f"{other[0]} 可用，可用 sudo onevpn subscription --probe {other[0].lower()} 切换检测目标后刷新订阅。")
    else:
        print("仅有一个目标可达，请核对失败站点的网络路径。")
    return first and second


def speed(family="dual", port=None):
    from statistics import median
    if port is None:
        if family not in ("ipv4", "ipv6", "dual"):
            raise ValueError("无法确定出口策略，已跳过主动测速。")
        print(f"服务器直出（{family}），不包含客户端到 VPS 的路径。")
    else:
        print(f"经本机 HTTP 代理端口 {port}，请固定节点并确认各目标走同一条代理线路。")
    print("将访问 Google、Cloudflare、Apple，含一次 1 MiB 下载。", flush=True)
    times = [probe(t, family, port) for t in SPEED_TARGETS[:-1]]
    valid = [n for n in times if n is not None]
    summary = f"，首字节中位数 {median(valid):.0f} ms" if valid else ""
    print(f"轻量探测成功 {len(valid)}/{len(times)}{summary}")
    downloaded = probe(SPEED_TARGETS[-1], family, port)
    print("短下载含连接开销。低延迟不保证高吞吐，单次失败也可能源于目标站限制。")
    if not valid or downloaded is None:
        raise RuntimeError("测速不完整，请检查出口、DNS 和目标可用性。")


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description="通过本机 HTTP 代理进行多目标测速，不改变节点或规则")
    parser.add_argument("--proxy-port", type=int, required=True)
    try:
        speed(port=parser.parse_args().proxy_port)
    except (RuntimeError, ValueError) as exc:
        parser.exit(1, str(exc) + "\n")
ONEVPN_PERFORMANCE_END
cat > "$src/exposure.py" <<'ONEVPN_EXPOSURE_END'
"""Least-privilege host rules. Only act on known, unmodified OneVPN objects."""
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess

LIVE = Path("/var/lib/onevpn/current")
NFT = "onevpn_hy2"


def parse_range(spec):
    m = re.fullmatch(r"([1-9][0-9]{3,4})-([1-9][0-9]{3,4})", spec)
    if m:
        a, b = map(int, m.groups())
        if 1024 <= a < b <= 65535 and b - a < 64:
            return [a, b]
    raise ValueError("请指定 2–64 个连续 UDP 端口，例如 --hy2-hop 23000-23007，范围 1024–65535。")


def load(folder):
    result = {}
    for name in ("ufw", "hop"):
        path = folder / (name + ".json")
        if path.is_symlink():
            raise RuntimeError("拒绝读取重定向的防火墙记录。")
        if path.exists():
            result[name] = json.loads(path.read_text())
    return result


def run(*args, text=None):
    return subprocess.run(args, input=text, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          text=True, check=True, timeout=45, env={**os.environ, "LC_ALL": "C"}).stdout


def nft_body(hop):
    lo, hi = parse_range("%d-%d" % tuple(hop["range"]))
    dst = int(hop["port"])
    tag = hop["tag"]
    if not re.fullmatch("OneVPN-[a-f0-9]{16}", tag) or not 1 <= dst <= 65535 or lo <= dst <= hi:
        raise ValueError("跳跃配置无效。")
    return f"""create table inet {NFT}
add chain inet {NFT} inbound {{ type nat hook prerouting priority -100; policy accept; }}
add rule inet {NFT} inbound fib daddr type local udp dport {lo}-{hi} redirect to :{dst} comment "{tag}"
"""


def nft_present():
    if not shutil.which("nft"):
        raise RuntimeError("跳跃需要 nftables。请先安装 nftables 并确认允许使用网络管理权限。")
    return "table inet " + NFT in run("nft", "list", "tables").splitlines()


def nft_owned(hop):
    if not hop:
        return False
    nft_body(hop)
    text = " ".join(run("nft", "-nn", "list", "table", "inet", NFT).split())
    rule = nft_body(hop).split(" inbound fib ", 1)[1].strip()
    expected = ('table inet ' + NFT + ' { chain inbound { type nat hook prerouting priority -100; '
                'policy accept; fib ' + rule + ' } }')
    return text.replace("priority dstnat;", "priority -100;").replace("fib daddr type 2 ", "fib daddr type local ") == expected


def redirect(old, new, preview=False):
    if not (old or new):
        return
    remove = ""
    if nft_present():
        if nft_owned(new):
            return
        if not nft_owned(old):
            raise RuntimeError("同名 nft 表不属于本次安装或已被修改，保留现状。")
        remove = f"delete table inet {NFT}\n"
    text = remove + (nft_body(new) if new else "")
    if text:
        run("nft", "-c", "-f", "-", text=text)
        if not preview:
            run("nft", "-f", "-", text=text)
            if new and not nft_owned(new):
                raise RuntimeError("无法确认跳跃规则。")


def ufw_state():
    if not shutil.which("ufw"):
        raise RuntimeError("未找到 UFW，无法确认放行规则。")
    if not run("ufw", "status").startswith("Status: active"):
        raise RuntimeError("UFW 未启用，无法确认放行规则。")
    return run("ufw", "show", "added").splitlines()


def matches(lines, key):
    # Respect existing allows, denials, scoped rules and numeric port ranges.
    port, proto = key.split("/")
    matched = []
    for line in lines:
        rule = line.partition(" comment ")[0]
        if re.search(r"\bproto (?:tcp|udp)\b", rule) and f"proto {proto}" not in rule:
            continue
        for span, net in re.findall(r"(?<![\d./:,])(\d+(?::\d+)?(?:,\d+(?::\d+)?)*)"
                                    r"(?:/(tcp|udp))?(?=\s|$)", rule):
            if net and net != proto:
                continue
            if any(int(r.split(":")[0]) <= int(port) <= int(r.split(":")[-1]) for r in span.split(",")):
                matched.append(line.strip())
                break
    return matched


def owned(lines, key, tag):
    return matches(lines, key) in ([f"ufw allow {key} comment '{tag}'"], [f"ufw allow {key} comment {tag}"])


def allow_diff(before, after, *, restoring=False):
    if before == after:
        return
    for key in sorted(set(before) | set(after)):
        if before.get(key) == after.get(key):
            continue
        lines = ufw_state()
        tag = after.get(key) or before[key]
        if not re.fullmatch("[0-9]{1,5}/(tcp|udp)", key) or not re.fullmatch("OneVPN-[0-9a-f]{16}", tag):
            raise RuntimeError("无法识别 UFW 归属记录。")
        args = ("allow", key, "comment", tag)
        if key in after:
            if owned(lines, key, tag):
                continue
            if matches(lines, key):
                if restoring:
                    print("回滚时保留外部修改的 UFW 规则，请自行核对", key)
                    continue
                raise RuntimeError("UFW 规则已变化，停止添加 " + key)
            run("ufw", *args)
            if not owned(ufw_state(), key, tag):
                raise RuntimeError("无法核验新增 UFW 规则 " + key)
        elif owned(lines, key, tag):
            run("ufw", "--force", "delete", *args)
            if owned(ufw_state(), key, tag):
                raise RuntimeError("UFW 规则清理失败 " + key)
        elif matches(lines, key):
            print("保留外部修改的 UFW 规则", key)


def current_network(folder, target):
    """Only roll back rules we actually found, never stale ownership records."""
    data = load(folder)
    if data.get("ufw"):
        lines = ufw_state()
        for key, tag in data["ufw"].items():
            if target.get("ufw", {}).get(key) == tag and not owned(lines, key, tag):
                raise RuntimeError("预检后 UFW 规则已变化，请重新核对 " + key)
        data["ufw"] = {k: v for k, v in data["ufw"].items() if owned(lines, k, v)}
    return data


def plan(cfg, ports, add=False, preview=False, interactive=False):
    old = load(LIVE)
    result = {}
    if cfg.get("hy2_hop"):
        result["hop"] = {"port": cfg["ports"]["hy2"], "range": cfg["hy2_hop"],
                         "tag": (old.get("hop") or {}).get("tag") or "OneVPN-" + secrets.token_hex(8)}
    redirect(old.get("hop"), result.get("hop"), preview=True)
    rules = old.get("ufw", {})
    desired = {f"{port}/{net}" for net, port in ports}
    keep = {}
    if add or rules or (desired and shutil.which("ufw") and run("ufw", "status").startswith("Status: active")):
        lines = ufw_state()
        missing = []
        conflicts = []
        for key in sorted(desired):
            existing = matches(lines, key)
            if key in rules and owned(lines, key, rules[key]):
                keep[key] = rules[key]
            elif not existing:
                missing.append(key)
                if key in rules:
                    print("缺少受管 UFW 规则", key)
            elif key in rules:
                conflicts.append(key)
                print("保留外部修改的 UFW 规则", key)
            else:
                print("保留已有 UFW 规则，请自行核对", key)
                if any(re.search(r"\b(deny|reject|limit)\b", line.partition(" comment ")[0]) for line in existing):
                    conflicts.append(key)
        if conflicts:
            raise RuntimeError("UFW 规则冲突或归属变化，请先核对 ufw show added 和 ufw status："
                               + ", ".join(conflicts))
        if missing and not add:
            names = ", ".join(missing)
            if interactive and not preview:
                add = input(f"检测到 UFW，允许放行缺少的端口 {names}？[y/N] ").strip().lower() in ("y", "yes", "是")
            if not add:
                print("未自动放行", names, "。可指定 --ufw 恢复缺失规则。")
        if not add and set(missing).intersection(rules):
            raise RuntimeError("受管 UFW 规则缺失，确认后请用 --ufw 恢复。")
        if add:
            for key in missing:
                keep[key] = "OneVPN-" + secrets.token_hex(8)
        print("UFW 新增或恢复", ", ".join(missing) if add and missing else "无",
              "，停用时核对并删除", ", ".join(sorted(rules.keys() - keep.keys())) or "无")
    if keep:
        result["ufw"] = keep
    if preview:
        return {}
    return {name + ".json": json.dumps(value, sort_keys=True) for name, value in result.items()}


def challenge_rules(ports, documents):
    rules = json.loads(documents.get("ufw.json", "{}"))
    for (net, port), name in ports.items():
        key = f"{port}/{net}"
        if name == "acme" and key in rules:
            lines = ufw_state()
            if owned(lines, key, rules[key]):
                return {}
            if matches(lines, key) or load(LIVE).get("ufw", {}).get(key) == rules[key]:
                raise RuntimeError("证书验证端口的 UFW 规则已变化，请重新预检。")
            return {key: rules[key]}
    return {}


def transition(old, new, *, restoring=False):
    redirect(old.get("hop"), new.get("hop"))
    allow_diff(old.get("ufw", {}), new.get("ufw", {}), restoring=restoring)


def verify():
    data = load(LIVE)
    if data.get("hop") and not (nft_present() and nft_owned(data["hop"])):
        raise RuntimeError("HY2 跳跃规则缺失或已修改，请运行安装器核对。")
    if data.get("ufw"):
        lines = ufw_state()
        if any(not owned(lines, k, v) for k, v in data["ufw"].items()):
            raise RuntimeError("UFW 受管规则不匹配，请核对 ufw show added。")


if __name__ == "__main__":
    # The dedicated oneshot owns no listener and runs only on opted-in systems.
    redirect(None, load(LIVE).get("hop"))
ONEVPN_EXPOSURE_END
cat > "$src/downloads.py" <<'ONEVPN_DOWNLOADS_END'
"""On-demand client mirror. Only Caddy can delegate requests to this Unix socket."""
import hashlib
import http.client
from http.server import BaseHTTPRequestHandler
import json
import os
from pathlib import Path
import re
import shutil
import socket
import socketserver
import struct
import threading
import time
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

CLIENTS = {
    "windows": ("clash-verge-rev/clash-verge-rev", "Clash.Verge_{}_x64-setup.exe", b"MZ"),
    "android": ("concord-net/FlClash", "FlClash-{}-android-arm64.apk", b"PK\x03\x04"),
}
for arch in ("amd64", "arm64"):
    for ext, magic in (("deb", b"!<arch>\n"), ("rpm", b"\xed\xab\xee\xdb"), ("AppImage", b"\x7fELF")):
        CLIENTS[f"linux-{arch}-{ext.lower()}"] = (
            "concord-net/FlClash", "FlClash-{}-linux-" + arch + "." + ext, magic)
ROOT = Path("/var/cache/onevpn-download")
BLOCK = 256 * 1024
MAX_SIZE = 200 << 20
RESERVE = 128 << 20
HEADER = 256
TTL = 300
LOCKS = {k: threading.Lock() for k in CLIENTS}
CHECKS = {}
VERIFIED = {}


class Redirects(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        url = urlsplit(newurl)
        if url.scheme != "https" or url.netloc not in (
                "github.com", "release-assets.githubusercontent.com", "objects.githubusercontent.com"):
            raise ValueError("unexpected redirect")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def fetch(url):
    # Never forward browser request headers, subscriber tokens or proxy credentials.
    return build_opener(ProxyHandler({}), Redirects()).open(
        Request(url, headers={"User-Agent": "OneVPN-client-cache"}), timeout=20)


def validate(info):
    version, digest, size = info
    if (not isinstance(version, str) or not re.fullmatch(r"\d{1,8}\.\d{1,8}\.\d{1,8}", version)
            or not isinstance(digest, str) or not re.fullmatch("[a-f0-9]{64}", digest)
            or type(size) is not int or not 4 <= size <= MAX_SIZE):
        raise ValueError("invalid package metadata")
    return tuple(map(int, version.split(".")))


def latest(key):
    repo, template, _ = CLIENTS[key]
    with fetch(f"https://api.github.com/repos/{repo}/releases/latest") as response:
        release = json.loads(response.read(2 << 20))
    tag = release["tag_name"]
    if release["draft"] or release["prerelease"] or not tag.startswith("v"):
        raise ValueError("not a stable release")
    version = tag[1:]
    name = template.format(version)
    asset, = [a for a in release["assets"] if a["name"] == name]
    digest = asset["digest"]
    if not digest.startswith("sha256:") or asset["state"] != "uploaded":
        raise ValueError("missing SHA-256")
    info = (version, digest[7:], asset["size"])
    validate(info)
    return info


def check_stream(source, key, info, dest=None):
    remaining = info[2]
    deadline = time.monotonic() + 180
    h = hashlib.sha256()
    first = True
    while remaining:
        chunk = source.read(min(BLOCK, remaining))
        if not chunk or time.monotonic() > deadline:
            raise ValueError("incomplete transfer")
        if first and not chunk.startswith(CLIENTS[key][2]):
            raise ValueError("unexpected package format")
        first = False
        h.update(chunk)
        if dest:
            dest.write(chunk)
        remaining -= len(chunk)
    if source.read(1) or h.hexdigest() != info[1]:
        raise ValueError("package digest mismatch")


def signature(f):
    s = os.fstat(f.fileno())
    return s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns


def cached(path, key):
    try:
        with path.open("rb") as f:
            stamp = signature(f)
            if VERIFIED.get(key, (None,))[0] == stamp:
                return VERIFIED[key][1]
            info = tuple(json.loads(f.read(HEADER)))
            validate(info)
            check_stream(f, key, info)
            if signature(f) != stamp:
                return None
            VERIFIED[key] = (stamp, info)
            return info
    except (OSError, ValueError, TypeError, RecursionError):
        return None


def replace(path, key, info):
    repo, template, _ = CLIENTS[key]
    name = template.format(info[0])
    url = f"https://github.com/{repo}/releases/download/v{info[0]}/{name}"
    if shutil.disk_usage(ROOT).free < info[2] + RESERVE:
        raise OSError("low disk space")
    # Metadata and bytes share a single atomic commit. Existing readers keep their old fd.
    tmp = path.with_suffix(".part")
    try:
        with tmp.open("xb") as out:
            out.write(json.dumps(info).encode().ljust(HEADER))
            with fetch(url) as response:
                check_stream(response, key, info, out)
            out.flush()
            os.fsync(out.fileno())
        os.replace(tmp, path)
        if os.name == "posix":
            fd = os.open(ROOT, os.O_RDONLY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
    finally:
        tmp.unlink(missing_ok=True)


def acquire(key, refresh=True):
    path = ROOT / (key + ".pkg")
    with LOCKS[key]:
        old = cached(path, key)
        until, status = CHECKS.get(key, (0, "cached"))
        if refresh and (time.monotonic() >= until or (old is None and status == "verified")):
            try:
                path.with_suffix(".part").unlink(missing_ok=True)
                info = latest(key)
                if old and validate(info) < validate(old):
                    raise ValueError("refusing downgrade")
                if old != info:
                    replace(path, key, info)
                status = "verified"
            except (OSError, ValueError, KeyError, AttributeError, TypeError, RecursionError, http.client.HTTPException):
                status = "fallback"
            CHECKS[key] = (time.monotonic() + (TTL if status == "verified" else 30), status)
            old = cached(path, key)
        if not old:
            raise OSError("no verified download")
        file = path.open("rb")
        if signature(file) != VERIFIED[key][0]:
            file.close()
            raise OSError("cache changed")
        return file, old, status


def byte_range(value, size):
    match = re.fullmatch(r"bytes=(\d*)-(\d*)", value)
    if not match or not any(match.groups()):
        raise ValueError
    left, right = match.groups()
    start = int(left) if left else max(0, size - int(right))
    end = min(size - 1, int(right)) if left and right else size - 1
    if start > end:
        raise ValueError
    return start, end


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        key = self.path.removeprefix("/")
        if key not in CLIENTS and key != "speed":
            return self.send_error(404)
        if "prefetch" in (self.headers.get("Sec-Purpose", "") + self.headers.get("Purpose", "")).lower():
            return self.send_error(403)
        if key == "speed":
            # Explicit same-origin test, never a GitHub request or a background probe.
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Cache-Control", "private, no-store, no-transform")
            self.send_header("Content-Length", str(2 << 20))
            self.end_headers()
            if self.command == "GET":
                block = os.urandom(BLOCK)
                for _ in range((2 << 20) // BLOCK):
                    self.wfile.write(block)
            return
        try:
            file, (version, digest, size), status = acquire(key, self.command == "GET")
        except OSError:
            self.send_response(503)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Retry-After", "30")
            self.end_headers()
            if self.command == "GET":
                self.wfile.write("暂时无法获取已校验的安装包，请稍后重试。".encode())
            return
        with file:
            repo, template, _ = CLIENTS[key]
            etag = '"' + digest + '"'
            partial = self.headers.get("Range") if self.headers.get("If-Range", etag) == etag else None
            try:
                start, end = byte_range(partial, size) if partial else (0, size - 1)
            except ValueError:
                self.send_response(416)
                self.send_header("Content-Range", f"bytes */{size}")
                self.end_headers()
                return
            self.send_response(206 if partial else 200)
            if partial:
                self.send_header("Content-Range", f"bytes {start}-{end}/{size}")
            length = end - start + 1
            self.send_header("Content-Length", str(length))
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Disposition", f'attachment; filename="{template.format(version)}"')
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Cache-Control", "private, no-store")
            self.send_header("X-OneVPN-Cache", status)
            self.send_header("Accept-Ranges", "bytes")
            self.send_header("ETag", etag)
            self.send_header("Link", f'<https://github.com/{repo}/tree/v{version}>; rel="describedby"')
            self.end_headers()
            if self.command == "HEAD":
                return
            # socket.sendfile falls back to ordinary sends where needed.
            self.connection.sendfile(file, offset=HEADER + start, count=length)

    do_HEAD = do_GET


class Server(socketserver.ThreadingMixIn, socketserver.BaseServer):
    slots = threading.BoundedSemaphore(6)

    def fileno(self):
        return self.socket.fileno()

    def get_request(self):
        conn, _ = self.socket.accept()
        conn.settimeout(45)
        return conn, ("localhost", 0)

    def close_request(self, conn):
        conn.close()

    def handle_timeout(self):
        self.idle = threading.active_count() == 1

    def verify_request(self, conn, address):
        import pwd
        _, uid, _ = struct.unpack("3i", conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
        try:
            return uid == pwd.getpwnam("onevpn-web").pw_uid
        except KeyError:
            return False

    def process_request(self, conn, address):
        if not self.slots.acquire(False):
            try:
                conn.sendall(b"HTTP/1.0 503 Busy\r\nRetry-After: 5\r\n\r\n")
            finally:
                self.shutdown_request(conn)
            return
        super().process_request(conn, address)

    def process_request_thread(self, conn, address):
        try:
            super().process_request_thread(conn, address)
        finally:
            self.slots.release()

    def handle_error(self, *args):
        pass


if __name__ == "__main__":
    if os.getenv("LISTEN_PID") != str(os.getpid()) or os.getenv("LISTEN_FDS") != "1":
        raise SystemExit("systemd socket required")
    for platform in CLIENTS:
        (ROOT / (platform + ".part")).unlink(missing_ok=True)
    with socket.socket(fileno=3) as listener:
        server = Server(listener.getsockname(), Handler)
        server.socket = listener
        server.timeout = TTL
        server.idle = False
        while not server.idle:
            server.handle_request()
ONEVPN_DOWNLOADS_END
cat > "$src/renewal.py" <<'ONEVPN_RENEWAL_END'
"""Summarize certificate checks independently from the activity of the timer."""
import contextlib
import json
import os
import ssl
import subprocess
import sys
import time

import deployment

WARN_HOURS = 48
URGENT_HOURS = 24


def read(data, cfg):
    try:
        entry = json.loads((data / "renewal.json").read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {}
    if not isinstance(entry, dict) or entry.get("state") not in ("running", "failed", "ok") or not all(
            type(entry.get(k)) is int and entry[k] >= 0 for k in ("last", "success", "failures")):
        raise ValueError("续期记录格式错误。")
    if entry.get("host") != cfg["host"] or entry.get("external") != bool(cfg.get("cert")):
        return {}
    return entry


@contextlib.contextmanager
def track(data, read_state):
    """Called under the installer lock. Never persist output, certificate paths or credentials."""
    def save(state):
        try:
            cfg, _ = read_state()
            if not cfg:
                return
            try:
                prior = read(data, cfg)
            except ValueError:
                prior = {}
            now = int(time.time())
            missed = prior.get("failures", 0)
            if state == "failed" or (state == "running" and prior.get("state") == "running"):
                missed += 1
            entry = dict(host=cfg["host"], external=bool(cfg.get("cert")), state=state, last=now,
                         success=now if state == "ok" else prior.get("success", 0),
                         failures=0 if state == "ok" else missed)
            deployment.atomic(data / "renewal.json", json.dumps(entry))
        except (OSError, ValueError, RuntimeError, KeyError):
            print("无法更新续期记录，请检查数据目录及磁盘空间。", file=sys.stderr)

    save("running")
    try:
        yield
    except BaseException:
        save("failed")
        raise
    else:
        save("ok")


def service_result(unit):
    """A successful oneshot normally returns to inactive, or may have been unloaded."""
    try:
        proc = subprocess.run(["systemctl", "show", unit,
                               "-p", "LoadState,ActiveState,SubState,Result,ExecMainExitTimestampMonotonic"],
                              env={**os.environ, "LC_ALL": "C"}, capture_output=True, text=True, timeout=10)
        info = dict(line.split("=", 1) for line in proc.stdout.splitlines() if "=" in line)
        if proc.returncode or info.get("LoadState") != "loaded":
            return "unknown"
        if info.get("Result") == "start-limit-hit":
            return "limited"
        if info.get("SubState", "").startswith("auto-restart"):
            return "retrying"
        if info.get("ActiveState") in ("activating", "active"):
            return "running"
        if info.get("ActiveState") == "failed" or info.get("Result") != "success":
            return "failed"
        return "ok" if int(info.get("ExecMainExitTimestampMonotonic", "0")) else "unseen"
    except (OSError, ValueError, subprocess.SubprocessError):
        return "unknown"


def timestamp(value):
    if not value:
        return "暂无记录"
    return time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(value))


def report(data, cfg, expires, unit):
    """Print status and return any failure that 'check' should report after testing live traffic."""
    left = ssl.cert_time_to_seconds(expires) - time.time()
    hours = left / 3600
    remaining = f"剩余 {hours:.1f} 小时" if left > 0 else "已过期"
    print(f"HTTPS 证书到期  {expires}  ·  {remaining}")
    result = service_result(unit)
    labels = {"unknown": "无法确认", "unseen": "暂无本次启动记录", "running": "正在执行",
              "retrying": "失败，等待重试", "failed": "失败", "limited": "启动次数达到上限", "ok": "成功"}
    print("定时续期服务  " + labels[result])
    try:
        record = read(data, cfg)
    except (OSError, ValueError):
        return "无法读取续期记录，请检查数据目录并重新执行 sudo onevpn renew。"
    failures = record.get("failures", 0)
    state = record.get("state")
    if record:
        print("最近检查  " + timestamp(record["last"]) + "  ·  " +
              {"running": "已开始，尚未完成", "ok": "成功", "failed": "失败"}[state])
        print(f"最近成功  {timestamp(record['success'])}  ·  连续失败 {failures} 次")
    else:
        print("本版尚无续期检查记录，首次检查后显示最近成功时间和连续失败次数。")
    external = bool(cfg.get("cert"))
    if external:
        print("自备证书由外部工具续签，OneVPN 定时检查并加载文件。")
    interrupted = state == "running" and time.time() - record["last"] > 600
    failed = failures or result in ("retrying", "failed", "unknown", "limited") or interrupted
    if failed or left <= 0:
        level = "严重" if hours <= URGENT_HOURS else "预警" if hours <= WARN_HOURS else "注意"
        if result == "limited":
            return (f"证书续期异常（{level}）。systemd 已限制启动频率，本次未执行检查。"
                    f"请先查看 journalctl -u {unit}。排除故障后可等待下次定时检查。"
                    f"若需立即检查，依次执行 sudo systemctl reset-failed {unit} 和 sudo systemctl start {unit}。")
        advice = "检查外部续签工具及自备证书路径" if external else (
            "检查签发机构及 TCP " + ("443" if cfg.get("challenge") == "tls" else "80") + " 验证端口")
        return (f"证书续期异常（{level}），请{advice}。查看 journalctl -u {unit}，"
                f"修复后可执行 sudo systemctl start {unit}。")
    if hours <= WARN_HOURS:
        print("证书临近到期，请检查外部续签工具。" if external else "证书临近到期，请关注下次自动续期结果。")
    return ""
ONEVPN_RENEWAL_END
cat > "$src/onevpn.py" <<'ONEVPN_ONEVPN_END'
#!/usr/bin/env python3
"""OneVPN command-line entry point, run via install.sh or the installed onevpn wrapper."""
import argparse
import contextlib
import copy
from dataclasses import dataclass
import errno
import ipaddress
import json
import os
import platform
from pathlib import Path
from typing import Optional
import re
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile

import bbr
import certs
import deployment
import exposure
import kernel
import performance
import profiles as p
import release
import renewal
import services as svc
from services import APP, BIN, DATA, LIVE, CLI, UNITS, WEB, CORE, TIMER, RENEW, MARKER

SOURCE = Path(__file__).resolve().parent
VERSION = "v2.6.0-beta.2"
MODULES = ("profiles.py", "release.py", "services.py", "certs.py", "bbr.py", "kernel.py",
           "deployment.py", "performance.py", "exposure.py", "downloads.py", "renewal.py", "onevpn.py")
# Keep existing custom menu numbers independent of the lite preset.
CUSTOM_ORDER = tuple(dict.fromkeys(("hy2", "reality", "trojan", "ss", *p.PROTOCOLS)))
POLICY_KEYS = ("health_check", "ads", "allow_domain", "remove_domain", "clear_allowlist", "probe", "hy2_client")


def parser():
    cli = argparse.ArgumentParser(prog="onevpn", description="管理个人 VPN 和 Mihomo 订阅")
    cmds = cli.add_subparsers(dest="action")
    deploy = cmds.add_parser("install", help="初次安装或更新，默认复用现有密钥及设置", prog="bash OneVPN.sh")
    for target in (cli, deploy):
        target.add_argument("--version", action="version", version="OneVPN " + VERSION)
    deploy.add_argument("--host", help="已解析的域名或公网 IPv4")
    deploy.add_argument("--email", help="可选的 Let's Encrypt 账户邮箱")
    deploy.add_argument("--accept-tos", action="store_true", help="同意 Let's Encrypt 服务条款")
    deploy.add_argument("--cert", help="自备 PEM 证书完整链的绝对路径，需同时传入 --key")
    deploy.add_argument("--key", help="自备 PEM 私钥的绝对路径")
    deploy.add_argument("--acme", action="store_true", help="从自备证书切换到自动签发")
    deploy.add_argument("--mode", choices=("recommended", "lite", "full", "custom"),
                        help="新装推荐 6 个协议（含 NaiveProxy），lite 精简 2 个，full 全部 13 个。升级保留当前协议")
    naive = deploy.add_mutually_exclusive_group()
    naive.add_argument("--naive", action="store_true", help="为现有协议增加 Naive HTTPS 和 QUIC（Mihomo 1.19.36+）")
    naive.add_argument("--no-naive", action="store_true", help="停用 NaiveProxy，删除专用订阅、监听和密码")
    subscription = cmds.add_parser("subscription", help="查看或修改订阅策略，不重启代理核心")
    subscription.add_argument("--plan", action="store_true", help="预览订阅策略和容量，不写入")
    for target in (deploy, subscription):
        target.add_argument("--health-check", metavar="default|off|all|列表",
                            help="订阅后台检查。default 只测推荐协议，off 仅手选，all 测可用节点，或指定 hy2,tuic 等")
        target.add_argument("--probe", choices=p.CHECK_URLS, help="自动组检测网址，默认 google")
        target.add_argument("--hy2-client", choices=("auto", "fixed"),
                            help="Clash 的 HY2 端口。auto 跟随服务端跳跃设置，fixed 只用主端口。保留服务端规则")
        target.add_argument("--ads", choices=("on", "off"), help="订阅广告过滤，默认开启")
        target.add_argument("--allow-domain", action="append", default=[], metavar="域名",
                            help="添加广告过滤例外，包括子域名，匹配后交给 OneVPN 组。可重复指定")
        target.add_argument("--remove-domain", action="append", default=[], metavar="域名",
                            help="撤销广告过滤例外。可重复指定")
        target.add_argument("--clear-allowlist", action="store_true", help="清空广告过滤例外")
    deploy.add_argument("--only", help="自定义协议，用逗号分隔。all 表示全部。支持 " + ",".join(p.PROTOCOLS))
    deploy.add_argument("--port", action="append", default=[], metavar="NAME=PORT",
                        help="固定指定端口，如 --port web=7443。新装节点随机分配，订阅优先 TCP 443")
    hop = deploy.add_mutually_exclusive_group()
    hop.add_argument("--hy2-hop", metavar="auto|START-END", help="新装自动选择 8 个连续 HY2 跳跃端口，需 nft 和云端放行")
    hop.add_argument("--no-hy2-hop", action="store_true", help="关闭受管跳跃，保留固定 HY2 端口")
    deploy.add_argument("--no-http3", action="store_true", help=argparse.SUPPRESS)
    deploy.add_argument("--ufw", action="store_true", help="给已启用的 UFW 添加所需入站规则")
    deploy.add_argument("--egress", choices=p.EGRESS, help="明确指定出口，升级默认保留原策略。单栈不可用时停止")
    tuning = deploy.add_mutually_exclusive_group()
    tuning.add_argument("--no-bbr", action="store_true", help="本次不调整 TCP 和内核")
    tuning.add_argument("--bbr", choices=("auto", "system", "v3"), default="auto",
                        help="默认保留系统内核。system 跳过选项菜单，v3 主动进入预检，换核需交互确认")
    family = cmds.add_parser("egress", help="查看或切换代理出口，不修改服务器的 SSH 和网卡")
    family.add_argument("family", choices=p.EGRESS, nargs="?")
    boot = cmds.add_parser("kernel", help="BBRv3 预检、安装、启动确认和回退")
    boot.add_argument("operation", choices=("plan", "install", "confirm", "status", "rollback"))
    deploy.add_argument("--cache", help="从指定目录读取已下载的三个官方 tar.gz 包")
    deploy.add_argument("--plan", action="store_true", help="只读预检，已知阻断条件返回非零退出码。请用 root 核对升级")
    udp = deploy.add_mutually_exclusive_group()
    udp.add_argument("--udp-tuning", action="store_true", help="显式尝试提高不足的 UDP Socket 上限")
    udp.add_argument("--no-udp-tuning", action="store_false", dest="udp_tuning", help="保留现有上限（默认）")
    deploy.set_defaults(udp_tuning=False)
    perf = cmds.add_parser("performance", help="查看性能状态、调整 UDP 上限或恢复未完成的调整")
    perf.add_argument("operation", choices=("apply", "restore", "status"), default="status", nargs="?")
    perf.add_argument("--plan", action="store_true", help="只读预览，不执行恢复。restore 可重试中断的恢复")
    diag = cmds.add_parser("diagnose", help="被动采样 UDP 计数，可选多目标测速")
    probes = diag.add_mutually_exclusive_group()
    probes.add_argument("--speed", action="store_true", help="主动测试 VPS 出口，访问 Google、Cloudflare、Apple，含 1 MiB 下载")
    probes.add_argument("--connectivity", action="store_true", help="检查本机订阅和两个 204 目标，不下载测速文件")
    diag.add_argument("--duration", type=int, default=5, metavar="秒", help="1 到 300 秒，默认 5")
    node = cmds.add_parser("rotate-node", help="轮换单个节点的认证信息，保留订阅地址")
    node.add_argument("node", choices=p.PROTOCOLS)
    device = cmds.add_parser("device", help="独立设备订阅，不增开端口")
    device.add_argument("operation", choices=("list", "add", "url", "rotate", "remove"))
    device.add_argument("name", nargs="?")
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
    group = set(nodes)
    label = ("精简" if group == set(p.LITE) else
             "推荐" if group in (set(p.RECOMMENDED), set(p.BETA_RECOMMENDED)) else
             "完整" if group in (set(p.NODES), set(p.PROTOCOLS)) else "自定义")
    if "naive" in group:
        return f"{label}模式（{len(group)} 个协议，{len(group) + 1} 个节点）"
    return f"{label}模式（{len(nodes)} 个节点）"


def ask_custom():
    print("\n可用协议")
    choices = {}
    for i, name in enumerate(CUSTOM_ORDER, 1):
        choices[str(i)] = name
        print(f"  {i:2}  {p.PROTOCOLS[name]}")
    while True:
        reply = input("输入协议编号，用空格或逗号隔开，例如 1,2 > ").strip()
        nodes = [choices.get(s, s) for s in re.split(r"[,，\s]+", reply)]
        if (all(n in p.PROTOCOLS for n in nodes) and len(nodes) == len(set(nodes))
                and any(n in p.NODES for n in nodes)):
            return nodes
        print("请至少选择一个常规协议，不要重复。按 Ctrl+C 可取消。")


def select_nodes(args, old):
    if args.only is not None:
        if args.mode in ("lite", "full", "recommended") or (args.mode == "custom" and args.only == "all"):
            raise ValueError("请单独使用 --mode 或 --only 协议列表。")
        return list(p.PROTOCOLS) if args.only == "all" else [n.strip() for n in args.only.split(",")]
    mode = args.mode
    interactive = not args.plan and sys.stdin.isatty()
    if mode is None and interactive and not (args.accept_tos or args.cert or args.port or args.acme
                                              or args.naive or args.no_naive):
        choices = {"1": "lite", "2": "recommended", "3": "custom"}
        print("\n选择安装模式")
        print("  1  精简 " + "、".join(p.NODES[name][2] for name in p.LITE))
        print("  2  推荐" + ("" if old else "（默认）") + " " + "、".join(p.PROTOCOLS[n] for n in p.BETA_RECOMMENDED))
        print(f"  3  自定义 从全部 {len(p.PROTOCOLS)} 个协议中选择")
        if old:
            current = p.protocols(old)
            print("  4  保留当前协议（默认）  " + mode_summary(current) + "  " + "、".join(current))
            choices["4"] = None
        print("NaiveProxy 提供 HTTPS 和 QUIC，仅新版订阅包含，需 Mihomo 1.19.36+。")
        while True:
            hint = "保留当前协议" if old else "使用推荐模式"
            answer = input(f"输入 {'、'.join(choices)}，回车{hint} > ").strip() or ("4" if old else "2")
            if answer in choices:
                mode = choices[answer]
                break
            print("请输入有效的编号，或直接回车。")
    if mode == "custom":
        if not interactive:
            raise ValueError("自定义模式需要选择协议，请使用 --only hy2,reality 等。")
        return ask_custom()
    if mode == "full":
        return list(p.PROTOCOLS)
    if mode == "lite":
        return list(p.LITE)
    if mode == "recommended" or not old:
        return list(p.BETA_RECOMMENDED)
    # A stale flag without a listener must not open a new port on upgrade.
    return p.protocols(old) if old.get("naive_port") else list(old["nodes"])


def fixed_ports(args):
    return {item.split("=")[0] for item in args.port}


def interface_addresses():
    """Match a route's source to an up, non-loopback interface. NAT addresses count."""
    try:
        data = subprocess.run(["ip", "-j", "address", "show", "up"], check=True,
                              capture_output=True, text=True, timeout=4)
        addresses = {}
        for link in json.loads(data.stdout):
            flags = link.get("flags", [])
            if ("UP" not in flags or "LOOPBACK" in flags or
                    link.get("operstate", "UNKNOWN") not in ("UP", "UNKNOWN")):
                continue
            for item in link.get("addr_info", []):
                if (item.get("scope") != "global" or item.get("tentative") or
                        item.get("dadfailed") or item.get("valid_life_time") == 0):
                    continue
                addr = ipaddress.ip_address(item["local"])
                if not (addr.is_loopback or addr.is_link_local or addr.is_unspecified or addr.is_multicast):
                    addresses[addr] = link["ifname"]
        return addresses
    except (OSError, subprocess.SubprocessError, ValueError, KeyError, TypeError, AttributeError):
        return None


def family_probe(family, addresses):
    """UDP connect selects a route and a source locally, without sending a probe packet."""
    version = socket.AF_INET6 if family == "ipv6" else socket.AF_INET
    number = 6 if family == "ipv6" else 4
    if addresses is not None and not any(addr.version == number for addr in addresses):
        if family == "ipv6" and (kernel.text("/proc/sys/net/ipv6/conf/all/disable_ipv6") == "1"
                                 or not Path("/proc/net/if_inet6").exists()):
            return False, "系统已禁用或不支持 IPv6"
        return False, "已启用的网卡没有可用地址"
    uncertain = False
    for target in p.resolvers(family):
        try:
            with socket.socket(version, socket.SOCK_DGRAM) as sock:
                sock.connect((target, 443))
                addr = ipaddress.ip_address(sock.getsockname()[0].split("%")[0])
            if addr.version != number or addr.is_unspecified or addr.is_loopback or addr.is_link_local:
                continue
            if addresses is None:
                return True, "有本地路由，无法核对网卡"
            if addr in addresses:
                return True, addresses[addr] + " 有可用地址与路由"
        except OSError as exc:
            if exc.errno not in (errno.ENETUNREACH, errno.EHOSTUNREACH, errno.EAFNOSUPPORT, errno.EADDRNOTAVAIL):
                uncertain = True
    if uncertain:
        return None, "无法确认出口路由，请核对权限与网卡"
    return False, "未检测到可用出口路由"


def network_status():
    addresses = interface_addresses()
    result = {}
    print("\n本机网卡与路由检测（不向外发送测试流量）")
    for family, label in (("ipv4", "IPv4"), ("ipv6", "IPv6")):
        usable, reason = family_probe(family, addresses)
        result[family] = usable
        print(f"  {label}  {reason}")
    return result


@dataclass(frozen=True)
class EgressPlan:
    previous: Optional[str]
    target: str
    detected: tuple
    unknown: tuple
    effective: tuple
    reason: str
    needs_choice: bool


def egress_plan(previous, override, available):
    """Only an explicit override may change an existing restriction."""
    target = override or previous or "dual"
    if target not in p.EGRESS or (previous is not None and previous not in p.EGRESS):
        raise ValueError("无法识别代理出口，请先核对原配置。")
    families = ("ipv4", "ipv6")
    detected = tuple(k for k in families if available.get(k) is True)
    unknown = tuple(k for k in families if available.get(k) is None)
    effective = tuple(k for k in detected if target in ("dual", k))
    reason = ""
    if not effective:
        if target == "dual":
            reason = "无法确认任何可用出口" if unknown else "IPv4 和 IPv6 出口均不可用"
        else:
            reason = p.EGRESS[target] + ("，路由未确认" if target in unknown else "，当前没有可用出口路由")
    needs_choice = bool(reason and detected and not override and previous in families)
    return EgressPlan(previous, target, detected, unknown, effective, reason, needs_choice)


def describe_egress(plan):
    def labels(items):
        return "、".join(k.replace("ip", "IP") for k in items) or "无"
    print("原出口策略", plan.previous or "未安装", "  目标策略", plan.target)
    print("当前网卡可用", labels(plan.detected), "  未确认", labels(plan.unknown),
          "  策略允许且当前可用", labels(plan.effective))
    if plan.reason:
        print("出口检查未通过，本次不能继续。", plan.reason, "。保留原配置。", sep="")
        if plan.needs_choice:
            print(f"请恢复原路由，或明确选择 --egress {plan.detected[0]} 或 --egress dual。")
        else:
            print("请先核对网卡、出口路由或显式指定的 --egress。")
    else:
        print("出口检查通过，无需重新选择。")


def choose_egress(default, available=None):
    if available is None:
        available = network_status()
    print("\n选择代理访问网站时使用的出口。保留 SSH、订阅与节点入口。")
    plan = egress_plan(default, None, available)
    usable = plan.detected
    if not usable:
        print("未检测到可用出口。请检查网卡与路由，保留当前出口设置。")
        return default
    if len(usable) == 1:
        only = usable[0]
        good, other = ("IPv4", "IPv6") if only == "ipv4" else ("IPv6", "IPv4")
        restrict = default == only
        if plan.needs_choice:
            print(f"原出口 {default} 当前不可用或未确认。")
            print("  1  保留原策略并取消本次升级（默认）")
            print(f"  2  明确切换至仅 {good}")
            print("  3  恢复双栈策略，允许两种地址族")
            while True:
                answer = input("输入 1、2、3，回车取消升级 > ").strip()
                if answer in ("", "1"):
                    return default
                if answer in ("2", "3"):
                    return only if answer == "2" else "dual"
                print("请输入有效编号。")
        print(f"仅检测到 {good} 出口。双栈允许日后恢复的 {other}，单栈会持续限制代理出口。")
        while True:
            prompt = "[Y/n]" if restrict else "[y/N]"
            reply = input(f"是否禁用 {other} 代理出口，仅使用 {good}？{prompt} ").strip().lower()
            if not reply:
                return only if restrict else "dual"
            if reply in ("是", "y", "yes"):
                return only
            if reply in ("否", "n", "no"):
                return "dual"
            print("请输入 y 或 n。")
    choices = dict(enumerate(p.EGRESS, 1))
    for i, name in choices.items():
        print(f"  {i}  {p.EGRESS[name]}" + ("（默认）" if name == default else ""))
    while True:
        answer = input("输入 1、2、3，回车使用默认出口 > ").strip()
        if not answer:
            return default
        if answer in ("1", "2", "3"):
            return choices[int(answer)]
        print("请输入有效编号。")


def check_egress(family):
    if family != "dual":
        usable, reason = family_probe(family, interface_addresses())
        if not usable:
            raise ValueError(f"服务器没有可用的 {family.upper()} 出口路由（{reason}），保留现有配置。")


def allow_domain(value):
    domain = p.clean_host(value)
    if p.is_ip(domain):
        raise ValueError("广告过滤例外请使用域名，不支持 IP 地址。")
    return domain


def set_policy(args, cfg):
    if args.health_check is not None:
        policy = args.health_check.strip().lower()
        if policy == "default":
            cfg.pop("health_check", None)
        elif policy in ("all", "off"):
            cfg["health_check"] = policy
        else:
            keys = [k.strip() for k in policy.split(",")]
            if len(set(keys)) != len(keys) or not all(k in p.protocols(cfg) and k in p.PROTOCOLS for k in keys):
                raise ValueError("--health-check 请使用 default、off、all 或不重复的已启用协议，例如 hy2,tuic。")
            if "https" in keys and len(p.protocols(cfg)) > 1:
                raise ValueError("HTTPS CONNECT 仅支持 TCP，混合订阅不能将它加入自动检查组。")
            cfg["health_check"] = ",".join(keys)
    if args.probe == "google":
        cfg.pop("probe", None)
    elif args.probe:
        cfg["probe"] = args.probe
    if args.hy2_client == "auto":
        cfg.pop("hy2_client", None)
    elif args.hy2_client == "fixed":
        if "hy2" not in cfg["nodes"]:
            raise ValueError("请先启用 hy2，再设置订阅的 HY2 端口。")
        cfg["hy2_client"] = "fixed"
    if args.ads == "on":
        cfg.pop("ads", None)
    elif args.ads == "off":
        cfg["ads"] = False
    add = set(map(allow_domain, args.allow_domain))
    remove = set(map(allow_domain, args.remove_domain))
    if add & remove or (remove and args.clear_allowlist):
        raise ValueError("请勿同时添加和移除同一域名，清空例外时无需指定移除项。")
    domains = set() if args.clear_allowlist else set(map(allow_domain, cfg.get("allow_domains", ())))
    domains = (domains - remove) | add
    if len(domains) > 64:
        raise ValueError("最多设置 64 个广告过滤例外域名。")
    if domains:
        cfg["allow_domains"] = sorted(domains)
    else:
        cfg.pop("allow_domains", None)


def check_params(args, old):
    cfg = copy.deepcopy(old or {"ports": p.PORTS})
    for legacy in ("web_h3", "naive", "naive_port"):
        cfg.pop(legacy, None)
    cfg["egress"] = args.egress or cfg.get("egress", "dual")
    selected = select_nodes(args, old)
    custom = args.mode == "custom" or args.only not in (None, "all")
    if selected.count("naive") > 1 or (custom and args.no_naive and "naive" in selected):
        raise ValueError("NaiveProxy 不能重复选择，也不能同时指定 naive 和 --no-naive。")
    cfg["nodes"] = [n for n in selected if n != "naive"]
    if not cfg["nodes"]:
        raise ValueError("为保留通用订阅，请至少选择一个常规协议，例如 --only reality,naive。")
    if args.naive or ("naive" in selected and not args.no_naive):
        cfg["naive"] = True
    set_policy(args, cfg)
    if args.hy2_hop is not None:
        if "hy2" not in cfg["nodes"]:
            raise ValueError("端口跳跃需要启用 hy2。")
        if args.hy2_hop != "auto":
            cfg["hy2_hop"] = exposure.parse_range(args.hy2_hop)
    elif args.no_hy2_hop or "hy2" not in cfg["nodes"]:
        cfg.pop("hy2_hop", None)
    for item in args.port:
        name, eq, port = item.partition("=")
        if (name not in p.PORTS and name != "naive") or not eq or not port.isdecimal():
            raise ValueError("端口格式错误，请使用 --port reality=8443 等。")
        if name != "web" and name not in p.protocols(cfg):
            raise ValueError(f"本次没有启用 {name}，请去掉对应 --port 或先在 --only 中选择该协议。")
        if name == "naive":
            cfg["naive_port"] = int(port)
        else:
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
    fixed = fixed_ports(args)
    p.bindings(cfg, svc.pending_nodes(cfg, old, fixed) | svc.random_nodes(cfg, old, fixed))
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


def show_hy2_client(cfg):
    if "hy2" not in cfg["nodes"]:
        return
    if cfg.get("hy2_client") == "fixed":
        note = "，服务端保留原跳跃范围，已导入的旧配置仍可使用" if cfg.get("hy2_hop") else ""
        print("Clash HY2  固定主端口（fixed）" + note)
    elif cfg.get("hy2_hop"):
        print("Clash HY2  主端口和跳跃范围（auto）")
    else:
        print("Clash HY2  跟随服务端（auto），当前仅使用主端口")


def show_checks(cfg):
    show_hy2_client(cfg)
    keys = p.checked_nodes(p.protocols(cfg), cfg.get("health_check", "default"))
    if keys:
        print("订阅自动检查  " + "、".join(p.PROTOCOLS[k] for k in keys))
        if "naive" in keys:
            print("Naive HTTPS 和 QUIC 只在 mihomo-naive.yaml 中参与自动检查。")
        print("自动组检测  " + p.check_url(cfg))
    else:
        print("订阅仅手动选择节点，不生成自动检查组。")
    print("广告过滤  " + ("开启" if cfg.get("ads", True) else "关闭"))
    if cfg.get("allow_domains"):
        print("过滤例外" + ("（暂停）" if not cfg.get("ads", True) else "（OneVPN 组）"),
              "、".join(cfg["allow_domains"]))


def show_ports(cfg):
    print(mode_summary(p.protocols(cfg)))
    show_checks(cfg)
    print("代理出口  " + p.EGRESS[cfg.get("egress", "dual")])
    print("\n需要允许的入站端口")
    print(svc.port_summary(cfg))
    if cfg.get("hy2_hop"):
        print("额外放行 UDP 跳跃端口（云安全组）", "%d-%d" % tuple(cfg["hy2_hop"]))
    for (net, port), name in svc.ports_for(cfg).items():
        method = "TLS-ALPN-01" if cfg.get("challenge") == "tls" else "HTTP-01"
        label = {"web": "HTTPS 订阅", "acme": method + " 证书签发与续期"}.get(name)
        if name == "naive":
            label = "Naive HTTPS" if net == "tcp" else "Naive QUIC"
        print(f"  {port:5}/{net}   {name:<9} {label or p.PROTOCOLS[name]}")
    print("请同时检查云安全组与主机防火墙。")


def subscription_links(cfg, token):
    base = p.subscription_base(cfg, token)
    if cfg.get("naive_port"):
        print("推荐订阅（含 Naive HTTPS 和 QUIC，需 Mihomo 1.19.36+）")
        print(base + "mihomo-naive.yaml")
        print("通用订阅和浏览器导入（旧版 Clash、小火箭等，不含 Naive）")
    print(base + "clash.yaml")


def urls(cfg, cred):
    print("\n主链接（含广告过滤） · 请勿分享" if cfg.get("ads", True) else "\n主链接（广告过滤已关闭） · 请勿分享")
    subscription_links(cfg, cred["token"])
    print("用浏览器打开可下载客户端并一键导入，也可直接粘贴到 Clash。")
    if (LIVE / "shadowrocket.yaml").is_file():
        print("小火箭请用 Safari 打开同一链接，点「一键导入」并选用配置。")
    print("再次查看请运行 sudo onevpn url")
    for name in ("wg.conf", "client.ovpn"):
        if (LIVE / name).exists():
            print("原生客户端配置  " + str(LIVE / name))


def policy_requested(args):
    return args.health_check is not None or any(getattr(args, key) for key in POLICY_KEYS[1:])


def policy_install(args):
    """Do not interpret an actual release upgrade as a subscription edit."""
    if not policy_requested(args):
        return False
    defaults = vars(parser().parse_args(["install"]))
    if any(value != defaults[key] for key, value in vars(args).items()
           if key not in (*POLICY_KEYS, "no_bbr", "plan")):
        return False
    return SOURCE == APP or all((APP / name).is_file() and (APP / name).read_bytes() == (SOURCE / name).read_bytes()
                                for name in MODULES)


def subscription(args, previous, cred):
    cfg = copy.deepcopy(previous)
    set_policy(args, cfg)
    show_checks(cfg)
    if not policy_requested(args) and not args.plan:
        return
    if deployment.JOURNAL.exists():
        raise RuntimeError("软件更新尚未提交，须先恢复上次部署。")
    if cfg.get("web_h3") or bool(cfg.get("naive_port")) != bool(cfg.get("naive")):
        raise RuntimeError("检测到旧版监听设置，请先使用新安装包执行完整升级。")
    if args.plan:
        show_capacity(cfg, cred)
    if cfg == previous:
        print("订阅策略未变，无需重启。")
        return
    pem = live_pem()
    files = p.render(cfg, cred, pem["certificate"], pem["key"])
    if (LIVE / "server.json").read_bytes() != files["server.json"].encode("utf-8"):
        raise RuntimeError("代理配置与当前版本不符，请先执行完整升级。")
    if not svc.running_matches(CORE, LIVE, BIN):
        raise RuntimeError("无法确认运行中的核心程序、服务定义或配置与本版一致，请先执行完整升级。")
    if args.plan:
        print("需要加载新配置时只重启订阅服务，保留代理核心、密钥、端口和系统参数。")
        return
    if not svc.active(CORE) or not svc.active(TIMER):
        raise RuntimeError("代理核心或证书定时器未运行，请先执行 sudo onevpn check。")
    exposure.verify()
    activate(cfg, cred, files, web_only=True)
    print("已更新订阅策略，代理核心未重启。请在使用主链接和独立链接的设备上刷新订阅。")


def show_capacity(cfg, cred, *, listing=False):
    pem = live_pem() if (LIVE / "web.json").is_file() else {}
    try:
        sizes, room = p.estimate(cfg, cred, pem)
    except ModuleNotFoundError as exc:
        if exc.name != "yaml" or cred:
            raise
        print("未安装 python3-yaml，暂时无法估算订阅容量。正式安装时会补齐依赖并核验。")
        return
    devices = (cred or {}).get("devices", {})
    if not listing:
        print("预计配置大小  " + "  ".join(f"{name} {size:,} / {p.budget(name):,} 字节"
                                                for name, size in sizes.items()))
    print(f"按当前模板估算，现有 {len(devices)} 台独立设备，还可添加约 {room} 台（最多 32 台）。")
    for name, size in sizes.items():
        if size > p.budget(name):
            warning = f"{name} 预计超过 systemd 凭据预算，请减少独立设备、协议或过滤例外。"
            if not listing:
                raise ValueError(warning)
            print(warning)
        elif p.budget(name) - size < 32768:
            print(f"{name} 接近容量上限，证书长度和设备名可能影响结果。")
    if not listing:
        print("按现有证书或示例长度估算，最终以安装时的实际字节数为准。")


def device(args, cfg, cred):
    devices = cred.setdefault("devices", {})
    name = args.name
    op = args.operation
    if op == "list":
        if name:
            raise ValueError("device list 不接受设备名。")
        print(f"独立设备数量  {len(devices)} / 32")
        print("设备", "、".join(sorted(devices)) or "无")
        for filename, label in (("web.json", "订阅配置"), ("server.json", "服务配置")):
            size = (LIVE / filename).stat().st_size
            budget = p.budget(filename)
            print(f"{label}容量  {size / 1024:.1f} KiB / {p.CREDENTIAL_LIMIT // 1024} KiB"
                  f"  本版可用余量 {max(0, budget - size) / 1024:.1f} KiB")
        show_capacity(cfg, cred, listing=True)
        return
    if not name or not re.fullmatch("[a-zA-Z0-9_-]{1,32}", name):
        raise ValueError("请指定 1–32 位英文字母、数字、下划线或短横线作为设备名。")
    nodes = [n for n in cfg["nodes"] if n in p.DEVICE_NODES]
    if op != "remove" and not nodes:
        raise ValueError("当前协议不支持独立设备身份。请先启用推荐模式或 WireGuard 等协议。")
    if op == "add":
        if name in devices:
            raise ValueError("设备名已存在。")
        slots = set(range(3, 35)) - {v["slot"] for v in devices.values()}
        if not slots:
            raise ValueError("已达到 32 台额外设备的上限。")
        devices[name] = p.new_device(min(slots))
    elif name not in devices:
        raise ValueError("设备不存在。")
    elif op == "remove":
        del devices[name]
    elif op == "rotate":
        devices[name] = p.new_device(devices[name]["slot"])
    if op != "url":
        pem = live_pem()
        p.credentials(cfg["host"], BIN / "sing-box", nodes=p.protocols(cfg), existing=cred)
        activate(cfg, cred, p.render(cfg, cred, pem["certificate"], pem["key"]))
    if op == "remove":
        print("已撤销设备链接和凭据", name)
    else:
        if cfg.get("naive_port"):
            nodes.append("naive")
        print("设备", name, "独立节点", "、".join(nodes))
        print("私密订阅，请勿分享")
        subscription_links(cfg, devices[name]["token"])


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
        mode = 0o755 if root == APP else 0o700
        if root.stat().st_mode & 0o7777 != mode:
            root.chmod(mode)
        if not (root / ".onevpn").is_file():
            (root / ".onevpn").touch(mode=0o600, exist_ok=False)


def managed_files():
    wrapper = f'#!/bin/sh\n{MARKER}\nexec /usr/bin/python3 -EsB {APP}/onevpn.py "$@"\n'
    external = [(CLI, wrapper, 0o755)] + [(UNITS / n, body, 0o644) for n, body in svc.service_files().items()]
    manifest = DATA / "managed.json"
    known = json.loads(manifest.read_text()) if manifest.exists() else {}
    for path, body, mode in external:
        if path.is_symlink() or (path.exists() and path.read_text(encoding="utf-8") != known.get(str(path), body)):
            raise RuntimeError(f"受管文件已定制，请先备份并核对 {path}。")
    return external + [(manifest, json.dumps({str(path): body for path, body, _ in external}), 0o600)]


def install_files(binaries):
    """Prepare the complete file list before replacing anything in the running installation."""
    CLI.parent.mkdir(parents=True, exist_ok=True, mode=0o755)
    BIN.mkdir(exist_ok=True)
    BIN.chmod(0o755)
    files = []
    for name in release.PACKAGES:
        for suffix in ("", ".sha256"):
            files.append((BIN / (name + suffix), binaries / (name + suffix), None))
    for name in MODULES:
        code = (SOURCE / name).read_text(encoding="utf-8")
        compile(code, name, "exec")
        files.append((APP / name, code, 0o644))
    return files + managed_files()


def read_state():
    if not LIVE.exists():
        if LIVE.is_symlink():
            raise RuntimeError("current 指向的配置已丢失，请先恢复备份。")
        return None, None
    state = json.loads((LIVE / "state.json").read_text(encoding="utf-8"))
    if state.get("schema", 1) != 1:
        raise RuntimeError("配置格式不受当前版本支持，请使用与原安装匹配的版本。")
    return state["settings"], state["credentials"]


def live_pem():
    web = json.loads((LIVE / "web.json").read_text(encoding="utf-8"))
    return web["apps"]["tls"]["certificates"]["load_pem"][0]


def expiry(pem):
    result = subprocess.run(["openssl", "x509", "-noout", "-enddate"], input=pem,
                            text=True, capture_output=True, check=True)
    return result.stdout.strip().split("=", 1)[-1]


def activate(cfg, cred, files, install=False, web_only=False, retired=(), enable_bbr=False,
             binaries=BIN, udp=None):
    candidate = Path(tempfile.mkdtemp(prefix="set-", dir=DATA))
    try:
        if not install:
            for name in ("hop.json", "ufw.json"):
                if (LIVE / name).exists():
                    files[name] = (LIVE / name).read_text()
        for name, body in files.items():
            deployment.atomic(candidate / name, body)
        state = json.dumps({"schema": 1, "settings": cfg, "credentials": cred}, indent=2)
        deployment.atomic(candidate / "state.json", state)
        if "web.json" in files:
            leaf = json.loads(files["web.json"])["apps"]["tls"]["certificates"]["load_pem"][0]["certificate"]
            deployment.verify_chain(cfg["host"], leaf)
        svc.validate(candidate, binaries)
        reuse_core = install and not udp and svc.running_matches(CORE, candidate, binaries)
        reuse_web = ((install or web_only) and svc.running_matches(WEB, candidate, binaries)
                     and svc.active(svc.DOWNLOAD_SOCKET))
        if install:
            print("候选程序及配置校验通过，正在准备更新…", flush=True)
        log = deployment.prepare(candidate, install_files(binaries) if install else [], udp, web_only=web_only)
        changed = {Path(item["target"]) for item in log.get("files", ())}
        reuse_core = reuse_core and not changed.intersection({BIN / "sing-box", UNITS / CORE})
        reuse_web = reuse_web and not changed.intersection({BIN / "caddy", UNITS / WEB, APP / "downloads.py",
                                                            UNITS / svc.DOWNLOAD_SOCKET, UNITS / svc.DOWNLOAD_SERVICE})
        deployment.publish(log)
        if "network" in log:
            exposure.transition(*log["network"])
        if udp:
            performance.apply(udp, log["udp_id"])
        deployment.switch_to(candidate)
        if not reuse_web:
            svc.ctl("restart", WEB)
        if not web_only and not reuse_core:
            svc.ctl("restart", CORE)
        if install:
            if reuse_core:
                print("核心程序、服务定义和运行配置一致，保留代理进程。")
            if reuse_web:
                print("订阅服务及运行配置一致，保留 HTTPS 进程。")
            print("正在自检本机端口和 HTTPS 订阅…", flush=True)
        svc.health(cfg, cred["token"], retired=retired)
        if cred.get("devices"):
            verify_devices(cfg, cred)
        if install:
            svc.ctl("enable", WEB, CORE, TIMER)
            svc.ctl("restart", TIMER)
        if install and not svc.active(svc.DOWNLOAD_SOCKET):
            raise RuntimeError("客户端下载套接字未运行。")
        for unit in (WEB, CORE, TIMER):
            if not svc.active(unit):
                raise RuntimeError(f"{unit} 未运行。")
            if install:
                svc.ctl("is-enabled", "--quiet", unit)
        exposure.verify()
        deployment.close()
    except BaseException:
        if not deployment.recover():
            deployment.clear()
            if candidate.exists() and candidate != LIVE.resolve():
                shutil.rmtree(candidate)
        raise
    if install and enable_bbr:
        bbr.enable()


def verify_devices(cfg, cred):
    pem = live_pem()
    config, proxies = p.server_and_clients(cfg, cred, pem["certificate"], pem["key"])
    for _, token, docs in p.device_profiles(cfg, cred, pem["certificate"], pem["key"], config, proxies):
        svc.verify_web(cfg, token, docs)


def firewall(cfg, ports):
    # Prepare intent only. Mutations happen under the deployment journal.
    return exposure.plan(cfg, ports, add=True)


def uninstall():
    kernel.check_uninstall()
    check_owned()
    managed_files()
    exposure.transition(exposure.load(LIVE), {})
    for name in ("hop.json", "ufw.json"):
        (LIVE / name).unlink(missing_ok=True)
    performance.restore()
    svc.ctl("disable", "--now", TIMER, CORE, WEB)
    svc.ctl("stop", RENEW, check=False)
    svc.ctl("stop", svc.DOWNLOAD_SOCKET, svc.DOWNLOAD_SERVICE)
    svc.ctl("clean", "--what=cache", svc.DOWNLOAD_SERVICE)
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


def previous_ports(previous):
    if not previous:
        return set()
    ports = set(svc.ports_for(previous))
    # Account for the old listener only when reporting and checking retired ports.
    if previous.get("web_h3"):
        ports.add(("udp", previous["ports"]["web"]))
    return ports


def hop_ports(cfg):
    span = (cfg or {}).get("hy2_hop")
    return set(range(span[0], span[1] + 1)) if span else set()


def hop_changes(previous, cfg):
    """Cloud rules also cover forwarded UDP and may still serve another listener."""
    before, after = hop_ports(previous), hop_ports(cfg)
    old_udp = before | {n for net, n in previous_ports(previous) if net == "udp"}
    new_udp = after | {n for net, n in svc.ports_for(cfg) if net == "udp"}
    return after - old_udp, (before | after) & old_udp & new_udp, before - new_udp


def ranges(ports):
    groups = []
    for n in sorted(ports):
        if groups and groups[-1][1] + 1 == n:
            groups[-1][1] = n
        else:
            groups.append([n, n])
    return ",".join(str(a) if a == b else f"{a}-{b}" for a, b in groups) or "无"


def show_hop_changes(previous, cfg):
    if hop_ports(previous) or hop_ports(cfg):
        add, keep, retire = hop_changes(previous, cfg)
        print(f"云安全组 UDP 跳跃范围  新增 {ranges(add)}  保留 {ranges(keep)}  可核对撤销 {ranges(retire)}")
        if retire:
            print("请在客户端刷新订阅、确认其他服务也不需要后再撤销旧范围。")


def changes(args, previous, cfg, protected=()):
    before = set(p.protocols(previous)) if previous else set()
    after = set(p.protocols(cfg))
    old_ports = previous_ports(previous)
    new_ports = set(svc.ports_for(cfg))
    if previous:
        print("当前", mode_summary(before), "、".join(p.protocols(previous)))
    for label, names in (("新增", after-before), ("保留", after & before), ("停用", before-after)):
        print(label + "协议", "、".join(k for k in p.PROTOCOLS if k in names) or "无")
    old_usage = old_ports | {("udp", n) for n in hop_ports(previous)}
    new_usage = new_ports | {("udp", n) for n in hop_ports(cfg)}
    print("新增端口", svc.format_ports(new_ports - old_usage) or "无")
    print("停用端口", svc.format_ports(old_ports - new_usage) or "无")
    show_hop_changes(previous, cfg)
    print("出口", p.EGRESS[previous.get("egress", "dual")] if previous else "未安装", "→", p.EGRESS[cfg["egress"]])
    print("TCP 拥塞控制", bbr.current(), "→", "保留系统设置" if args.no_bbr else
          "使用系统内核 BBR（保留自定义算法）" if args.bbr == "system" else
          "预检 BBRv3，换核需单独确认" if args.bbr == "v3" else
          "沿用当前内核，尝试将 CUBIC 调整为 BBR")
    values, note = performance.plan(cfg, protected) if args.udp_tuning else ({}, "保留系统设置")
    print("UDP Socket 上限", note)
    return values


def inspect_performance(args):
    if args.action == "diagnose" or args.operation == "status":
        performance.notice()
    elif args.plan:
        performance.notice(deployment_only=True)
    try:
        cfg, cred = read_state()
        cfg = cfg or {}
        state = kernel.read_state()
        managed = "是" if state.get("version") == platform.release() else "否"
    except (OSError, ValueError, RuntimeError):
        cfg, managed = {}, performance.UNKNOWN
    if not cfg:
        print("无法读取已有配置，仅显示可见的系统信息。")
    if args.action == "diagnose":
        if not 1 <= args.duration <= 300:
            raise ValueError("采样时长需在 1 到 300 秒之间。")
        performance.diagnose(cfg, args.duration)
        if args.speed:
            performance.speed(cfg.get("egress", "dual") if cfg else None)
        if args.connectivity:
            if not cfg:
                raise RuntimeError("无法确认本机订阅和出口设置，已跳过联网检查。")
            try:
                svc.health(cfg, cred["token"], seconds=2)
                print("本机监听、TLS 和订阅检查通过。")
                local = True
            except (RuntimeError, OSError, ValueError, subprocess.SubprocessError) as exc:
                print(f"本机监听、TLS 或订阅异常（{type(exc).__name__}），请运行 sudo onevpn check。")
                local = False
            active = bool(p.checked_nodes(p.protocols(cfg), cfg.get("health_check", "default")))
            ok = performance.connectivity(cfg.get("egress", "dual"), p.check_url(cfg) if active else None)
            if cfg.get("hy2_hop") and cfg.get("hy2_client") != "fixed":
                print("出口检测不经过客户端的 HY2 跳跃。若长连接周期性中断，可执行 "
                      "sudo onevpn subscription --hy2-client fixed 并刷新订阅，改用 auto 可恢复。")
            if not local or not ok:
                raise RuntimeError("部分检查未通过，请按上面的分项结果排查。")
    elif args.operation == "status":
        network_status()
        performance.status(cfg, managed)
    elif args.operation == "restore":
        performance.restore(args.plan)
    else:
        protected = set()
        if not args.plan and not performance.recover(protected):
            raise RuntimeError("无法安全应用 UDP 参数，未覆盖已有设置。")
        values, note = performance.plan(cfg, protected)
        print("UDP Socket 上限", note)
        if not args.plan and values:
            if not performance.apply(values):
                raise RuntimeError("UDP 调整没有提交，请核对当前状态。")
            print("现有连接不变。如需重新创建监听套接字，可在方便中断连接时运行 onevpn restart。")


def staging():
    return tempfile.TemporaryDirectory(prefix=".incoming-", dir=APP)


def execute(args):
    with contextlib.ExitStack() as resources:
        return execute_command(args, resources)


def install_plan(args, previous, limited=False, credentials=None):
    trial = not limited and kernel.read_state().get("phase") == "trial"
    if trial and not args.plan:
        raise RuntimeError("内核试启动待确认，请先确认或回退，再更新软件。")
    cfg = check_params(args, previous)
    if cfg.get("naive"):
        print("启用 NaiveProxy（HTTPS 和 QUIC）。Mihomo 1.19.36+ 请使用 mihomo-naive.yaml，原链接仍可用。")
    elif previous and previous.get("naive_port"):
        print("将停用 NaiveProxy，移除独立订阅、监听和专用密码。通用订阅和独立设备链接沿用。")
    if (previous and "reality" in previous["nodes"] and "reality" in cfg["nodes"]
            and p.is_ip(previous["host"]) and (LIVE / "server.json").is_file()):
        old = json.loads((LIVE / "server.json").read_text(encoding="utf-8"))
        if any(n.get("tag") == "reality" and n.get("tls", {}).get("server_name") == "onevpn.invalid"
               for n in old.get("inbounds", ())):
            print("从旧版纯 IP 部署升级时，REALITY 握手名称会改变。升级后请在所有设备刷新订阅，单独导入的节点请重新导入。")
    interactive = not args.plan and sys.stdin.isatty() and not (args.accept_tos or args.cert or args.acme or args.port)
    if limited:
        print("权限受限，未读取已有安装。按全新安装预览，无法确认升级条件。请用 sudo bash OneVPN.sh --plan 核对升级。")
        return cfg, interactive
    previous_family = previous.get("egress", "dual") if previous else None
    available = network_status()
    decision = egress_plan(previous_family, args.egress, available)
    if (not args.plan and not args.egress and sys.stdin.isatty() and
            (decision.needs_choice or (interactive and args.mode is None and args.only is None))):
        answer = choose_egress(decision.target, available)
        if answer != decision.target:
            decision = egress_plan(previous_family, answer, available)
    cfg["egress"] = decision.target
    describe_egress(decision)
    if decision.reason:
        if not args.plan:
            raise ValueError(f"{decision.reason}，已停止安装或升级，保留原配置。")
        return None, interactive
    if trial:
        raise RuntimeError("内核试启动待确认，确认或回退之前无法升级。")
    if args.plan and deployment.JOURNAL.exists():
        raise RuntimeError("软件更新尚未提交，须先恢复上次部署。")
    if credentials and credentials.get("devices") and not set(cfg["nodes"]).intersection(p.DEVICE_NODES):
        raise ValueError("当前选择会使已有设备订阅全部失效。请保留至少一个支持独立身份的协议。")
    svc.preflight(cfg, previous, fixed_ports(args), credentials)
    if ("hy2" in cfg["nodes"] and not cfg.get("hy2_hop") and not args.no_hy2_hop
            and (previous is None or args.hy2_hop == "auto")):
        try:
            span = svc.random_hop(cfg)
            # Check nft support without touching host rules. Explicit requests must succeed.
            probe = {"range": span, "port": cfg["ports"]["hy2"], "tag": "OneVPN-" + secrets.token_hex(8)}
            exposure.redirect(None, probe, preview=True)
        except (RuntimeError, OSError, subprocess.SubprocessError) as exc:
            if args.hy2_hop == "auto":
                raise
            print(f"无法自动启用 HY2 跳跃（{exc}），仅使用主端口。")
        else:
            cfg["hy2_hop"] = span
            print("自动选择 HY2 跳跃范围，请在云安全组额外放行 UDP %d-%d。" % tuple(span))
    print("订阅和下载使用 HTTPS（HTTP/2，兼容 HTTP/1.1），网页仅监听 TCP。")
    if args.plan:
        exposure.plan(cfg, svc.ports_for(cfg), args.ufw, preview=True)
        show_capacity(cfg, credentials)
    return cfg, interactive


def execute_command(args, resources):
    binaries = BIN
    if args.action in ("performance", "diagnose"):
        inspect_performance(args)
        return
    op = args.action
    if op == "status":
        performance.notice()
    limited = op == "install" and args.plan and (not sys.platform.startswith("linux") or os.geteuid() != 0)
    previous, cred = (None, None) if limited else read_state()
    if op == "kernel":
        kernel.command(args.operation, previous is not None)
        return
    if op == "uninstall":
        uninstall()
        return
    if previous and (op == "subscription" or (op == "install" and policy_install(args))):
        return subscription(args, previous, cred)
    retired = set()
    udp = {}
    if op == "install":
        cfg, interactive = install_plan(args, previous, limited, cred)
        if cfg is None:
            return 1
        if args.plan:
            if not limited:
                performance.notice()
            if limited:
                print(mode_summary(p.protocols(cfg)))
                show_checks(cfg)
                print("随机端口须在目标服务器以 root 预览。订阅优先 TCP 443，保留证书验证端口。")
                print("启用协议  " + "、".join(p.PROTOCOLS[n] for n in p.protocols(cfg)))
                print("TCP 拥塞控制", "保留系统设置" if args.no_bbr else
                      "预检 BBRv3，换核需单独确认" if args.bbr == "v3" else "默认保留当前内核，尝试启用系统 BBR")
                return
            show_ports(cfg)
            changes(args, previous, cfg)
            print("出口和端口预检通过，可以继续安装或升级。")
            return
        print("代理出口  " + p.EGRESS[cfg["egress"]])
        print("OneVPN  ·  " + mode_summary(p.protocols(cfg)) + "  ·  默认" + p.check_label(cfg))
        show_checks(cfg)
        if not args.no_bbr:
            print("自检后优先启用内核已有的 BBR。另装 BBRv3 内核需通过预检并单独确认。")
        print("启用协议  " + "、".join(p.PROTOCOLS[n] for n in p.protocols(cfg)))
        if not p.is_ip(cfg["host"]):
            socket.getaddrinfo(cfg["host"], None, type=socket.SOCK_STREAM)
        old_ports = previous_ports(previous)
        ports = set(svc.ports_for(cfg))
        retired = old_ports - ports
        if cfg.get("challenge") == "tls":
            print("已为证书签发和续期预留 TCP 443，订阅使用 TCP " + str(cfg["ports"]["web"]) + "。")
        print("请在云安全组放行  " + svc.port_summary(cfg), flush=True)
        network_docs = firewall(cfg, ports) if args.ufw else exposure.plan(
            cfg, ports, interactive=not args.accept_tos and sys.stdin.isatty())
        protected = set()
        performance.recover(protected)
        udp = changes(args, previous, cfg, protected)
        binaries = Path(resources.enter_context(staging()))
        release.install_bins(binaries, args.cache, reuse=BIN)
        temporary = exposure.challenge_rules(svc.ports_for(cfg), network_docs)
        if temporary:
            resources.enter_context(deployment.challenge(temporary))
    elif not previous:
        raise RuntimeError("尚未安装，请先运行 sudo bash OneVPN.sh。")
    else:
        cfg = previous

    if op == "device":
        device(args, cfg, cred)
    elif op == "egress":
        if args.family is None:
            network_status()
            print("当前代理出口  " + p.EGRESS[cfg.get("egress", "dual")])
            return
        check_egress(args.family)
        cfg["egress"] = args.family
        pem = live_pem()
        files = p.render(cfg, cred, pem["certificate"], pem["key"])
        activate(cfg, cred, files)
        print("代理出口  " + p.EGRESS[args.family] + "。请刷新订阅或重新导入原生配置。")
    elif op == "url":
        urls(cfg, cred)
    elif op == "ports":
        show_ports(cfg)
    elif op in ("status", "check", "restart"):
        if op == "restart":
            svc.ctl("restart", WEB, CORE)
        print(f"{cfg['host']}  ·  {mode_summary(p.protocols(cfg))}")
        print("代理出口  " + p.EGRESS[cfg.get("egress", "dual")])
        kernel.status()
        print(svc.port_summary(cfg))
        show_hy2_client(cfg)
        units = {unit: svc.active(unit) for unit in (CORE, WEB, TIMER, svc.DOWNLOAD_SOCKET)}
        for unit, active in units.items():
            print(("运行中  " if active else "未运行  ") + unit)
        issue = renewal.report(DATA, cfg, expiry(live_pem()["certificate"]), RENEW)
        if issue:
            print(issue)
        if "ovpn" in cfg["nodes"]:
            print("OpenVPN 证书到期  " + expiry(cred["ovpn"]["client.crt"]))
        if op != "status":
            svc.validate(LIVE)
            svc.health(cfg, cred["token"])
            exposure.verify()
            if cred.get("devices"):
                verify_devices(cfg, cred)
            missing = [unit for unit, active in units.items() if not active]
            if missing:
                raise RuntimeError("服务或套接字未运行，请检查 " + "、".join(missing))
            if issue:
                raise RuntimeError("当前本机 TLS 和订阅可用，但证书续期检查异常。")
            print("本机检查通过，包含配置、端口归属、TLS 证书、订阅内容与无效令牌。")
    else:
        if op in ("rotate-all", "rotate-link", "rotate-node"):
            old_pem = live_pem()
            cert, key = old_pem["certificate"], old_pem["key"]
        else:
            cert, key = certs.obtain(cfg, binaries / "lego", DATA / "acme")
            if op == "install":
                print("TLS 证书和私钥已就绪，正在生成并校验节点配置…", flush=True)
        if op == "rotate-all":
            devices = {name: p.new_device(item["slot"]) for name, item in cred.get("devices", {}).items()}
            cred = None
        if op == "rotate-node":
            if args.node not in p.protocols(cfg):
                raise ValueError("该节点未启用。")
            p.forget_node(cred, args.node)
        if op == "rotate-link":
            cred["token"] = secrets.token_urlsafe(32)
        if cred and previous["host"] != cfg["host"]:
            # Never reuse an old OpenVPN server identity under a new hostname.
            cred.pop("ovpn", None)
            if "ovpn" in cfg["nodes"]:
                print("域名或 IP 变更，正在重新生成 OpenVPN 专用证书。")
        elif (cred and op not in ("rotate-link", "rotate-node") and "ovpn" in cfg["nodes"] and "ovpn" in cred
              and certs.ovpn_due(cred["ovpn"])):
            cred["ovpn"] = p.ovpn_identity(cfg["host"])
            print("OpenVPN 独立证书即将到期，正在更新。请刷新订阅或重新导入 client.ovpn。")
        if op == "install" and cred and not cfg.get("naive"):
            p.forget_node(cred, "naive")
        cred = p.credentials(cfg["host"], binaries / "sing-box", nodes=p.protocols(cfg), existing=cred)
        if op == "rotate-all" and devices:
            cred["devices"] = devices
            p.credentials(cfg["host"], binaries / "sing-box", nodes=p.protocols(cfg), existing=cred)
        files = p.render(cfg, cred, cert, key)
        if op == "install":
            files.update(network_docs)
        if op == "renew" and all((LIVE / name).is_file() and
                                 (LIVE / name).read_text(encoding="utf-8") == body
                                 for name, body in files.items()):
            # A repeated expired file or a stale running process is not a successful check.
            svc.health(cfg, cred["token"], seconds=3)
            print("运行配置未变，无需重启。")
            return
        activate(cfg, cred, files, install=op == "install", web_only=op == "rotate-link", retired=retired,
                 enable_bbr=op == "install" and not args.no_bbr, binaries=binaries, udp=udp)
        count = len(cfg["nodes"]) + (2 if cfg.get("naive_port") else 0)
        print(f"已启用 {count} 个节点，本机检查通过。")
        if op == "rotate-all" and devices:
            print("设备链接也已更新。请运行 onevpn device url 设备名。")
        if op == "install":
            print("请确认云安全组已放行  " + svc.port_summary(cfg))
            if cfg.get("hy2_hop"):
                print("另需放行 UDP %d-%d。" % tuple(cfg["hy2_hop"]))
            show_hop_changes(previous, cfg)
            unused = retired - {("udp", n) for n in hop_ports(cfg)}
            if unused:
                print("OneVPN 已不再使用  " + svc.format_ports(unused))
                print("请核对云安全组和主机防火墙，确认其他服务也不需要后再移除旧放行规则。")
            if previous and previous["ports"]["web"] != cfg["ports"]["web"]:
                print("订阅端口已变更，客户端请重新导入下方新地址。")
            if previous:
                print("请在所有设备刷新订阅，使新的节点配置和自动检查范围生效。")
        if op != "renew":
            urls(cfg, cred)
        if op == "install" and not args.no_bbr:
            kernel.offer(args.bbr, previous is None and interactive)


def main():
    args = parser().parse_args()
    if args.action is None:
        parser().print_help()
        return
    if (args.action in ("diagnose", "status") or (args.action == "device" and args.operation in ("list", "url"))
            or (args.action == "subscription" and (args.plan or not policy_requested(args)))
            or (args.action == "performance" and (args.plan or args.operation == "status"))
            or (args.action == "install" and args.plan) or (args.action == "kernel" and args.operation in ("plan", "status"))):
        return execute(args)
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
            # Re-import the current release after waiting for a concurrent update.
            lock.close()
            os.execv(sys.executable, [sys.executable, "-EsB", *sys.argv])
        tracking = renewal.track(DATA, read_state) if args.action == "renew" else contextlib.nullcontext()
        with tracking:
            recovered = deployment.recover(repair_tls=args.action in ("renew", "install"))
            if recovered == deployment.TLS_REPAIRED:
                print("已恢复原配置并验证替换后的 TLS 证书，订阅及设备身份保持不变。")
                if args.action == "renew":
                    return
                # An upgrade invoked from the bundle can safely restart its preflight
                # after repairing an older installation with that version's renderer.
                if SOURCE != APP:
                    os.execv(sys.executable, [sys.executable, "-EsB", *sys.argv])
            if recovered:
                raise RuntimeError("已处理上一次中断的事务，请重新执行命令。")
            deployment.clear()
            deployment.gc()
            for path in APP.glob(".incoming-*"):
                if path.is_dir() and not path.is_symlink():
                    shutil.rmtree(path)
            return execute(args)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (KeyboardInterrupt, EOFError):
        sys.exit("操作已取消。")
    except (ValueError, RuntimeError, OSError, subprocess.SubprocessError) as exc:
        sys.exit(f"OneVPN 执行失败：{exc}")
ONEVPN_ONEVPN_END
/usr/bin/python3 -EsB "$src/onevpn.py" install "$@"
