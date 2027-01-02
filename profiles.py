"""OneVPN profiles. Nothing is written to system paths by this module."""
import base64
import ipaddress
import json
import re
import secrets
import subprocess
import tempfile
import uuid
from pathlib import Path
from typing import NamedTuple, Optional, Tuple

import downloads
import portal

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
    "xhttp": (15443, "tcp", "VLESS XHTTP"),
}
PORTS = {"web": 443, **{k: v[0] for k, v in NODES.items()}}
LITE = ("reality", "hy2")
RECOMMENDED = ("reality", "anytls", "hy2", "xhttp")
# Keep the stable protocol table and state readable by v2.5.6 on downgrade.
# One listener exposes two transports in the same subscription.
PROTOCOLS = {**{k: v[2] for k, v in NODES.items()}, "naive": "NaiveProxy"}
DEFAULT_PROTOCOLS = (*RECOMMENDED, "naive")
NAIVE_NAMES = {"naive-https": "Naive HTTPS", "naive-quic": "Naive QUIC"}
# Prefer both Naive transports when present. The fallback order is independent
# of the manual selector and URL-test order. Exclusions still apply per export.
STABLE_ORDER = ("naive-https", "naive-quic", "reality", "trojan", "anytls", "xhttp", "hy2",
                "tuic", "snell", "ss", "vless", "vmess", "wg", "ovpn", "https")
CHECK_URLS = {"google": "https://www.gstatic.com/generate_204",
              "cloudflare": "https://cp.cloudflare.com/generate_204"}
# Keep the original PSKs and OpenVPN identity private. Device subscriptions
# require independent authentication without breaking legacy clients or adding ports.
DEVICE_NODES = set(NODES) - {"snell", "ss", "ovpn"}
SS_METHOD = "2022-blake3-aes-256-gcm"
FLOW = "xtls-rprx-vision"
WG_V4, WG_V6 = "10.72.0.2", "fd33:72::2"
DNS = ["1.1.1.1", "9.9.9.9"]
PROXY_DNS = ["1.1.1.1", "8.8.8.8"]
PROXY_DNS6 = ["2606:4700:4700::1111", "2001:4860:4860::8888"]
EGRESS = {"dual": "IPv4 + IPv6", "ipv4": "仅 IPv4（禁用 IPv6 出口）",
          "ipv6": "仅 IPv6（禁用 IPv4 出口）"}
CLIENT_IPV6 = {"auto": "自动，允许 IPv6，地址池由客户端决定",
               "ipv4": "仅 IPv4，关闭订阅的全局 IPv6 和 DNS AAAA",
               "dual": "请求双栈和 IPv6 Fake-IP 地址池",
               "legacy": "沿用旧版，跟随 VPS 出口"}
FAKE6 = "fdfe:dcba:9876::1/64"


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
GEO_BASE = downloads.GEO_BASE
CN_SITE, CN_IP = "onevpn-geosite-cn", "onevpn-geoip-cn"
WEB = "onevpn-proxy-web"
# The first visit must work even before the remote domain list is cached.
# Never include shared CDN suffixes such as akamaized.net here.
WEB_FALLBACK = (
    "fast.com", "netflix.com", "netflix.net", "nflxvideo.net", "nflximg.net", "nflxso.net",
    "youtube.com", "youtu.be", "youtube-nocookie.com", "youtube.googleapis.com",
    "youtubei.googleapis.com", "googlevideo.com", "ytimg.com", "ggpht.com",
    "google.com", "gstatic.com", "github.com", "githubusercontent.com",
    "pinterest.com", "pinimg.com", "pixiv.net", "pximg.net", "x.com", "twimg.com",
)
DOMESTIC = "onevpn-domestic"
AD_RULESET = "onevpn-ads"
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


def handoff(previous, settings):
    """Identify cross-process transfers. TCP and UDP on one number are distinct."""
    if not previous:
        return set()
    old, new = bindings(previous), bindings(settings)
    if previous.get("web_h3"):
        old["udp", previous["ports"]["web"]] = "web"
    return {key for key in old.keys() & new.keys()
            if "acme" not in (old[key], new[key]) and (old[key] == "web") != (new[key] == "web")}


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
        if name in ("reality", "tuic", "vless", "vmess", "xhttp") and name not in cred["uuid"]:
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
        elif name == "xhttp":
            path = "/xhttp"
            server.update(type="vless", users=[{"uuid": ids[name]}],
                          tls={**tls, "alpn": ["h2", "http/1.1"]},
                          transport={"type": "xhttp", "path": path})
            client.update(type="vless", uuid=ids[name], tls=True, servername=host, network="xhttp",
                          alpn=["h2"], **{"xhttp-opts": {"path": path, "mode": "auto"},
                                          "packet-encoding": "xudp", "skip-cert-verify": False})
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
        # Mihomo reads protocol, Concord reads quic. FlClash allows custom
        # User-Agents, so choosing the transport by User-Agent is unreliable.
        for name, label in NAIVE_NAMES.items():
            proxies[name] = {"name": label, "type": "naive", "server": host, "port": port,
                             "protocol": name.split("-")[1], "quic": name == "naive-quic",
                             "udp": True, "udp-over-tcp": True,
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


def enabled_rules(policy):
    return [name for name in downloads.RULES if name != AD_RULESET or (policy or {}).get("ads", True)]


def remote_rules(policy, token):
    # Rendered subscriptions always have an identity. Standalone policy
    # fixtures without a server still point to the original public lists.
    base = web_origin(policy) + portal.rules_path(token) if token else ""
    for name in enabled_rules(policy):
        source = downloads.RULES[name]
        yield name, {"type": "http", "format": "mrs", "behavior": "ipcidr" if name == CN_IP else "domain",
                     "url": base + name if base else f"{GEO_BASE}/{source}.mrs",
                     "path": f"./ruleset/{name}.mrs", "interval": 86400, "proxy": "DIRECT" if base else "OneVPN"}


class ClientIPv6(NamedTuple):
    """Values requested in the shared subscription, before any client overrides."""
    mode: str
    ipv6: bool
    aaaa: bool
    pool: Optional[str]
    bootstrap: Tuple[str, ...]


def client_ipv6_effect(family="dual", client="legacy"):
    if not isinstance(family, str) or family not in EGRESS:
        raise ValueError("未知的出口地址族")
    if not isinstance(client, str) or client not in CLIENT_IPV6:
        raise ValueError("未知的客户端 IPv6 策略。")
    enabled = family != "ipv4" if client == "legacy" else client != "ipv4"
    # An IPv4-only bootstrap cannot start an IPv6-only client. Node DNS and
    # proxied nameservers keep their own routes in _split_dns.
    bootstrap = (("https://223.5.5.5/dns-query", "https://223.6.6.6/dns-query")
                 if client == "legacy" else ("system",))
    return ClientIPv6(client, enabled, enabled, FAKE6 if client == "dual" else None, bootstrap)


def split_dns(family="dual", client="legacy"):
    return _split_dns(family, client_ipv6_effect(family, client))


def _split_dns(family, effect):
    local = ["+." + domain for domain in LAN_SUFFIXES]
    overseas = [doh(ip) + "#OneVPN" for ip in resolvers(family)]
    policy = {pattern: ["system"] for pattern in local}
    policy["rule-set:" + DOMESTIC] = CN_DOH
    for name in STEAM_DOMAINS:
        policy["rule-set:" + name] = CN_DOH if name == STEAM_DL else overseas
    policy.update({"+.cn": CN_DOH, "rule-set:" + CN_SITE: CN_DOH})
    # Resolve node hostnames independently so the first proxied DNS request can connect.
    dns = {"enable": True, "ipv6": effect.aaaa, "enhanced-mode": "fake-ip", "fake-ip-filter": local,
           "default-nameserver": list(effect.bootstrap),
           "proxy-server-nameserver": CN_DOH, "nameserver-policy": policy, "nameserver": overseas}
    if effect.pool:
        dns["fake-ip-range6"] = effect.pool
    return dns


def priority_rules(policy=None):
    rules = [f"DOMAIN-SUFFIX,{suffix},DIRECT" for suffix in LAN_SUFFIXES]
    for cidr in LAN_CIDRS:
        family = "IP-CIDR6" if ":" in cidr else "IP-CIDR"
        rules.append(f"{family},{cidr},DIRECT,no-resolve")
    rules.append(f"RULE-SET,{DOMESTIC},DIRECT")
    for name in STEAM_DOMAINS:
        target = "DIRECT" if name == STEAM_DL else "OneVPN"
        rules.append(f"RULE-SET,{name},{target}")
    # Catch desktop connection managers after LAN and known downloads, never game ports.
    rules.extend(f"PROCESS-NAME,{proc},OneVPN" for proc in STEAM_PROCESSES)
    # Keep explicit LAN, service and download exceptions ahead of the ad filter.
    if (policy or {}).get("ads", True):
        rules.extend(f"DOMAIN-SUFFIX,{domain},OneVPN" for domain in (policy or {}).get("allow_domains", ()))
        rules.append(f"RULE-SET,{AD_RULESET},REJECT")
    return [*rules, "DOMAIN-SUFFIX,cn,DIRECT"]


def split_rules(policy=None, *, guard_udp=False):
    # An IP rule can block a fresh Fake-IP connection on a second DNS lookup.
    # Pass known proxy domains to the selected node first. Keep IP lookup for
    # uncategorized domains so mainland addresses still have a direct path.
    rules = [*priority_rules(policy), f"RULE-SET,{CN_SITE},DIRECT",
             f"RULE-SET,{WEB},OneVPN",
             *(f"DOMAIN-SUFFIX,{name},OneVPN" for name in WEB_FALLBACK),
             f"RULE-SET,{CN_IP},DIRECT", "MATCH,OneVPN"]
    if not guard_udp:
        return rules
    # Mihomo skips a matched policy if its selected outbound lacks UDP.
    # Repeat the very same predicate before *any* later DIRECT (including
    # .cn and GeoIP). TCP, UDP-capable choices and explicit DIRECT win first.
    protected = []
    for rule in rules:
        protected.append(rule)
        condition, target = rule.rsplit(",", 1)
        if target == "OneVPN":
            protected.append(condition + ",REJECT")
    return protected


def checked_nodes(keys, policy="default"):
    """Intersect with this export. Never promote an excluded node as a fallback."""
    if policy == "off":
        return []
    allowed = DEFAULT_PROTOCOLS if policy == "default" else (
        keys if policy == "all" else policy.split(","))
    if "naive" in allowed:
        allowed = (*allowed, *NAIVE_NAMES)
    # Preserve UDP on mixed subscriptions. HTTPS CONNECT is TCP only.
    return [k for k in keys if k in allowed and (k != "https" or len(keys) == 1)]


def stable_keys(checked):
    """The CLI lists protocols, exports list individual transports."""
    keys = set(checked)
    if "naive" in keys:
        keys.update(NAIVE_NAMES)
    return [name for name in STABLE_ORDER if name in keys]


def device_settings(settings):
    return {**settings, "nodes": [n for n in settings["nodes"] if n in DEVICE_NODES]}


def selection(settings):
    """Use the exact export order, including both Naive transports."""
    keys = list(settings["nodes"])
    if settings.get("naive_port") or settings.get("naive"):
        keys.extend(NAIVE_NAMES)
    checked = checked_nodes(keys, settings.get("health_check", "default"))
    return keys, checked


def check_label(settings):
    return "稳定优先" if selection(settings)[1] else "手动选择"


def selection_summary(settings):
    keys, checked = selection(settings)
    labels = {**PROTOCOLS, **NAIVE_NAMES}
    first = "稳定优先" if checked else labels[keys[0]]
    candidates = "、".join(labels[k] for k in stable_keys(checked)) or "无"
    udp = "均支持 UDP"
    if "https" in keys:
        udp = ("仅支持 TCP" if len(keys) == 1 else "HTTPS CONNECT 仅支持 TCP") + "，选用时拒绝需代理的 UDP"
    return ("、".join(labels[k] for k in keys) + f"。首次选择 {first}，自动候选 {candidates}。"
            + udp + "。")


def check_url(policy):
    return CHECK_URLS[(policy or {}).get("probe", "google")]


def profile(nodes, family="dual", health_check="default", *, policy=None, token=None):
    names = [p["name"] for p in nodes]
    by_name = {info[2]: key for key, info in NODES.items()}
    by_name.update({name: k for k, name in NAIVE_NAMES.items()})
    available = {by_name.get(name, name): name for name in names}
    checked = checked_nodes(available, health_check)
    groups = [{"name": "OneVPN", "type": "select", "proxies": [*names, "DIRECT"]}]
    if checked:
        ordered = stable_keys(checked)
        stable, fast = "稳定优先", "自动优选"
        groups[0]["proxies"][:0] = [stable, fast]
        common = {"url": check_url(policy), "expected-status": 204,
                  "timeout": 4000, "lazy": True, "max-failed-times": 2}
        groups.extend([
            {**common, "name": stable, "type": "fallback", "interval": 30,
             "proxies": [available[k] for k in ordered]},
            {**common, "name": fast, "type": "url-test", "interval": 60, "tolerance": 15,
             "proxies": [available[k] for k in checked]}])
    effect = client_ipv6_effect(family, (policy or {}).get("client_ipv6", "legacy"))
    dns = _split_dns(family, effect)
    cfg = {"mixed-port": 7890, "allow-lan": False, "mode": "rule", "log-level": "warning",
           "proxies": nodes, "proxy-groups": groups, "dns": dns, "ipv6": effect.ipv6}
    providers = {name: {"type": "inline", "behavior": "domain", "payload": list(domains)}
                 for name, domains in STEAM_DOMAINS.items()}
    providers[DOMESTIC] = {"type": "inline", "behavior": "domain",
                           "payload": ["+." + domain for domain in DOMESTIC_DOMAINS]}
    providers.update(remote_rules(policy, token))
    guard = any(node.get("udp") is False for node in nodes)
    cfg.update({"rule-providers": providers, "rules": split_rules(policy, guard_udp=guard)})
    return cfg


def subscriptions(proxies, family="dual", hop=None, health_check="default", *, policy=None, token=None):
    """One complete subscription per identity. All clients receive the same YAML."""
    nodes = list(proxies.values())
    if hop and (policy or {}).get("hy2_client") != "fixed":
        nodes = [{**v, "ports": f"{v['port']},{hop[0]}-{hop[1]}", "hop-interval": 30}
                 if k == "hy2" else v for k, v in proxies.items()]
    return {"clash.yaml": yaml_text(profile(nodes, family, health_check, policy=policy, token=token))}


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


def web_origin(settings):
    port = settings["ports"]["web"]
    suffix = "" if port == 443 else f":{port}"
    return f"https://{settings['host']}{suffix}"


def subscription_base(settings, token):
    return web_origin(settings) + f"/s/{token}/"


COPY_JS = portal.COPY_JS
COPY_HASH = portal.COPY_HASH
IMPORT_CSS = portal.IMPORT_CSS
import_styles = portal.import_styles


def import_route(settings, token, common=None):
    return portal.route(settings, token, subscription_base(settings, token), check_label(settings), common,
                        details=selection_summary(settings))


def subscription_body(text, common=None, token=None):
    """Only share literal policy sections. The proxy list stays on its own exact route."""
    if "{" in text or "}" in text:
        raise ValueError("订阅包含 Caddy 占位符。")
    if common is None:
        return text

    def reference(value):
        name = common.setdefault(value, f"ovpolicy{len(common)}")
        return "{http.vars." + name + "}"

    def literal(part):
        if token and part.startswith("rule-providers:"):
            # Only the opaque, per-identity rule path varies. Use adjacent
            # substitutions so Caddy never needs a nested replacement.
            path = portal.rules_path(token)
            return path.join(reference(piece) for piece in part.split(path))
        if part.startswith(("dns:", "rules:", "rule-providers:", "proxy-groups:")):
            return reference(part)
        return part

    return "".join(map(literal, re.split(r"(?m)(?=^[a-z][a-z-]*:)", text)))


def web_config(settings, token, cert, key, docs, common=None):
    page = import_route(settings, token, common)
    body = subscription_body(docs["clash.yaml"], common, token)
    subscription = {
        "match": [{"method": ["GET", "HEAD"], "path": [f"/s/{token}/clash.yaml"]}],
        "handle": [{"handler": "static_response", "status_code": 200, "body": body, "headers": {
            "Content-Type": ["text/yaml; charset=utf-8"], "Content-Disposition": ["attachment; filename=clash.yaml"]}}],
        "terminal": True}
    routes = [page, subscription]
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
    cfg = device_settings(settings)
    if not cfg["nodes"]:
        return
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
                                                cfg.get("health_check", "default"), policy=cfg, token=item["token"])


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
                         settings.get("health_check", "default"), policy=settings, token=cred["token"])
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
    routes[-1:-1] = portal.file_routes(tokens, settings.get("portal_previous", ()))
    routes[-1:-1] = import_styles(tokens, enabled_rules(settings))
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
