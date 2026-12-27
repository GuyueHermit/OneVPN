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
