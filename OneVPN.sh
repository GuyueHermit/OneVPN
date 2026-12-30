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
# Keep the pre-elevation grammar in sync with the install subparser.
onevpn_options() {
    while (( $# )); do
        case "$1" in
            --version|--plan|--help|-h) preview=1 ;;
            --accept-tos|--acme|--naive|--no-naive|--clear-allowlist|--no-hy2-hop|--no-http3|--ufw|--no-bbr|--udp-tuning|--no-udp-tuning) ;;
            --host|--email|--cert|--key|--mode|--health-check|--probe|--client-ipv6|--hy2-client|--ads|--allow-domain|--remove-domain|--only|--port|--hy2-hop|--egress|--bbr|--cache)
                if (( $# < 2 )) || [[ "$2" == -* || -z "$2" ]]; then
                    echo "安装选项缺少参数，请运行 --help。" >&2
                    return 2
                fi
                shift ;;
            --host=?*|--email=?*|--cert=?*|--key=?*|--mode=?*|--health-check=?*|--probe=?*|--client-ipv6=?*|--hy2-client=?*|--ads=?*|--allow-domain=?*|--remove-domain=?*|--only=?*|--port=?*|--hy2-hop=?*|--egress=?*|--bbr=?*|--cache=?*) ;;
            *) echo "安装参数无效，请使用完整选项名并核对 --help。" >&2; return 2 ;;
        esac
        shift
    done
}
onevpn_options "$@"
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
trap 'rm -f -- "$src/portal.py" "$src/profiles.py" "$src/release.py" "$src/services.py" "$src/certs.py" "$src/bbr.py" "$src/kernel.py" "$src/deployment.py" "$src/performance.py" "$src/exposure.py" "$src/downloads.py" "$src/renewal.py" "$src/removal.py" "$src/doctor.py" "$src/onevpn.py"; rmdir -- "$src"' EXIT
cat > "$src/portal.py" <<'ONEVPN_PORTAL_END'
"""Private, self-contained client picker. Merely opening it makes no third-party request."""
import base64
import hashlib
import html
import json
import os
import re
from functools import lru_cache
from pathlib import Path
from urllib.parse import quote

import downloads


# Labels, URI schemes, App Store IDs and short app-specific advice. Package
# names live in downloads.py so the UI cannot turn the cache into a proxy.
APPS = {
    "oc": ("OneClash", "oneclash", "", "Mihomo 内核"),
    "clash": ("Clash", "hako", "6794257189", "1.0.22+ 支持 NaiveProxy"),
    "fl": ("FlClash", "flclash", "", "支持 Naive HTTPS 和 QUIC"),
    "meta": ("Clash Meta", "clashmeta", "", "安卓专用 · Mihomo 内核"),
    "verge": ("Clash Verge Rev", "clash-verge", "", "需 Mihomo 1.19.36+"),
    "party": ("Clash Party", "clash", "", "需 Mihomo 1.19.36+"),
    "mi": ("Clash Mi", "clashmi", "6744321968", "需 Mihomo 1.19.36+"),
    "sr": ("Shadowrocket", "shadowrocket", "932747118", "小火箭 · 使用通用订阅"),
    "karing": ("Karing", "karing", "6472431552", "导入节点，使用应用内分流"),
}
# Clients are always selectable. Architecture and packaging belong to
# the current client. A missing universal APK must not hide a whole app.
SYSTEMS = {
    "win": ("Windows", (("amd64", "x64 · Intel / AMD"), ("arm64", "ARM64")), {
        "oc": ("windows-oneclash-amd64", "windows-oneclash-arm64"),
        "fl": ("windows-fl-amd64", "windows-fl-arm64"),
        "verge": ("windows", "windows-arm64"),
        "party": ("windows-party-amd64", "windows-party-arm64"),
        "mi": ("windows-mi", ""),
        "karing": ("windows-karing", ""),
    }),
    "android": ("Android", (("arm64", "ARM64"), ("armv7", "ARMv7 · 32 位"),
                            ("amd64", "x86_64"), ("universal", "通用 APK")), {
        "oc": ("android-oneclash-arm64", "android-oneclash-armv7", "android-oneclash-amd64", "android-oneclash-universal"),
        "fl": ("android", "android-fl-armv7", "android-fl-amd64", ""),
        "meta": ("android-meta-arm64", "android-meta-armv7", "android-meta-amd64", "android-meta-universal"),
        "mi": ("android-mi-arm64", "android-mi-armv7", "", "android-mi-arm"),
        "karing": ("android-karing-arm64", "android-karing-armv7", "", "android-karing-arm"),
    }),
    "ios": ("iOS", (), {"sr": (), "mi": (), "karing": ()}),
    "mac": ("macOS", (("arm64", "Apple 芯片"), ("amd64", "Intel")), {
        "fl": ("macos-fl-arm64", "macos-fl-amd64"),
        "clash": (),  # Native Mac App Store app. Supports both processor families.
        "verge": ("macos-verge-arm64", "macos-verge-amd64"),
        "party": ("macos-party-arm64", "macos-party-amd64"),
        "mi": ("macos-mi", "macos-mi"),
        "karing": ("macos-karing", "macos-karing"),
    }),
    "linux": ("Linux", (("amd64", "x64"), ("arm64", "ARM64")), {
        "fl": ("linux-amd64-deb", "linux-arm64-deb"),
        "verge": ("linux-verge-amd64-deb", "linux-verge-arm64-deb"),
        "party": ("linux-party-amd64-deb", "linux-party-arm64-deb"),
        "mi": ("linux-mi-amd64-deb", ""),
        "karing": ("linux-karing-amd64-deb", ""),
    }),
}
LINUX_TYPES = (("deb", "DEB"), ("rpm", "RPM"), ("appimage", "AppImage"))
SOURCES = {"oc": downloads.ONECLASH, "fl": downloads.FL, "verge": downloads.VERGE,
           "meta": downloads.CMFA, "mi": downloads.MI, "karing": downloads.KARING, "party": downloads.PARTY}


def linux_formats(package):
    """Derive valid format links from the same allowlist as the cache."""
    stem = package.removesuffix("deb")
    return [(fmt, label, stem + fmt) for fmt, label in LINUX_TYPES if stem + fmt in downloads.CLIENTS]


def architecture_label(package, label):
    return "ARM 通用" if package.endswith("-arm") else label


def icon(name):
    return f'<svg aria-hidden="true" class="icon" viewBox="0 0 24 24"><use href="#i-{name}"/></svg>'


def selector(key, items, label):
    values = "".join(f'<option value="{value}">{text}</option>' for value, text in items)
    return (f'<label class="picker"><select class="{key}" aria-label="{label}">{values}</select>'
            + icon("chevron") + '</label>')


def recommended(platform):
    return {"win": "oc", "android": "oc", "ios": "sr"}.get(platform, "fl")


def client(key, platform, packages, naive):
    name, scheme, app_id, note = APPS[key]
    # Linux registers the generic Clash URI scheme in its .desktop entry.
    if platform == "linux" and key == "verge":
        scheme = "clash"
    if not naive:
        note = {"clash": "支持订阅自带规则", "fl": "轻量跨平台客户端", "verge": "Mihomo 内核",
                "party": "Mihomo 内核", "mi": "Mihomo 内核"}.get(key, note)
    if key == "oc" and platform == "win":
        note = "离线安装包 · 含运行库"
    if key == "sr":
        deep = "shadowrocket://config/add/[[raw]]"
    else:
        options = {"clash": "rules=original&amp;", "oc": "name=OneVPN&amp;"}.get(key, "")
        deep = scheme + "://install-config?" + options + "url=[[clash]]"
    if not packages:
        assert app_id and platform in ("ios", "mac")
        download = (f'<a class="get" href="https://apps.apple.com/app/id{app_id}" target="_blank" '
                    f'rel="noopener noreferrer" aria-label="在 App Store 查看 {name}">'
                    f'{icon("external")}前往 App Store</a>')
    else:
        formats = ""
        if platform == "linux":
            types = [f for f, _, _ in linux_formats(packages[0])]
            assert types and all([f for f, _, _ in linux_formats(p)] == types for p in packages if p)
            formats = f' data-formats="{",".join(types)}"'
        download = (f'<a class="get" download href="{packages[0]}" data-packages="{",".join(packages)}"{formats}'
                    f' aria-label="下载 {name}">{icon("download")}下载客户端</a>')
    if key == "oc":
        assert all(package + "-github" in downloads.OFFICIAL for package in packages)
        download += (f'<div class="alternative"><span>下载慢？</span>'
                     '<button type="button" class="method" hidden>分段下载</button>'
                     f'<a class="official" href="{packages[0]}-github" target="_blank" '
                     f'rel="noopener noreferrer" referrerpolicy="no-referrer" '
                     f'aria-label="从 GitHub 下载 {name}">GitHub 备用下载{icon("external")}</a>'
                     f'<a class="release" href="https://github.com/{downloads.ONECLASH}/releases/latest" '
                     'target="_blank" rel="noopener noreferrer" referrerpolicy="no-referrer">官方发布页</a></div>')
    tag = '<em>推荐</em>' if key == recommended(platform) else ""
    mark = ('<span class="mark oc" aria-hidden="true"></span>' if key == "oc" else
            f'<svg class="mark {key}" viewBox="0 0 48 48" aria-hidden="true"><use href="#m-{key}"/></svg>')
    device = {"ios": "iPhone 与 iPad", "android": "安卓手机与平板"}.get(platform, SYSTEMS[platform][0])
    intro = {"win": "安装并打开 OneClash，再回到此页导入。",
             "android": "安装 APK 后，回到此页导入订阅。"}.get(platform) if key == "oc" else None
    if not intro:
        intro = "安装并打开客户端后，回到此页导入订阅。"
    if platform == "linux":
        intro = "安装并启动一次。若桌面环境没有注册导入协议，请复制链接添加订阅。"
    if key in ("party", "verge") and naive:
        intro = "先将内核更新至 Mihomo 1.19.36 或更高版本，再导入含 Naive 的订阅。"
    if key == "clash":
        intro = "安装后回到此页导入，保留订阅的原始配置。"
    if key == "sr":
        intro = "选中新配置，将「全局路由」设为「配置」。"
    return (f'<article data-app="{key}">'
            '<div class="step install"><h2><b>01</b>安装客户端</h2>'
            f'<div class="app-row">{mark}<div class="intro"><h3>{name}{tag}</h3>'
            f'<p class="target">适用于 {device}</p></div><div class="switch-slot"></div></div>'
            f'<div class="package"><span class="tip">{note}</span><div class="controls-slot"></div></div>'
            f'<p class="package-hint" role="status" hidden></p>{download}</div>'
            '<div class="step import"><h2><b>02</b>导入订阅</h2>'
            f'<p class="guide">{intro}</p><a class="open" href="{deep}" aria-label="一键导入 {name}">'
            f'{icon("link")}一键导入 OneVPN</a><div class="copy-slot"></div></div></article>')


def panel(key, naive):
    name, arch, apps = SYSTEMS[key]
    title = {"ios": "iPhone 与 iPad", "android": "安卓"}.get(key, name)
    choices = selector("arch", arch, title + " 处理器") if arch else ""
    if key == "linux":
        choices = selector("format", LINUX_TYPES, "安装包格式") + choices
    rows = "".join(client(app, key, values, naive) for app, values in apps.items())
    switch = ""
    if len(apps) > 1:
        items = "".join(f'<option value="{app}">{APPS[app][0]}</option>' for app in apps)
        switch = (f'<label class="switch" hidden>切换客户端{icon("chevron")}'
                  f'<select class="apps" aria-label="切换 {title} 客户端">{items}</select></label>')
    fallback = []
    for app, values in apps.items():
        for i, package in enumerate(values):
            if not package:
                continue
            assert package in downloads.CLIENTS and len(values) == len(arch)
            package_label = APPS[app][0] + " · " + architecture_label(package, arch[i][1])
            if key == "linux":
                for fmt, label, target in linux_formats(package):
                    if i or fmt != "deb":
                        fallback.append(f'<a download href="{target}">{package_label} · {label}</a>')
            elif i and package != values[0]:
                fallback.append(f'<a download href="{package}">{package_label}</a>')
    other = ""
    if fallback:
        other = (f'<details class="basic"><summary>默认 {arch[0][1]} · 其他安装包</summary>'
                 f'<div class="links">{"".join(fallback)}</div></details>')
    return (f'<section id="{key}" class="panel {key}" aria-labelledby="tab-{key}">'
            f'<h2 class="basic">{title} 客户端</h2>{switch}<div class="controls" hidden>{choices}</div>'
            f'{rows}{other}</section>')


@lru_cache(maxsize=32)
def template(naive, stats, policy, filter_label, details):
    """Only public layout is shared. Subscription URLs are filled per exact private route."""
    nav = "".join(f'<a id="tab-{k}" href="#{k}">{icon(k)}{v[0]}</a>' for k, v in SYSTEMS.items())
    panels = "".join(panel(k, naive) for k in SYSTEMS)
    repos = "".join(f'<a data-source="{k}" href="https://github.com/{repo}/releases" '
                    f'target="_blank" rel="noopener noreferrer">{APPS[k][0]}{icon("external")}</a>'
                    for k, repo in SOURCES.items())
    caution = ('<p>主订阅含 NaiveProxy。Windows 和 Android 推荐 OneClash。'
               '使用这些节点需支持 Naive 的内核，如 Mihomo 1.19.36+ 或 FlClash 0.9.7+。</p>' if naive else "")
    return f"""<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<meta name="referrer" content="no-referrer"><meta name="color-scheme" content="light dark">
<title>OneVPN · 连接你的设备</title><link rel="icon" type="image/png" sizes="64x64" href="{FAVICON}">
<link rel="stylesheet" href="{STYLE}" integrity="{STYLE_HASH}"><link rel="stylesheet" href="import.css"></head>
<body>{SYMBOLS}<main>
<div class="hero"><header><div class="brand"><span aria-hidden="true"></span>OneVPN</div>
<a class="help-link" href="#help">帮助中心{icon("help")}</a></header>
<div class="welcome"><h1>连接你的设备</h1>
<p>只需两步，<br>就可以开始使用啦。</p>
<a class="device" href="#devices"><span class="device-name">选择设备</span>{icon("chevron")}</a></div>
<div class="art" aria-hidden="true"></div>{icon("note")}{icon("spark")}</div>
<div id="notice" role="status" aria-live="polite"></div>
<div class="sheet"><div class="panels">{panels}</div>
<section id="transfer" hidden aria-label="安装包下载">
<div class="transfer-line"><strong id="file-label"></strong><span id="file-status" role="status"></span></div>
<div class="transfer-line"><span id="file-origin" aria-live="polite"></span>
<a id="file-release" href="https://github.com/{downloads.ONECLASH}/releases/latest"
 target="_blank" rel="noopener noreferrer" referrerpolicy="no-referrer">OneClash 官方发布页{icon("external")}</a></div>
<progress aria-label="下载进度"></progress>
<div class="transfer-line"><span id="file-stats"></span><div class="transfer-controls">
<button id="save-file" type="button" hidden>再次保存</button><button id="continue-file" hidden>继续下载</button>
<button id="cancel-file">取消</button></div></div></section>
<div class="copy-group"><button id="copy" hidden aria-label="一键复制链接">{icon("copy")}复制订阅链接</button>
<input id="manual" hidden readonly aria-label="订阅链接"></div>
<p class="basic">手动导入时，复制地址栏中以 clash.yaml 结尾的订阅链接，在客户端添加远程配置。请勿分享链接。</p>
<details id="devices" open><summary>{icon("device")}其他设备与客户端{icon("chevron")}</summary>
<nav aria-label="选择设备">{nav}</nav>
<div id="alternates"></div></details>
<details id="help"><summary>{icon("help")}下载与导入帮助{icon("chevron")}</summary>
<div class="help"><h3>下载与安装</h3>
<p>首次下载时服务器会获取并校验安装包。Windows 版 OneClash 已含运行库。升级前先从托盘退出旧版，安装后可从开始菜单打开。安卓不清楚型号时可选 OneClash 通用 APK。FlClash 按处理器分包，Clash Mi 和 Karing 的 ARM 通用包不含 x86。华为设备需要支持安装 APK 和 Android VPN。</p>
<p>Windows 上部分 Chrome 和 Edge 浏览器会分段下载 OneClash，完成校验后提示保存。请保持此页打开。需要关闭页面时选「普通下载」。其他支持的设备可点「分段下载」。</p>
<p>下载慢时可选「GitHub 备用下载」。如果本页下载服务繁忙，可直接打开下方的 OneClash 官方发布页，按设备架构选择。切换来源前请先取消原任务。</p>
<p>Linux 的 Ubuntu、Debian 选 DEB，Fedora 选 RPM。AppImage 需允许执行。下载失败时可前往官方发布页。Mac 可在「关于本机」中查看芯片。App Store 提供的版本因地区而异。</p>
<div class="links">{repos}</div>{caution}
<h3>浏览器没有打开应用？</h3>
<p>请先运行客户端，再点「一键导入 OneVPN」并允许浏览器打开应用。如仍无响应，可复制订阅链接手动添加。</p>
<div class="summary">{icon("nodes")}<span>{stats}</span><i></i><span>{policy}</span><i></i><span>{filter_label}</span></div>
<p>{html.escape(details)}</p>
<div class="tools"><button id="speed" hidden>{icon("speed")}连接测速<span>2 MiB</span></button>
<output aria-live="polite"></output><span id="protocol"></span></div></div></details></div>
<footer>{icon("lock")}请勿将订阅链接分享给他人</footer>
</main><script src="{SCRIPT}" integrity="{COPY_HASH}" defer></script></body></html>""".replace(">\n<", "><")


def route(settings, token, base, check, common=None, *, details=""):
    naive = bool(settings.get("naive_port"))
    nodes = settings["nodes"]
    stats = f"{len(nodes) + int(naive)} 个协议 · {len(nodes) + 2 * int(naive)} 个节点"
    page = template(naive, stats, "中国大陆直连 · " + check,
                    "广告过滤" if settings.get("ads", True) else "过滤已关", details)
    # Only the public parts enter the shared Caddy variables. Resolve each
    # private URL after splitting, and inline it only on its own exact route.
    url = base + "clash.yaml"
    values = {"[[clash]]": quote(url, safe=""), "[[raw]]": html.escape(url, quote=True)}

    def insert(piece):
        if piece in values:
            return values[piece]
        if common is None or len(piece) < 128:
            return piece
        name = common.setdefault(piece, f"ovpage{len(common)}")
        return "{http.vars." + name + "}"

    body = "".join(map(insert, re.split(r"(\[\[(?:clash|raw)\]\])", page)))
    browser = r"(?i)^mozilla/.*(windows nt|android|iphone|ipad|ipod|macintosh|mac os x|linux|x11|cros)"
    # Require an explicit HTML media range. A zero quality overrides a
    # browser-looking User-Agent, even with other parameters or ranges.
    html_range = r"(?i)(^|,)\s*text/html\s*"
    no_html = html_range + r"(;[^,;]*)*;\s*q\s*=\s*0(\.0*)?\s*($|;|,)"
    return {
        "match": [{"method": ["GET", "HEAD"], "path": [f"/s/{token}/clash.yaml"],
                   "header_regexp": {"User-Agent": {"pattern": browser},
                                     "Accept": {"pattern": html_range + "($|;|,)"}},
                   "not": [{"header_regexp": {"User-Agent": {"pattern": "(?i)shadowrocket"}}},
                           {"header_regexp": {"Accept": {"pattern": no_html}}}]}],
        "handle": [{"handler": "static_response", "status_code": 200, "body": body, "headers": {
            "Content-Type": ["text/html; charset=utf-8"], "Cache-Control": ["private, no-store"],
            "Vary": ["User-Agent, Accept"], "Referrer-Policy": ["no-referrer"],
            "Content-Security-Policy": [f"default-src 'none'; script-src '{COPY_HASH}'; style-src 'self'; img-src 'self'; connect-src 'self'; base-uri 'none'; "
                                        "form-action 'none'; frame-ancestors 'none'"],
            "X-Content-Type-Options": ["nosniff"], "X-Robots-Tag": ["noindex, nofollow"]}}],
        "terminal": True}


def import_styles(tokens):
    def asset(name, body, mime, platform=""):
        match = {"method": ["GET", "HEAD"], "path": [f"/s/{t}/{name}" for t in tokens]}
        if platform:
            match["header_regexp"] = {"User-Agent": {"pattern": "(?i)" + platform}}
        return {"match": [match], "handle": [{"handler": "static_response", "status_code": 200,
                "body": body, "headers": {"Content-Type": [mime + "; charset=utf-8"],
                "Cache-Control": ["private, no-store"], "Vary": ["User-Agent"],
                "X-Content-Type-Options": ["nosniff"]}}], "terminal": True}

    # This tiny, User-Agent-dependent response determines the initial platform.
    # Keep it private and out of the shared immutable cache.
    for platform, name in (("android", "android"), ("iphone|ipad|ipod|macintosh.*mobile/", "ios"),
                           ("macintosh|mac os x", "mac"), ("linux|x11|cros", "linux"), ("", "win")):
        yield asset("import.css", "." + name + "{order:-1;}", "text/css", platform)
    # Match only full private paths and strip the credential and query before
    # delegating to the Unix socket. No URLs or paths from a query parameter.
    paths = [f"/s/{t}/{key}" for t in tokens for key in (*downloads.CLIENTS, *downloads.OFFICIAL, "speed")]
    yield {"match": [{"method": ["GET", "HEAD"], "path": paths}],
           "handle": [{"handler": "rewrite", "uri": "/{http.request.uri.path.file}?"},
                      {"handler": "reverse_proxy", "upstreams": [{"dial": "unix//run/onevpn-download.sock"}],
                       "headers": {"request": {"delete": ["Authorization", "Cookie", "Referer"]}},
                       "transport": {"protocol": "http", "keep_alive": {"enabled": False}}}],
           "terminal": True}


# Original inline symbols keep the page usable without icon fonts, CDNs or tracking pixels.
SYMBOLS = """<svg class="sprites" width="0" height="0" aria-hidden="true" xmlns="http://www.w3.org/2000/svg"><defs>
<linearGradient id="blue" x1="0" y1="0" x2=".8" y2="1"><stop stop-color="#368aff"/><stop offset="1" stop-color="#1646d7"/></linearGradient>
<linearGradient id="wing" x1="0" y1="0" x2=".9" y2="1"><stop stop-color="#55d8f8"/><stop offset="1" stop-color="#1678ed"/></linearGradient>
<linearGradient id="plum" x1="0" y1="0" x2=".8" y2="1"><stop stop-color="#9678fc"/><stop offset="1" stop-color="#6347ce"/></linearGradient>
<linearGradient id="fire" x1="0" y1="0" x2=".9" y2="1"><stop stop-color="#ff9967"/><stop offset="1" stop-color="#f44c63"/></linearGradient>
<g id="i-note" stroke-width="1.65" stroke="var(--p-ink)"><path fill="var(--p-mint)" stroke-width="1.5" d="M9.4 15.2L8.6 5.1Q9.2 4.3 18.4 2.3L19.8 14.4C20.5 18.7 14 20.4 13.2 17C12.4 14.7 15.6 12.9 17.8 13.4L17 7.4L10.6 9L11.4 17.3C11.3 21.1 5.6 23.1 4.4 20.1C3.3 17.6 6.5 15 9.4 15.2Z"/><path stroke="var(--p-pink)" stroke-width="1.7" d="M2 9.3L4.8 11M4.8 5.5L5.7 7.4"/></g>
<g id="i-spark" stroke-width="1.65" stroke="var(--p-ink)"><path fill="var(--p-honey)" stroke-width="1.25" d="M8.5 4Q9.2 10.9 15.1 12Q9.8 13.5 8.7 19.8Q7.3 13.3 1.9 12.5Q7.4 11.2 8.5 4Z"/><path fill="var(--p-pink)" stroke="var(--p-rose)" stroke-width="1.15" d="M18 2Q18.5 5.5 21.9 6.1Q18.8 7.2 18.4 10.6Q17.2 7.7 14.2 6.8Q17.2 6 18 2Z"/><path stroke="var(--p-jade)" stroke-width="1.8" d="M18 16.4L18 20.8M15.8 18.8L20.2 18.4"/></g>
<g id="i-link" stroke-width="1.65" stroke="var(--p-ink)"><path fill="var(--p-pink)" stroke-width="1.4" d="M10.2 10.2Q9 15.8 4.5 19L8 18.8L10.2 21.1Q12.6 15.5 12.3 11ZM12.1 11Q12.1 16.9 15.4 20.7L16.9 18.3L20.4 18Q15.9 15.2 14.4 10.4Z"/><path fill="var(--p-mint)" d="M10.8 9.5C8.7 7 4.5 3.7 2.9 5.1C1.6 6.1 2.1 9 2.6 10.7Q1.9 16 4.9 15.3Q8.4 14.7 11.1 12.3ZM13.3 9.1C16.1 6 19.6 3.4 21 4.9Q22.5 6.6 21.3 10C22.9 16.8 18.3 15.7 13.3 12Z"/><path stroke-width="1.15" d="M6 9.2L9.9 10.5L6.6 11.6M17.6 8.5L14.4 10L17.6 11.6"/><path fill="var(--p-peach)" stroke-width="1.45" d="M9.7 9Q10 7.7 12.5 7.8Q14.6 7.9 14.3 10.5Q14.7 13.2 12 13.2Q9.8 13.5 9.7 11Z"/><path stroke="var(--p-snow)" stroke-width="1.35" d="M4.2 7.1L4.3 8.6M19.4 6.7L18 7.4"/></g>
<g id="i-device" stroke-width="1.65" stroke="var(--p-ink)"><path fill="var(--p-fog)" d="M21 11.4C21.3 17 17.3 21.3 11.9 21.5C6.9 21.7 2.5 18 2.6 12C2.3 6 6.8 2.3 12 2.5Q14.2 2.4 16.3 3.6"/><path fill="var(--p-mint)" stroke-width="1.3" d="M11.9 2.6C6.2 7.6 6.8 17.6 12.1 21.3Q17.8 16.6 15.9 8.9Z"/><path stroke-width="1.25" d="M3.1 12.3Q9.2 12.9 20.6 11.3M6 17.8Q12.2 15 18.5 17M5.2 6.2Q9.6 8.5 14.6 7.3"/><path fill="var(--p-pink)" stroke-width="1.25" d="M18.2 1.8Q18.7 5.1 22.1 5.4Q19.2 6.6 18.9 9.8Q17.4 6.7 14.4 6Q17.6 4.7 18.2 1.8Z"/></g>
<g id="i-logo" stroke="none"><path fill="url(#blue)" fill-rule="evenodd" d="M12 1a11 11 0 1 0 11 11A11 11 0 0 0 12 1zm0 5a6 6 0 1 1 0 12 6 6 0 1 1 0-12Z"/><path d="M.7 18.4 8.1 12l3.5 3L4 21.4Z" fill="#428eff"/><path d="M13 8.8 20.3 2l1.6 8.9-4.6-1.4-3.5 3.2Z" fill="#71ecd7"/></g>
<g id="i-win" fill="currentColor" stroke="none"><path d="M2 4.8 10.4 3.6V11H2zm0 7.6h8.4v7.7L2 18.9zM12 3.3 22 1.9V11H12zm0 9.1H22v9.7l-10-1.6z"/></g>
<g id="i-android"><path d="m5.3 4.8 2.1 3.3m11.3-3.3-2.1 3.3"/><path fill="currentColor" stroke="none" fill-rule="evenodd" d="M.7 17.8a11.3 11.3 0 0 1 22.6 0zm5.2-5.1a1.2 1.2 0 1 0 2.4 0 1.2 1.2 0 1 0-2.4 0zm9.8 0a1.2 1.2 0 1 0 2.4 0 1.2 1.2 0 1 0-2.4 0z"/></g>
<g id="i-ios"><rect x="5.3" y="1.5" rx="3.2" width="13.4" height="21"/><path d="M10 4h4m-3.5 15.7h3"/></g>
<g id="i-mac"><rect x="3" y="4" width="18" height="13" rx="2"/><path d="M1.5 20h21M10 14.5h4"/></g>
<g id="i-linux"><rect x="2" y="3" width="20" height="18" rx="4"/><path d="m6 8 4 4-4 4m7 0h4.5"/></g>
<g id="i-copy" stroke-width="1.65" stroke="var(--p-ink)"><path fill="var(--p-mint)" d="M3.3 15.8L2.9 5.6Q2.6 3.9 4.6 3.6L12.3 2.5Q14.4 2.1 14.7 4.1L15.8 14.4Q16 16 14.4 16.2L5.4 17.3Q3.6 17.6 3.3 15.8Z"/><path fill="var(--p-paper)" d="M8.1 8.6Q8.1 6.7 10.8 6.9L19.3 7.3Q21.5 7.4 21.1 9.9L20.5 19Q20.4 21.6 18.2 21.3L9.3 20.9Q7.4 20.9 7.6 19.1Z"/><path fill="var(--p-pink)" stroke-width="1.2" d="M12.4 5.7L17.9 5.8L17.6 9.1L12.2 8.7Z"/><path stroke-width="1.35" d="M11.4 12.8L17.4 13.1M11.1 16.5L15.4 16.9"/></g>
<g id="i-chevron"><path d="m6.5 9.5 5.5 5.4 5.5-5.4"/></g>
<g id="i-download" stroke-width="1.65" stroke="var(--p-ink)"><path fill="var(--p-paper)" d="M4.1 13.6Q2 13.7 2.1 16.1L2.3 19.2Q2.5 21.5 5.2 21.1L19 20.9Q21.9 21 21.7 18.5L21.6 15.2Q21.6 13.4 19.9 13.4L16.6 13.5L14.9 16L9.1 16L7.2 13.7Z"/><path fill="var(--p-mint)" stroke-width="1.55" d="M9.9 3.6Q10 2.1 13 2.4Q14.3 2.3 14.1 4L14.2 8.4L17.9 8.3Q18.7 8.3 17.5 9.6L12.9 14.1Q12.1 15.2 11.1 14L6.5 9.4Q5.6 8.4 6.8 8.4L9.9 8.5Z"/><path stroke="var(--p-rose)" stroke-width="1.95" d="M18.2 17.9L18.4 17.9"/></g>
<g id="i-arrow"><path d="M4 12h15m-6.5-6.5L19 12l-6.5 6.5"/></g>
<g id="i-external"><path d="M13.5 3.5h7v7m0-7-10 10M9 5H5.3A2.3 2.3 0 0 0 3 7.3V18a2.5 2.5 0 0 0 2.5 2.5H16a2.5 2.5 0 0 0 2.5-2.5v-3.1"/></g>
<g id="i-nodes" stroke-width="1.65" stroke="var(--p-ink)"><path stroke-width="1.55" d="M6.7 17.4C4.8 18.2 4 22.1 8.1 22Q9.9 22 12 20.4C15.1 17.8 17.6 17.6 19.5 20.1"/><path fill="var(--p-mint)" d="M12 7.8L4.1 15.6Q3 16.8 5.3 18.6Q6.1 19.8 7.2 18.9L16.4 12.2Z"/><path fill="var(--p-paper)" d="M19.9 3.4C24.3 7.1 20.7 14.9 15.2 12.7C11.5 11.6 9.6 6.9 12.3 3.9Q15.8 0 19.9 3.4Z"/><path stroke-width="1.2" d="M12.8 3.9Q14.6 8.7 20 11M9.8 10.1L13.5 14.3"/><path stroke="var(--p-rose)" stroke-width="1.8" d="M8.8 13.7L7 15.5"/><path stroke="var(--p-denim)" stroke-width="1.4" d="M16.3 4.6L16.4 4.6M18.2 6.4L18.3 6.4"/><path stroke="var(--p-pink)" stroke-width="1.65" d="M7.2 3.1L7.5 5M2.8 7.3L5 7.5M22.1 15.2L20.1 15.6"/></g>
<g id="i-help" stroke-width="1.65" stroke="var(--p-ink)"><path fill="var(--p-fog)" d="M2.7 13.9C1.4 6.1 6.5 2.2 11.8 2.1C18.1 1.7 22.1 6.5 21.1 14.2L18.5 13.4C19.1 7.3 15.8 4.8 11.9 4.9C7.8 4.9 5.1 7.9 5.5 13.4Z"/><path fill="var(--p-mint)" d="M5.6 10C3.8 10.4 1.8 10.5 1.7 13.2Q1.5 19.1 6.5 18.7Q8.2 18.6 7.7 15.7L7.3 11.6Q7 9.5 5.6 10ZM18.7 9.7Q16.8 9.4 16.7 11.8L16.3 16.5C16.2 20.3 21.7 18.3 22.1 15Q22.9 10.2 18.7 9.7Z"/><path stroke-width="1.35" d="M18.8 18.3Q17.8 21.1 13.6 20.7"/><path fill="var(--p-pink)" stroke-width="1.2" d="M10.3 19.5Q14.2 19 14.1 20.8Q14.2 22.6 10.6 22Q8.8 21 10.3 19.5Z"/><path stroke="var(--p-snow)" stroke-width="1.3" d="M4.1 12.9L4.3 15.1M19.7 12.2L19.4 14"/><path stroke="var(--p-rose)" stroke-width="1.35" d="M10.3 11.6L11.8 13.6L14.1 10.8"/></g>
<g id="i-lock"><rect x="5" y="10" width="14" height="11.2" rx="2.5"/><path d="M8 10V6.5a4 4 0 0 1 8 0V10m-4 4.3v2.1"/></g>
<g id="i-speed" stroke-width="1.65" stroke="var(--p-ink)"><path fill="var(--p-fog)" d="M3.6 18.6C-1.9 7.1 10.1.7 17.3 5.2C22.3 8.3 23.4 14.8 20.4 18.9Q10.3 19.6 3.6 18.6Z"/><path stroke-width="1.35" d="M5.1 12.4L6.8 12.5M7.3 8.3L8.6 9.6M11.7 6.5L11.8 8.4M17.6 12.1L19.4 11.7"/><path stroke="var(--p-rose)" stroke-width="2" d="M11.9 14.8L16.9 7.4"/><path fill="var(--p-pink)" stroke-width="1.4" d="M10 15.1C9.7 12.4 14 12 14.1 14.7Q14.3 17 12.1 17Q10.2 17.1 10 15.1Z"/></g>
<g id="m-party"><path d="M5 20Q3 14 7 5L18 11Q24 9 30 11L41 5Q45 14 43 21V32Q42 42 24 42T5 32Z" fill="#6158d8" stroke="#443697" stroke-linejoin="round" stroke-width="1.6"/><path d="M6 27Q14 18 24 26Q33 18 42 26Q44 40 24 41Q6 41 6 27Z" fill="#f4f4ff"/><path d="M12 24L18 28 12 30M36 24L30 28 36 30M21 33Q24 37 27 33" fill="none" stroke="#322865" stroke-width="2.6" stroke-linecap="round" stroke-linejoin="round"/><path d="M34 3 35.8 8 41 9.5 35.8 11 34 16 32.2 11 27 9.5 32.2 8Z" fill="#ffe575" stroke="#6347ce" stroke-linejoin="round" stroke-width="1.2"/></g>
<g id="m-fl"><path fill="url(#wing)" d="M4 23 25 3h18L21 25l10 10-9 10Z"/><path fill="url(#blue)" d="m15 32 13-13h16L31 32l-8 4Z"/><path fill="#133999" d="M15 32h16l-8 5Z"/><path fill="#2357d7" d="M15 32h16l8 8H23Z"/></g>
<g id="m-meta"><path fill="url(#blue)" d="M4 33 10 7l14 10L37 7l7 26-20 9z"/><path d="M11 31 19 8l8 13 10 1-8 14-6-12-5 10z" fill="#63dcf7"/><path fill="white" d="m13 27 8 2-3 3zm22 0-8 2 3 3z"/></g>
<g id="m-verge"><path fill="url(#plum)" d="M6 26 9 8q.5-3 3-1l8 6a28 28 0 0 1 8 0l8-6q2.5-2 3 1l3 18c3 13-11 16-18 16S3 39 6 26Z"/><path fill="#ded7ff" d="m11 20 1-9 5 5zm26 0-1-9-5 5z"/><path fill="#fff" d="M12 25q2 10 8 3zm24 0q-2 10-8 3z"/><path stroke="#fff" fill="none" stroke-width="2" stroke-linecap="round" d="m21 33 3 2 3-2"/></g>
<g id="m-karing" fill="url(#fire)"><path d="M8 11a5 5 0 0 1 10 0v26a5 5 0 0 1-10 0z"/><path d="M18 25 33 8a5 5 0 0 1 8 6L30 25l10 10a5 5 0 0 1-7 7Z"/><circle cx="24" cy="9" r="3.5" fill="#ffab4a"/></g>
<g id="m-mi"><path d="M5 38V13a4 4 0 0 1 7-3l12 11L36 10a4 4 0 0 1 7 3v25H33V24l-9 9-9-9v14Z" fill="#0ca698"/><path d="M14 11 24 2l10 9-10 8z" fill="#56cebe"/></g>
<g id="m-clash"><path d="M5 25 9 7q.5-3 3-1l9 6q3-1 6 0l9-6q2.5-2 3 1l4 18q1 16-19 18Q4 41 5 25Z" fill="url(#blue)"/><path d="m31 14-15 11h7l-5 11 15-13h-7z" fill="#fff"/><path d="m9 25 6 2m24-2-6 2" stroke="#a3efff" stroke-linecap="round" stroke-width="2.4"/></g>
<g id="m-sr"><path d="M10 29 7 19l15-2 8 8-2 15-10-4z" fill="#ef8252"/><path d="M14 25C18 16 31 4 43 5c1 13-10 24-21 29z" fill="#3655b2"/><circle cx="32" cy="16" r="4.3" fill="white"/><path d="m12 30 5 5L4 44z" fill="#ffae3b"/></g>
</defs></svg>"""


COPY_JS = r"""(() => {
'use strict';
// Keep the original native links if any enhancement fails during startup.
const main = document.querySelector('main');
let basic = main.cloneNode(true);
try {
const $ = selector => document.querySelector(selector);
const all = selector => Array.from(document.querySelectorAll(selector));
const nav = $('nav');
const tabs = all('nav a');
const panels = all('.panel');
const ua = navigator.userAgent || '';
const system = navigator.platform + ' ' + ua;
const selected = panels.find(p => getComputedStyle(p).order === '-1');
const appleTablet = /Macintosh.*Mobile\//i.test(ua) ||
  (/MacIntel/i.test(navigator.platform) && navigator.maxTouchPoints > 1);
const platform = appleTablet || /iphone|ipad|ipod/i.test(ua) ? 'ios'
  : /android/i.test(ua) ? 'android' : /macintosh|mac os x/i.test(ua) ? 'mac'
  : /windows nt/i.test(ua) ? 'win' : /linux|x11|cros/i.test(ua) ? 'linux'
  : selected?.id || 'win';
const devices = $('#devices'), help = $('#help');
const device = $('.device'), copyGroup = $('.copy-group');
const activeRows = new Map();
let activePlatform;
const displayNames = {win: 'Windows', mac: 'Mac · macOS', ios: appleTablet ? 'iPad · iPadOS' : 'iPhone · iOS',
  android: /tablet|pad\b/i.test(ua) || (!/mobile/i.test(ua) && Math.min(screen.width, innerWidth) >= 600)
    ? '平板 · Android' : '手机 · Android', linux: 'Linux'};
function alternatives(panel) {
  const list = $('#alternates');
  list.replaceChildren();
  const rows = Array.from(panel.querySelectorAll('article'));
  if (rows.length < 2) return;
  for (const row of rows) {
    const button = document.createElement('button');
    button.type = 'button';
    button.setAttribute('aria-pressed', String(!row.hidden));
    const title = row.querySelector('h3').firstChild.textContent;
    button.append(row.querySelector('.mark').cloneNode(true), document.createTextNode(title));
    button.addEventListener('click', () => {
      panel.querySelector('.apps').value = row.dataset.app;
      update(panel); devices.open = false;
      reveal(row);
    });
    list.append(button);
  }
}
function reveal(element) {
  element.scrollIntoView({block:'nearest', behavior:matchMedia('(prefers-reduced-motion:reduce)').matches ? 'instant' : 'smooth'});
}
// Keep the entire client list independent of package availability. Browsers
// often suppress CPU information, especially Android WebView. Preserve that
// device preference when switching to and from apps with split APKs.
const controlsFor = new Map();
function update(panel) {
  const apps = panel.querySelector('.apps');
  const rows = Array.from(panel.querySelectorAll('article'));
  const chosen = rows.find(r => r.dataset.app === apps?.value) || rows[0];
  for (const row of rows) row.hidden = row !== chosen;
  if (apps) {
    apps.value = chosen.dataset.app;
    const control = apps.closest('label');
    control.hidden = false;
    chosen.querySelector('.switch-slot').append(control);
  }
  const controls = panel.querySelector('.controls');
  const a = chosen.querySelector('a[data-packages]');
  controls.hidden = !a;
  if (a) {
    const {cpu, allCpus, fmt, allFormats} = controlsFor.get(panel);
    const packages = a.dataset.packages.split(',');
    const available = allCpus.filter((opt, i) => packages[i]);
    const wanted = panel.dataset.cpu;
    const split = wanted === 'universal' && !available.some(opt => opt.value === wanted);
    const matched = available.find(opt => opt.value === wanted);
    const mismatch = !matched && !split;
    // A device with a known, incompatible CPU must explicitly pick a build.
    // A generic Android device gets a visible ARM64 suggestion for FlClash.
    cpu.replaceChildren(...available.map(opt => {
      const item = opt.cloneNode(true);
      if (item.value === 'universal' && packages.includes('android-' + chosen.dataset.app + '-arm'))
        item.textContent = 'ARM 通用';
      return item;
    }));
    if (mismatch) {
      const placeholder = new Option('选择架构', '');
      placeholder.disabled = true;
      cpu.prepend(placeholder);
    }
    cpu.value = matched ? wanted : split ? available[0].value : '';
    const index = allCpus.findIndex(opt => opt.value === cpu.value);
    let key = packages[index];
    if (fmt) {
      const formats = a.dataset.formats.split(',');
      fmt.replaceChildren(...allFormats.filter(o => formats.includes(o.value)).map(o => o.cloneNode(true)));
      fmt.value = formats.includes(panel.dataset.format) ? panel.dataset.format : formats[0];
      if (key) key = key.replace(/-deb$/, '-' + fmt.value);
    }
    const hint = chosen.querySelector('.package-hint');
    const requested = allCpus.find(opt => opt.value === wanted);
    hint.textContent = mismatch ? '暂无 ' + requested.textContent + ' 版本。请改选客户端，或选择其他设备的架构。'
      : split ? '此应用按架构分包，常见安卓设备可选 ARM64。' : '';
    hint.hidden = !hint.textContent;
    if (key) {
      a.setAttribute('href', key);
      a.removeAttribute('aria-disabled');
    } else {
      a.removeAttribute('href');
      a.setAttribute('aria-disabled','true');
    }
    const official = chosen.querySelector('.official');
    if (official) {
      official.parentElement.hidden = !key;
      if (key) official.setAttribute('href', key + '-github');
      else official.removeAttribute('href');
    }
    chosen.querySelector('.controls-slot').append(controls);
  }
  activeRows.set(panel.id, chosen);
  if (activePlatform === panel.id) {
    if (current && a?.getAttribute('href') !== current.key) stopTransfer();
    chosen.querySelector('.copy-slot').append(copyGroup);
    alternatives(panel);
  }
}
for (const panel of panels) {
  panel.setAttribute('role', 'tabpanel');
  const cpu = panel.querySelector('.arch');
  const fmt = panel.querySelector('.format');
  if (cpu && /aarch64|arm64/i.test(system)) cpu.value = 'arm64';
  if (panel.id === 'android') {
    if (platform === 'android' && /x86_64|amd64/i.test(ua)) cpu.value = 'amd64';
    else if (platform === 'android' && /armv7|armeabi/i.test(ua)) cpu.value = 'armv7';
    else if (platform !== 'android' || !/arm64|aarch64/i.test(ua)) cpu.value = 'universal';
  }
  if (fmt && /fedora|red hat|centos|suse/i.test(system)) fmt.value = 'rpm';
  if (fmt && /arch linux|manjaro/i.test(system)) fmt.value = 'appimage';
  if (cpu) panel.dataset.cpu = cpu.value;
  if (fmt) panel.dataset.format = fmt.value;
  controlsFor.set(panel, {cpu, fmt, allCpus: Array.from(cpu?.options || []), allFormats: Array.from(fmt?.options || [])});
  panel.addEventListener('change', e => {
    if (e.target === cpu) { panel.dataset.changed = 'true'; panel.dataset.cpu = cpu.value; }
    if (e.target === fmt) panel.dataset.format = fmt.value;
    update(panel);
  });
  update(panel);
}
if (platform === 'win' && navigator.userAgentData?.getHighEntropyValues) {
  // Only apply a late architecture hint if the user has not chosen one.
  navigator.userAgentData.getHighEntropyValues(['architecture', 'bitness']).then(hints => {
    const win = $('#win');
    if (hints.architecture === 'arm' && hints.bitness === '64' && !win.dataset.changed && !current) {
      win.dataset.cpu = 'arm64';
      update(win);
    }
  }).catch(() => {});
}
function select(id) {
  if (activePlatform && activePlatform !== id) stopTransfer();
  activePlatform = id;
  for (const panel of panels) panel.hidden = panel.id !== id;
  for (const tab of tabs) {
    const active = tab.hash === '#' + id;
    tab.setAttribute('aria-selected', String(active));
    tab.tabIndex = active ? 0 : -1;
  }
  const tab = $('#tab-' + id);
  $('.device-name').textContent = displayNames[id];
  const old = device.querySelector('.device-icon');
  if (old) old.remove();
  const image = tab.querySelector('svg').cloneNode(true);
  image.classList.add('device-icon');
  device.prepend(image);
  const chosen = activeRows.get(id);
  chosen.querySelector('.copy-slot').append(copyGroup);
  alternatives($('#' + id));
}
nav.setAttribute('role', 'tablist');
tabs.forEach((tab, index) => {
  tab.setAttribute('role', 'tab');
  tab.setAttribute('aria-controls', tab.hash.slice(1));
  tab.addEventListener('click', e => {
    e.preventDefault();
    select(tab.hash.slice(1));
    reveal($('#' + activePlatform));
  });
  tab.addEventListener('keydown', e => {
    const last = tabs.length - 1;
    const next = {Home: 0, End: last, ArrowLeft: index ? index - 1 : last,
                  ArrowRight: index === last ? 0 : index + 1}[e.key];
    if (typeof next !== 'number') return;
    e.preventDefault();
    select(tabs[next].hash.slice(1));
    tabs[next].focus();
  });
});
select(platform);
devices.open = false;
for (const [trigger, target] of [[device, devices], [$('.help-link'), help]]) {
  trigger.addEventListener('click', e => {
    e.preventDefault();
    target.open = true;
    target.querySelector('summary').focus({preventScroll:true});
    reveal(target);
  });
}

const notice = $('#notice');
let dismiss;
function message(text, delay) {
  clearTimeout(dismiss);
  notice.textContent = text;
  dismiss = setTimeout(() => { notice.textContent = ''; }, delay);
}
// Keep the native anchor (including right-click and no-script downloads).
// Fetch only a selected first-party package, never a caller-supplied URL.
const packages = new Map(Object.entries(ONECLASH_FILES));
const MiB = 1048576;
const transfer = $('#transfer'), title = $('#file-label'), state = $('#file-status');
const stats = $('#file-stats'), progress = $('#transfer progress'), save = $('#save-file');
const resume = $('#continue-file'), cancel = $('#cancel-file');
const origin = $('#file-origin');
const reasons = new Map([
  ['disk', '服务器磁盘余量不足'], ['oversize', '安装包已超过服务器总配额'],
  ['local', '服务器缓存异常'], ['rate', '上游限流，请稍后再试'],
  ['quota', '缓存暂时被占用'], ['busy', '下载服务繁忙'],
  ['missing', '当前发行尚未提供这个构建'], ['source', '暂时无法核实上游安装包']
]);
const capable = window.isSecureContext && window.crypto?.subtle && window.ReadableStream &&
    window.AbortController && Promise.allSettled && URL.createObjectURL && (!navigator.deviceMemory || navigator.deviceMemory >= 4);
const automatic = capable && navigator.deviceMemory >= 4 && platform === 'win' && /(?:Chrome|Edg)\//.test(ua) && !navigator.connection?.saveData;
let current, expiry;
class InvalidFile extends Error {}
function cancelWaits(job) {
  for (const wake of job.waiters) wake();
}
function retryDelay(response) {
  if (![429, 503].includes(response.status)) return 0;
  const value = (response.headers.get('Retry-After') || '').trim();
  let ms = 0;
  if (/^\d+$/.test(value)) ms = Number(value) * 1000;
  else if (/^[A-Za-z]{3}, \d\d [A-Za-z]{3} \d{4} \d\d:\d\d:\d\d GMT$/.test(value))
    ms = Date.parse(value) - Date.now();
  return ms > 0 ? ms : 0;
}
async function waitForServer(job) {
  // A response on either lane may extend the same deadline.
  while (validJob(job) && job.until > performance.now()) {
    await new Promise(resolve => {
      const wake = () => { clearTimeout(timer); job.waiters.delete(wake); resolve(); };
      const timer = setTimeout(wake, Math.ceil(job.until - performance.now()));
      job.waiters.add(wake);
    });
  }
}
function stopTransfer() {
  clearTimeout(expiry);
  if (current) {
    current.closed = true;
    cancelWaits(current);
    for (const request of current.requests.keys()) request.abort();
    current.bytes = null;
    current.queue.length = 0;
    if (current.blob) URL.revokeObjectURL(current.blob);
    current = null;
  }
  save.hidden = resume.hidden = transfer.hidden = true;
  origin.textContent = '';
  $('#file-direct')?.remove();
}
save.addEventListener('click', () => {
  if (!current?.blob || save.hidden) return;
  const link = document.createElement('a');
  link.href = current.blob;
  link.download = current.name;
  link.click();
});
cancel.addEventListener('click', stopTransfer);
window.addEventListener('pagehide', stopTransfer);
function validJob(job) { return current === job && !job.closed; }
function updateProgress(job, force) {
  if (!validJob(job)) return;
  const now = performance.now(), elapsed = now - job.time;
  if (!force && elapsed < 350) return;
  if (elapsed >= 350) {
    const rate = (job.done - job.last) * 1000 / elapsed / MiB;
    job.speed = job.speed ? 0.55 * job.speed + 0.45 * rate : rate;
    job.time = now;
    job.last = job.done;
  }
  progress.max = job.size;
  progress.value = job.done;
  const pct = Math.min(99, Math.floor(100 * job.done / job.size));
  state.textContent = '下载中 · ' + pct + '%';
  stats.textContent = (job.done / MiB).toFixed(1) + ' / ' + (job.size / MiB).toFixed(1) +
      ' MiB' + (job.speed ? '　' + job.speed.toFixed(2) + ' MiB/s' : '');
}
function validatePart(job, response, part) {
  const h = response.headers;
  if ([408, 429, 500, 502, 503, 504].includes(response.status)) {
    const reason = h.get('X-OneVPN-Reason'), delay = retryDelay(response);
    if (['oversize', 'disk', 'local'].includes(reason) || reason === 'rate' && delay > 60000)
      throw new InvalidFile(reason);
    throw Object.assign(Error(), {delay:Math.min(60000, delay), reason});
  }
  const range = /^bytes (\d+)-(\d+)\/(\d+)$/.exec(h.get('Content-Range'));
  const name = /^attachment; filename="(OneClash-(\d+(?:\.\d+){2,3})-[\w.-]+)"$/.exec(h.get('Content-Disposition'));
  const tag = h.get('ETag');
  if (response.status !== 206 || !range || !name || !/^"[0-9a-f]{64}"$/.test(tag) ||
      name[1] !== packages.get(job.key).replace('{}', name[2]) ||
      (h.has('X-OneVPN-Version') && h.get('X-OneVPN-Version') !== name[2]) ||
      h.get('Content-Type') !== 'application/octet-stream' || h.has('Content-Encoding'))
    throw new InvalidFile();
  const size = Number(range[3]), end = Math.min(part.end, size);
  if (!Number.isSafeInteger(size) || size < 1 || Number(range[1]) !== part.next ||
      Number(range[2]) !== end - 1 || end <= part.next || Number(h.get('Content-Length')) !== end - part.next)
    throw new InvalidFile();
  if (!job.tag) {
    if (size > 144 * MiB) throw new InvalidFile('size');
    try { job.bytes = new Uint8Array(size); } catch { throw new InvalidFile('memory'); }
    job.name = name[1];
    job.size = size;
    job.tag = tag;
    part.end = job.cursor = end;
    title.textContent = job.name;
    job.time = performance.now();
    job.ready();
  } else if (job.size !== size || job.name !== name[1] || job.tag !== tag) {
    throw new InvalidFile();
  }
  const source = h.get('X-OneVPN-Cache');
  if (source === 'fallback') job.source = 'fallback';
  else if (job.source !== 'fallback' && source !== 'verified') job.source = 'cached';
  origin.textContent = 'v' + name[2] + ' · ' + (job.source === 'fallback' ?
      '已回退至校验通过的缓存，无法确认最新版本' : job.source === 'cached' ?
      '已校验缓存，未核实最新版本' : '已核实最新发布');
}
async function receive(job, part, lane) {
  const controller = new AbortController();
  job.requests.set(controller, {part, start:performance.now(), offset:part.next});
  let timer;
  function deadline(ms) {
    clearTimeout(timer);
    timer = setTimeout(() => controller.abort(), ms);
  }
  // The first range opts in to preparation. No authentication material is sent upstream.
  deadline(job.tag ? 15000 : 30000);
  try {
    const headers = {Range: 'bytes=' + part.next + '-' + (part.end - 1)};
    if (job.tag) headers['If-Range'] = job.tag;
    else headers['X-OneVPN-Prepare'] = '1';
    const response = await fetch(job.key, {headers, mode:'same-origin', redirect:'error',
      credentials:lane, referrerPolicy:'no-referrer', cache:'no-store', signal:controller.signal});
    if (!validJob(job) || part.moved) return;
    validatePart(job, response, part);
    const reader = response.body.getReader();
    while (true) {
      deadline(12000);
      const {done, value} = await reader.read();
      if (!validJob(job) || part.moved) return;
      if (done) break;
      if (part.next + value.length > part.end) throw new InvalidFile();
      job.bytes.set(value, part.next);
      part.next += value.length;
      job.done += value.length;
      updateProgress(job);
    }
    if (part.next !== part.end) throw Error();
  } finally {
    clearTimeout(timer);
    job.requests.delete(controller);
    controller.abort();
  }
}
// If one connection becomes much slower, the other can finish its tail.
// Freeze the original reader before handing off only the missing bytes.
function takeTail(job, rate) {
  if (!job.dual || job.moved || !rate) return;
  for (const [request, {part, start, offset}] of job.requests) {
    const age = (performance.now() - start) / 1000;
    const left = (part.end - part.next) / MiB;
    if (part.moved || age < 0.8 || left < 0.0625) continue;
    const other = (part.next - offset) / MiB / age;
    if (other * 1.8 >= rate || (other && left / other < left / rate + 0.8)) continue;
    part.moved = job.moved = true;
    request.abort();
    return {next:part.next, end:part.end};
  }
}
// Workers draw non-overlapping ranges from the same queue. Faster responses
// earn larger ranges. A retry continues at the last byte actually received.
async function worker(job, lane, rate) {
  while (validJob(job)) {
    await waitForServer(job);
    if (!validJob(job)) return;
    let part = job.queue.shift();
    if (!part && job.cursor >= job.size) {
      part = takeTail(job, rate);
      if (!part) return;
    }
    if (!part) {
      const remaining = (job.size - job.cursor) / MiB;
      // Let a faster peer take the last block instead of holding it up.
      if (job.dual && job.requests.size && job.best > rate * 1.8 &&
          remaining <= Math.min(12, job.best * 2)) return;
      const cap = job.dual && job.requests.size && remaining > 3 ? Math.min(24, Math.ceil(remaining * 0.65)) : 24;
      const block = Math.min(cap, Math.max(0.25, Math.round(rate * 15) / 4)) * MiB;
      part = {next: job.cursor, end: Math.min(job.size, job.cursor + block)};
      job.cursor = part.end;
    }
    const start = performance.now(), offset = part.next;
    try {
      await receive(job, part, lane);
    } catch (err) {
      if (part.moved) return;
      if (!validJob(job)) {
        if (part.next < part.end) job.queue.push(part);
        return;
      }
      if (err instanceof InvalidFile) throw err;
      if (part.next < part.end) {
        job.queue.unshift(part);
        const now = performance.now();
        if (err.reason === 'pending' && !job.tag) {
          if (now + (err.delay || 3000) >= job.prepareUntil) throw err;
          job.until = now + (err.delay || 3000);
          state.textContent = '服务器正在获取并校验安装包';
          stats.textContent = '准备完成后会自动下载。可取消等待，或打开官方发布页。';
          continue;
        }
        if (job.until <= now && ++job.retries > 3) throw err;
        const delay = err.delay || 500 * 2 ** (job.retries - 1);
        job.until = Math.max(job.until, now + delay);
        const why = reasons.get(err.reason);
        state.textContent = (why ? why + ' · ' : '') + '等待重试 · ' + job.retries + '/3';
        stats.textContent = '约 ' + Math.ceil((job.until - now) / 1000) + ' 秒后自动重试，可取消或使用备用下载。';
        continue;
      }
    }
    if (part.moved) return;
    if (!validJob(job)) {
      if (part.next < part.end) job.queue.push(part);
      return;
    }
    rate = (part.next - offset) * 1000 / Math.max(1, performance.now() - start) / MiB;
    job.best = Math.max(job.best, rate);
  }
}
async function launch(job) {
  const promises = [];
  job.retries = job.speed = job.best = 0;
  job.until = 0;
  job.waiters = new Set();
  job.moved = false;
  job.last = job.done;
  job.time = performance.now();
  job.prepareUntil = job.time + 240000;
  job.closed = false;
  state.textContent = job.tag ? '正在续传' : '正在准备安装包';
  stats.textContent = '请保持此页打开，可切换到其他标签页。';
  resume.hidden = true;
  try {
    // Wait for verified metadata, not an entire slow first block. A very
    // fast first response or a data-saver preference keeps one connection.
    job.dual = false;
    const headers = new Promise(resolve => { job.ready = resolve; });
    const primary = worker(job, 'same-origin', 1);
    promises.push(primary);
    if (!navigator.connection?.saveData) {
      promises.push((async () => {
        if (!job.tag) await Promise.race([headers, primary]);
        if (!validJob(job) || !job.tag || job.size - job.done <= 2 * MiB) return;
        const delay = 150 - (performance.now() - job.time);
        if (delay > 0) await new Promise(resolve => setTimeout(resolve, delay));
        if (!validJob(job) || job.done - job.last >= MiB || job.size - job.done <= 2 * MiB) return;
        // Chromium can put the credential-free request on a second HTTP/2
        // connection. Engines sharing one flow still get bounded retries.
        job.dual = true;
        await worker(job, 'omit', 0.27);
      })());
    }
    await Promise.all(promises);
    if (!validJob(job)) return;
    if (job.done !== job.size) throw new InvalidFile();
    updateProgress(job, true);
    state.textContent = '正在校验 SHA-256';
    let digest;
    try { digest = new Uint8Array(await crypto.subtle.digest('SHA-256', job.bytes)); }
    catch { throw new InvalidFile('memory'); }
    if (!validJob(job)) return;
    const hex = Array.from(digest, b => b.toString(16).padStart(2,'0')).join('');
    if ('"' + hex + '"' !== job.tag) throw new InvalidFile();
    try { job.blob = URL.createObjectURL(new Blob([job.bytes], {type:'application/octet-stream'})); }
    catch { throw new InvalidFile('memory'); }
    job.bytes = null;
    job.closed = true;
    save.hidden = false;
    cancel.textContent = '关闭';
    state.textContent = '校验通过 · 100%';
    stats.textContent = '未弹出保存提示时，可点「再次保存」。';
    save.click();
    expiry = setTimeout(stopTransfer, 120000);
  } catch (error) {
    if (!validJob(job)) return;
    // Settle other requests before offering resume so no stale writes race it.
    job.closed = true;
    cancelWaits(job);
    for (const request of job.requests.keys()) request.abort();
    await Promise.allSettled(promises);
    if (current !== job) return;
    if (error instanceof InvalidFile || job.done === job.size) {
      job.bytes = null;
      cancel.textContent = '关闭';
      const native = ['size', 'memory'].includes(error.message);
      state.textContent = native ? '请使用普通下载' : reasons.get(error.message) ||
          (error instanceof InvalidFile ? '安装包信息变化或校验失败' : '未能获取安装包');
      stats.textContent = native ? '文件过大或浏览器可用内存不足，未保存文件。' :
          '未保存文件。可以打开官方发布页，或稍后重新下载。';
      if (native) {
        const link = document.createElement('a');
        link.id = 'file-direct';
        link.textContent = '普通下载';
        link.download = '';
        link.referrerPolicy = 'no-referrer';
        link.href = job.key;
        save.before(link);
      }
    } else {
      resume.hidden = false;
      state.textContent = job.tag ? '下载中断' : reasons.get(error.reason) || '未能获取安装包';
      stats.textContent = job.tag ? '本页保留进度 5 分钟，网络恢复后可继续。' : '可继续重试首段，或选择 GitHub 备用下载。';
    }
    expiry = setTimeout(stopTransfer, 300000);
  }
}
resume.addEventListener('click', () => {
  if (!current?.closed || resume.hidden) return;
  clearTimeout(expiry);
  launch(current);
});
function begin(key) {
  if (!packages.has(key)) return;
  if (current && (!current.closed || current.bytes)) {
    message('已有下载任务，请先完成或取消。', 3500);
    reveal(transfer);
    return;
  }
  stopTransfer();
  current = {key, queue:[{next:0,end:MiB}], cursor:0, done:0, requests:new Map()};
  title.textContent = 'OneClash';
  progress.removeAttribute('value');
  cancel.textContent = '取消';
  transfer.hidden = false;
  launch(current);
  transfer.scrollIntoView({block:'nearest'});
}
for (const a of all('article a[download]')) {
  const method = a.parentElement.querySelector('.method');
  const enhanced = capable && method;
  const primary = enhanced && automatic && a.closest('#win');
  if (enhanced) {
    method.hidden = false;
    method.previousElementSibling.hidden = true;
    method.textContent = primary ? '普通下载' : '分段下载';
    method.addEventListener('click', () => {
      const key = a.getAttribute('href');
      if (!packages.has(key)) return;
      if (!primary) return begin(key);
      const direct = document.createElement('a');
      direct.href = key;
      direct.download = '';
      direct.referrerPolicy = 'no-referrer';
      direct.click();
    });
  }
  a.addEventListener('click', e => {
    if (!a.hasAttribute('href')) {
      e.preventDefault();
      a.closest('article').querySelector('.arch').focus();
      return;
    }
    if (e.defaultPrevented) return;
    if (primary && !e.ctrlKey && !e.metaKey && !e.shiftKey && !e.altKey && !e.button) {
      e.preventDefault();
      begin(a.getAttribute('href'));
    } else {
      message('正在准备安装包。首次下载需要校验，请稍候。', 6500);
    }
  });
}
for (const a of all('.open')) {
  a.addEventListener('click', () => message('请允许浏览器打开应用。没有响应时，可复制订阅链接手动导入。', 5500));
}
const copy = $('#copy');
const input = $('#manual');
copy.hidden = false;
copy.addEventListener('click', async () => {
  const url = new URL('clash.yaml', location.href).href;
  try {
    await navigator.clipboard.writeText(url);
    input.hidden = true;
    input.value = '';
    message('已复制订阅链接，请在客户端粘贴。', 2600);
  } catch {
    input.hidden = false;
    input.value = url;
    input.focus();
    input.select();
    input.setSelectionRange(0, url.length);
    message('浏览器未允许自动复制，请手动复制已选中的链接。', 5000);
  }
});
function conceal() {
  input.value = '';
  input.hidden = true;
}
input.addEventListener('keydown', e => {
  if (e.key === 'Escape') { conceal(); copy.focus(); }
});
input.addEventListener('blur', conceal);
window.addEventListener('pagehide', conceal);
function protocol(value) {
  if (/^h3(-|$)/.test(value)) return 'HTTP/3 · QUIC';
  if (value === 'h2') return 'HTTP/2';
  if (value === 'http/1.1') return 'HTTP/1.1';
  return '';
}
const timing = performance.getEntriesByType?.('navigation')[0];
$('#protocol').textContent = protocol(timing?.nextHopProtocol);
const speed = $('#speed');
const output = $('output');
speed.hidden = false;
speed.addEventListener('click', async () => {
  speed.disabled = true;
  output.textContent = '正在从当前服务器下载…';
  const url = new URL('speed', location.href);
  url.searchParams.set('sample', Date.now());
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 60000);
  try {
    const start = performance.now();
    const response = await fetch(url, {cache: 'no-store', signal: controller.signal, redirect: 'error'});
    if ([429, 503].includes(response.status)) {
      output.textContent = '下载服务繁忙，未测得速度，请稍后再试。';
      return;
    }
    if (!response.ok) throw Error();
    const bytes = (await response.arrayBuffer()).byteLength;
    const elapsed = performance.now() - start;
    if (bytes !== 2097152 || elapsed <= 0) throw Error();
    const entry = performance.getEntriesByName(url.href).pop();
    const transport = protocol(entry?.nextHopProtocol);
    output.textContent = (bytes * 8 / elapsed / 1000).toFixed(2) + ' Mbps' +
      (transport ? ' · ' + transport : '') + '（含首包等待）';
  } catch {
    output.textContent = '测速服务暂不可用，未测得速度。';
  } finally {
    clearTimeout(timer);
    speed.disabled = false;
  }
});
document.documentElement.classList.add('enhanced');
basic = null;
} catch {
  main.replaceWith(basic);
}
})();""".replace("ONECLASH_FILES", json.dumps(
    {key: downloads.CLIENTS[key][1] for key in downloads.OFFICIAL.values()}, separators=(",", ":")))
COPY_HASH = "sha256-" + base64.b64encode(hashlib.sha256(COPY_JS.encode()).digest()).decode()


IMPORT_CSS = """
:root{
 color-scheme:light;--ink:#163e45;--sub:#365f65;--soft:#486a72;--accent:#006b65;--mint:#dff7f3;
 --paper:#f7fbfb;--card:#fff;--line:#dfedef;--h1:#e3faf6;--h2:#f9fcfa;--h3:#c7f2ed;--wash:#eaf7f6;
 --plate:linear-gradient(126deg,#cef2ef 1%,#e8f5f4 47%,#fcf2f4 87%);
 --teal:linear-gradient(112deg,#00766d,#006860);
 font:93.75%/1.56 -apple-system,BlinkMacSystemFont,"Segoe UI","Microsoft YaHei UI","PingFang SC","Noto Sans CJK SC",sans-serif
}
*{box-sizing:border-box}html{min-width:280px}body{margin:0;color:var(--ink);background:var(--plate) fixed;min-height:100vh;
 display:flex;align-items:center;justify-content:center;padding:clamp(20px,4vh,58px) 24px;overflow-wrap:anywhere}
a{color:inherit;text-decoration:none}button,select,input{color:inherit;font:inherit;border:0;background:none}button,a,summary,select{cursor:pointer;touch-action:manipulation}
button{padding:0}button:disabled{cursor:progress}a:focus-visible,button:focus-visible,summary:focus-visible,input:focus-visible,label:focus-within{
 outline:3px solid var(--accent);outline-offset:3px}h1,h2,h3,p{margin:0}h1,h2,h3,.brand{font-weight:700;line-height:1.34}
[hidden]{display:none!important}.sprites{position:absolute;overflow:hidden}.icon{display:block;width:1.24em;height:1.24em;
 flex:none;fill:none;stroke:currentColor;stroke-linecap:round;stroke-linejoin:round;stroke-width:1.75}
main{isolation:isolate;position:relative;min-width:0;width:min(100%,960px);margin:auto;background:var(--paper);
 border:1px solid #ffffffda;border-radius:30px;box-shadow:0 26px 75px -24px #2349523b;overflow:hidden}
.hero{position:relative;isolation:isolate;overflow:hidden;min-height:284px;background:
 radial-gradient(ellipse at 102% -12%,#fce8ec99,transparent 54%),linear-gradient(112deg,var(--h1),var(--h2) 49%,var(--h3));padding:23px 36px 32px}
.hero:before{content:"";position:absolute;inset:-90% -3% -70% -40%;opacity:.8;z-index:-2;
 background:repeating-radial-gradient(ellipse at 73% 73%,transparent 0,transparent 79px,#fff 80px,transparent 81px)}
header,.brand,.device,.help-link,.app-row,h2,h3,.package,.switch,.controls,.picker,.links,.links a,.summary,
 .tools,.get,.open,#copy,#speed,footer,summary,nav,nav a,#alternates,#alternates button{display:flex;align-items:center}
header{justify-content:space-between}header,.welcome{position:relative;z-index:1}
.brand{gap:10px;font-size:1.6rem;letter-spacing:-.8px}.brand span,.mark.oc{background:var(--oneclash) no-repeat center/contain}
.brand span{width:36px;height:36px}.help-link{font-size:0.9333rem;color:var(--sub);font-weight:600;gap:8px;padding:8px 0 8px 8px}
.help-link:hover,.device:hover,summary:hover{color:var(--accent)}.help-link .icon{width:17px;height:17px}
.art{position:absolute;z-index:-1;right:0;bottom:0;width:61%;height:98%;pointer-events:none;
 background:var(--breeze) no-repeat right -13px top 18px/cover;mask-image:linear-gradient(90deg,transparent 0,#000 26%)}
.welcome{width:max-content;max-width:60%;margin:37px 0 0 5px}
h1{font-size:clamp(1.933rem,3.8vw,2.467rem);letter-spacing:.025em}
.welcome p{margin:10px 0 18px;color:var(--sub);font-size:1.067rem}.welcome br{display:none}
.device{gap:9px;width:fit-content;min-height:38px;border-radius:11px;padding:5px 11px;background:#ffffffba;font-weight:550;font-size:0.9333rem}
.device .icon:last-child{width:15px;height:15px;color:var(--sub)}
.sheet{padding:0 25px;margin-top:21px}.panels{display:flex;flex-direction:column}
.panel{min-width:0;scroll-margin:16px}article{display:grid;grid-template-columns:1fr 1fr;gap:18px;margin-bottom:16px}
.step,details{min-width:0;border:1px solid var(--line);background:var(--card);border-radius:19px}
.step{display:flex;flex-direction:column;padding:21px 23px}
h2{font-size:1.2rem;gap:11px;letter-spacing:.015em}h2 b{border-radius:10px;display:grid;place-items:center;color:var(--accent);background:var(--mint);width:36px;height:31px;font-size:0.9333rem;font-variant-numeric:tabular-nums}
.app-row{gap:12px;margin:17px 0 10px;min-height:50px}.mark{flex:none;background:var(--wash);border-radius:13px;width:46px;height:46px;display:block}
.mark:not(.oc){padding:4px}.intro{flex:1;min-width:0}.intro h3{font-size:1.133rem;gap:7px;flex-wrap:wrap}.intro p{font-size:0.8667rem;color:var(--soft);margin-top:2px}
em{display:none;font-size:0.7333rem;padding:2px 6px;background:var(--mint);color:var(--accent);border-radius:6px;font-style:normal}
.chooser,.switch,.picker{position:relative;min-width:0}.switch{color:var(--accent);font-size:0.8667rem;gap:6px;min-height:40px;white-space:nowrap}
.switch .icon{width:14px;height:14px;transform:rotate(-90deg)}.switch select{position:absolute;inset:0;width:100%;height:100%;opacity:0}
select,option{background:var(--card);color:var(--ink)}select{max-width:100%;min-width:0}
.package{margin:auto 0 12px;gap:5px;min-height:30px;justify-content:space-between;flex-wrap:wrap}
.package-hint{margin:-3px 0 12px;font-size:0.8333rem;line-height:1.5;color:var(--sub)}
.get[aria-disabled=true]{opacity:.55;cursor:default;transform:none}
.tip{color:var(--soft);font-size:0.8rem;line-height:1.5}.controls-slot:empty{display:none}.controls{gap:8px;justify-content:flex-end;max-width:100%}
.picker{border-radius:8px;color:var(--sub);background:var(--paper);font-size:0.8rem}.picker .icon{width:13px;height:13px;position:absolute;right:7px;pointer-events:none}
.picker select{font-size:inherit;appearance:none;-webkit-appearance:none;background:none;border:none;color:inherit;border-radius:8px;min-height:30px;padding:0 23px 0 9px}
.get,.open,#copy,#speed{justify-content:center;gap:8px;font-weight:650}.get,.open{width:100%;min-height:49px;border-radius:13px;font-size:1.067rem;
 color:white;background:var(--teal);box-shadow:0 7px 17px #009e931f;transition:filter .15s,transform .15s}
.get:hover,.open:hover{filter:brightness(1.04);transform:translateY(-1px)}.get:active,.open:active{transform:translateY(1px)}
.alternative{display:flex;align-items:center;justify-content:center;gap:4px;flex-wrap:wrap;color:var(--soft);font-size:0.8667rem;margin-top:10px}
.method{font-size:0.9333rem;color:var(--accent);font-weight:600;min-height:36px}.method:hover{text-decoration:underline}
.method:after{content:'';display:inline-block;height:13px;vertical-align:-1px;margin:0 10px 0 14px;border-right:1px solid var(--line)}
#transfer{border:1px solid var(--line);border-radius:17px 15px 18px 16px;background:var(--card);padding:13px 18px;margin-bottom:16px;font-variant-numeric:tabular-nums;scroll-margin:14px}
.transfer-line,.transfer-controls{display:flex;align-items:center;gap:5px 12px;flex-wrap:wrap}
.transfer-line{justify-content:space-between;font-size:0.8667rem;color:var(--sub)}
#file-release{color:var(--accent);font-weight:600;display:inline-flex;align-items:center;gap:5px;min-height:32px}
#file-release:hover,#file-direct:hover{text-decoration:underline}
#file-origin{flex:1 1 190px}
#file-label{color:var(--ink);font-size:0.9333rem;overflow-wrap:anywhere}#file-status,.transfer-controls{color:var(--accent);font-weight:600}
#file-stats{flex:1 1 150px}#cancel-file{color:var(--sub)}.transfer-controls>*{min-height:32px;display:inline-flex;align-items:center}
#transfer progress{display:block;appearance:none;width:100%;height:7px;margin:10px 0 4px;border:0;border-radius:8px;overflow:hidden;color:var(--accent);background:var(--wash);accent-color:var(--accent)}
#transfer progress::-webkit-progress-bar{background:var(--wash)}
#transfer progress::-webkit-progress-value{background:var(--teal);border-radius:8px}
#transfer progress::-moz-progress-bar{background:var(--teal);border-radius:8px}
@media(max-width:540px){#transfer{margin-bottom:13px;padding:12px 15px 8px}.transfer-controls{margin-left:auto;gap:18px}#file-stats{flex-basis:100%}}
.release{padding-left:8px}.official,.release{display:inline-flex;align-items:center;justify-content:center;gap:5px;font-size:0.9333rem;font-weight:600;min-height:36px;color:var(--accent)}
.official .icon{width:15px;height:15px}.official:hover{text-decoration:underline}
.guide{color:var(--sub);margin:20px 0 auto;min-height:56px;font-size:0.9333rem;line-height:1.7}
.copy-group{text-align:center}.copy-slot{margin-top:11px}#copy{margin:auto;min-height:35px;color:var(--accent);font-size:0.9333rem}
#copy:hover{text-decoration:underline}#manual{width:100%;color:var(--ink);background:var(--paper);border-radius:8px;padding:8px;font-size:0.8667rem}
details{border-radius:16px;scroll-margin:20px}details+details{margin-top:12px}summary{gap:11px;list-style:none;padding:17px 22px;
 font-size:1rem;font-weight:600;min-height:57px}summary::-webkit-details-marker{display:none}summary .icon:last-child{margin-left:auto;transform:rotate(-90deg);width:16px}
details[open] summary .icon:last-child{transform:none}details[open] summary{color:var(--accent)}
.enhanced #help:not([open]){display:none}nav{margin:0 20px 12px;padding:5px;background:var(--paper);border-radius:14px;gap:5px;flex-wrap:wrap}
nav a{justify-content:center;flex:1;gap:8px;padding:9px 11px;border-radius:10px;color:var(--sub);font-size:0.9333rem;font-weight:550}
nav a:hover,nav a[aria-selected=true],#alternates button[aria-pressed=true]{background:var(--mint);color:var(--accent)}
#alternates{flex-wrap:wrap;padding:0 20px 17px;gap:6px}#alternates:empty{display:none}
#alternates button{gap:7px;font-size:0.9rem;font-weight:600;padding:7px 12px;border-radius:11px}#alternates .mark{width:27px;height:27px;border-radius:7px}
.help{padding:0 22px 20px;color:var(--sub);font-size:0.9333rem;line-height:1.8}.help p{margin:7px 0}.help h3{font-size:1rem;color:var(--ink);margin-top:12px}
.links,.summary,.tools{flex-wrap:wrap;gap:8px 16px}.links{margin:12px 0}.links a{gap:4px;color:var(--accent);font-size:0.8667rem}
.links .icon{width:14px;height:14px}.summary{font-size:0.8333rem;margin:15px 0;gap:4px 8px}.summary i{width:3px;height:3px;border-radius:50%;background:var(--soft)}
.tools{border-top:1px solid var(--line);padding-top:14px;font-size:0.8667rem}#speed{color:var(--accent);min-height:38px;background:var(--mint);padding:6px 11px;border-radius:9px}
#speed span{font-size:0.7333rem}#protocol{margin-left:auto}footer{font-size:0.8667rem;gap:7px;justify-content:center;color:var(--soft);padding:19px 16px 23px}
footer .icon{width:15px;height:15px}#notice{position:fixed;bottom:calc(22px + env(safe-area-inset-bottom));left:50%;transform:translateX(-50%);
 background:#143f47;color:#fff;font-size:0.9333rem;min-width:min(280px,90vw);max-width:min(480px,90vw);width:max-content;text-align:center;
 border-radius:13px;box-shadow:0 7px 35px #193e4930;padding:13px 18px;z-index:3;pointer-events:none}#notice:empty{display:none}
.basic{font-size:0.9333rem;color:var(--sub)}h2.basic{margin:12px 0}details.basic{padding:0 12px;margin-bottom:16px}
.enhanced .basic{display:none}
@media(min-width:741px){
 .import .open{order:2}.guide{margin:18px 0 2px;min-height:0}.copy-slot{margin:auto 0 10px}
 .copy-group{text-align:left}#copy{margin:0}#manual{margin:3px 0}
 .enhanced article[data-app=oc] .open{order:0;margin-top:auto}
 .enhanced article[data-app=oc] .copy-slot{margin:10px 0 0;min-height:36px}
 .enhanced article[data-app=oc] #copy{margin:auto;min-height:36px}
}
.ios em{display:inline-block}
@media(min-width:920px){em{display:inline-block}}
@media(max-width:880px){
 body{padding:24px 16px}.sheet{padding:0 16px;margin-top:16px}.step{padding:17px 16px}article{gap:13px}
 .hero{padding:22px 26px}.intro h3{font-size:1.067rem}.app-row{gap:9px}.mark{width:40px;height:40px}
}
@media(max-width:740px){
 body{align-items:flex-start;padding:clamp(14px,4vw,32px) clamp(12px,4vw,28px)}
 main{max-width:485px;border-radius:27px}
 .hero{min-height:243px;padding:22px 22px 18px;background:radial-gradient(circle at 94% 5%,#fce4e980,transparent 52%),
  linear-gradient(125deg,var(--h1),var(--h2) 63%,var(--h3))}
 .hero:before{inset:-35% -50% -30% -15%;background:repeating-radial-gradient(ellipse at 55% 82%,transparent 0,transparent 56px,#fff 57px,transparent 58px)}
 .art{width:min(51%,197px);height:auto;aspect-ratio:1;bottom:-1%;right:-2%;background:var(--mascot) no-repeat center/contain;mask-image:none}
 .brand{font-size:1.467rem;gap:9px}.brand span{width:33px;height:33px}.help-link{font-size:0.8667rem;gap:7px}.help-link .icon{width:15px;height:15px}
 .welcome{margin:38px 0 0;max-width:63%}h1{font-size:clamp(1.4rem,5.95vw,1.733rem);letter-spacing:.012em}
 .welcome p{font-size:0.9333rem;line-height:1.7;margin:10px 0 13px}.welcome br{display:block}
 .device{padding:0;background:none;gap:6px;font-size:0.8667rem;min-height:33px}.device .icon:last-child{width:13px}
 .sheet{margin-top:14px;padding:0 15px}article{grid-template-columns:1fr;gap:13px;margin-bottom:13px}
 .step{padding:18px 18px 19px;border-radius:18px}h2{font-size:1.1rem;gap:10px}h2 b{width:33px;height:28px;font-size:0.8667rem;border-radius:9px}
 .app-row{margin:16px 0 10px;gap:11px;min-height:46px}.mark{width:42px;height:42px}.intro h3{font-size:1.067rem}.intro p{font-size:0.8rem}
 .package{margin:0 0 12px;min-height:0}.tip{font-size:0.7667rem}.switch{font-size:0.8667rem;gap:4px}.picker{font-size:0.8rem}
 .guide{font-size:0.8667rem;margin:14px 0 15px;min-height:0}.get,.open{min-height:47px;border-radius:12px}
 .copy-slot{margin-top:10px}.copy-slot:empty{display:none}#copy{font-size:0.9333rem;min-height:32px}.import{padding-bottom:15px}
 summary{font-size:0.9333rem;padding:16px 18px}nav,#alternates{gap:4px;margin:0 14px 13px}nav a{font-size:0.8rem;flex-basis:27%;gap:5px}
 #alternates{padding:0}#alternates button{font-size:0.8333rem;padding:6px 9px}.help{padding:0 16px 17px;font-size:0.9rem}
 footer{font-size:0.8rem;padding:18px 10px 21px}
}
@media(max-width:400px){
 body{padding:12px 10px}main{border-radius:23px}.hero{padding:16px 17px 13px;min-height:218px}
 .art{width:min(50%,176px)}.welcome{margin-top:30px}.welcome p{font-size:0.8667rem;margin:9px 0 12px}.device{font-size:0.8333rem}
 .sheet{padding:0 11px;margin-top:12px}.step{padding:16px 15px}.guide{margin:13px 0}.import{padding-bottom:13px}
 .app-row{gap:9px;margin:13px 0 9px}.mark{width:37px;height:37px}.intro h3{font-size:1rem}.intro p{font-size:0.7667rem}
 .switch{font-size:0.8rem}.package{margin-bottom:10px}.get,.open{min-height:45px;font-size:1rem}h2{font-size:1.067rem}
}
@media(max-width:348px){
 body{padding:8px 5px}.hero{padding:14px}.sheet{padding:0 8px}.step{padding:14px 12px}
 .welcome{margin-top:28px}.art{right:-6%}.app-row{flex-wrap:wrap}.intro{min-width:100px}.switch{font-size:0.7667rem}.tip{font-size:0.7333rem}
 .brand{font-size:1.333rem}.brand span{width:30px;height:30px}.mark{width:30px;height:30px}h1{font-size:1.333rem}
}
@media(prefers-color-scheme:dark){
 :root{color-scheme:dark;--ink:#e3f6f5;--sub:#b2cecf;--soft:#91b0b7;--accent:#50dccc;--mint:#15423f;
  --paper:#0f2025;--card:#172c32;--line:#2e484e;--h1:#133f42;--h2:#143136;--h3:#184647;--wash:#264448;
  --plate:linear-gradient(128deg,#143b3b,#101e25 62%,#272229);--teal:linear-gradient(112deg,#03766d,#00625c)}
 main{border-color:#2a444a}.hero{background:linear-gradient(130deg,var(--h1),var(--h2) 63%,var(--h3))}.hero:before{opacity:.08}
 .device{background:none}.art{filter:brightness(.9)}#notice{background:#e0f7f4;color:#133d43}
}
/* Ink */
:root{--p-ink:#275962;--p-paper:#FFFEF8;--p-mint:#8EE4D5;--p-jade:#079F9A;--p-fog:#D5F7EF;--p-pink:#FF93AE;--p-rose:#D65379;--p-peach:#FFF0E9;--p-honey:#FFDA77;--p-snow:#FFFFFF;--p-denim:#58849A}
@media(prefers-color-scheme:dark){:root{--p-ink:#ACE4DE;--p-paper:#285056;--p-mint:#499F98;--p-jade:#50D4C0;--p-fog:#236562;--p-pink:#FE97B2;--p-rose:#FFB2C5;--p-peach:#5F414B;--p-honey:#FFCF74;--p-snow:#EEFFFC;--p-denim:#87B7C8}}
.get,.open{position:relative;border:1.7px solid #097973;border-radius:15px 12px 14px 11px/13px 15px 12px 14px;
 background:linear-gradient(164deg,#00756b,#00635f);box-shadow:0 2px #097973,0 6px 12px #009e931c}
.get:before,.open:before,.get:after,.open:after{content:"";position:absolute;pointer-events:none;width:12px;height:7px}
.get:before,.open:before{top:4px;left:5px;border:2px solid #ffffffdb;border-width:2px 0 0 2px;border-radius:13px 0 0}
.get:after,.open:after{bottom:4px;right:5px;border:1.6px solid #ffffffa0;border-width:0 1.6px 1.6px 0;border-radius:0 0 11px}
.get .icon,.open .icon{height:24px;width:24px}
h1{position:relative;width:fit-content}
h1:before,h1:after{content:"";position:absolute;bottom:.12em;left:0;width:99%;background:#1ecdb936;height:.29em;
 border-radius:46% 19% 38% 16%;z-index:-1;transform:rotate(-1.1deg)}
h1:after{opacity:.74;bottom:.04em;left:20%;height:.075em;width:77%;transform:rotate(-.6deg);background:#11bea968}
.hero>.icon{position:absolute;left:42%;top:24%;width:30px;height:30px;transform:rotate(-11deg)}
.hero>.icon:last-child{left:39.4%;top:37%;width:17px;height:17px}
header .help-link .icon{height:22px;width:22px}
h2 b{border:1.3px solid #68cbbf;border-radius:12px 10px 13px 9px;transform:rotate(-3deg)}
.import h2 b{transform:rotate(3deg);color:#9b3657;background:#fff0f3;border-color:#ec99af}
.picker,.device{border:1px solid #70bdb861;border-radius:12px 8px 10px 9px}
summary .icon:first-child{width:22px;height:22px}
nav a[aria-selected=true],#alternates button[aria-pressed=true]{box-shadow:inset 0 0 0 1px #5bcab9}
@media(max-width:740px){
 .hero>.icon{left:44%;top:24%;width:20px;height:20px}
 .hero>.icon:last-child{display:none}
 .device{border:0}
 .get .icon,.open .icon{width:22px;height:22px}
}
@media(max-width:395px){
 .hero>.icon{top:22%;left:43%}
}
@media(prefers-color-scheme:dark){
 .get,.open{border-color:#70dccc;box-shadow:0 2px #38837e;background:linear-gradient(137deg,#08756c,#02615c)}
 .import h2 b{background:#573543;color:#ffb5c7}
}
.app-row,.controls{flex-wrap:wrap}.switch,.switch-slot,.picker,.picker select{max-width:100%}
.switch{white-space:normal}.picker select{min-height:2.2em}
h2 b{min-width:2.4em;min-height:2em}.intro{min-width:7em}
.get,.open{padding:7px 12px;text-align:center}
@media(max-width:365px){.intro{min-width:min(115px,100%)}}

#alternates:not(:empty){display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:8px}
#alternates button{text-align:left;min-height:46px;border:1px solid var(--line);line-height:1.35;overflow-wrap:anywhere}
#alternates button[aria-pressed=true]{border-color:transparent}
#alternates button:focus-visible,#alternates button:hover{border-color:var(--accent);background:var(--mint)}
#alternates .mark{width:29px;height:29px}
@media(max-width:740px){
 #alternates:not(:empty){grid-template-columns:repeat(2,minmax(0,1fr));gap:7px}
 #alternates button{min-height:45px;padding:6px 8px;gap:6px}
 #alternates .mark{width:25px;height:25px}
}
@media(max-width:365px){
 #alternates:not(:empty){gap:5px}
 #alternates button{font-size:0.8rem;padding:6px}
 #alternates .mark{width:22px;height:22px}
}
@media(prefers-reduced-motion:reduce){*{transition:none!important;scroll-behavior:auto!important}}
"""


# Self-contained artwork supplied by OneClash.
# Keep these at module scope, never repeat image bytes in each private page.
MASCOT_WEBP = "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"
BREEZE_WEBP = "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"
# Use the same approved artwork as the connected desktop and Android icons.
# A 64 px PNG frame from OneClash.ico is installed as the favicon.
ONECLASH_PNG = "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"
FAVICON = "data:image/png;base64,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"

ROOT = Path("/opt/onevpn/assets")
ASSETS = {}
MIME = {"css": "text/css", "js": "text/javascript", "png": "image/png", "webp": "image/webp"}
LEGACY = {"copy.js": "e4724800fbfd5543f8737af933af0dc4669c66cfb54d91eb923cceb04bc0a57d.js",
          "base.css": "536a9c3fe0fdc351c89806d3c3675d0ba6c4b394d71efcc9138c1d2dc2d480ad.css"}


def register(content, ext):
    name = hashlib.sha256(content).hexdigest() + "." + ext
    ASSETS[name] = content
    return "/assets/" + name


FAVICON = register(base64.b64decode(FAVICON.split(",", 1)[1], validate=True), "png")
MARK = register(base64.b64decode(ONECLASH_PNG, validate=True), "png")
MASCOT = register(base64.b64decode(MASCOT_WEBP, validate=True), "webp")
BREEZE = register(base64.b64decode(BREEZE_WEBP, validate=True), "webp")
IMPORT_CSS += f':root{{--oneclash:url("{MARK}");--mascot:url("{MASCOT}");--breeze:url("{BREEZE}")}}'
STYLE = register(IMPORT_CSS.encode(), "css")
STYLE_HASH = "sha256-" + base64.b64encode(hashlib.sha256(IMPORT_CSS.encode()).digest()).decode()
SCRIPT = register(COPY_JS.encode(), "js")


def valid_name(name):
    return isinstance(name, str) and bool(re.fullmatch(r"[0-9a-f]{64}\.(css|js|webp|png)", name))


def file_routes(tokens, previous=()):
    """Never use a request variable as a filename. The server can only serve these literals."""
    if not isinstance(previous, (tuple, list)) or len(previous) > 16 or not all(map(valid_name, previous)):
        raise ValueError("无法核对上一版门户资源。")

    def route(name, paths, cache):
        mime = MIME[name.rsplit(".", 1)[1]]
        return {"match": [{"method": ["GET", "HEAD"], "path": paths}],
                "handle": [{"handler": "headers", "response": {"set": {
                    "Cache-Control": [cache], "Content-Type": [mime], "Referrer-Policy": ["no-referrer"],
                    "X-Content-Type-Options": ["nosniff"], "X-Robots-Tag": ["noindex, nofollow"]}}},
                           {"handler": "rewrite", "uri": "/" + name + "?"},
                           {"handler": "file_server", "root": str(ROOT)}],
                "terminal": True}

    for name in sorted(set(ASSETS) | set(previous)):
        legacy = next((key for key, value in LEGACY.items() if name == value), None)
        if legacy and name not in ASSETS:
            yield route(name, [f"/s/{t}/{legacy}" for t in tokens], "private, no-store")
        else:
            yield route(name, ["/assets/" + name], "public, max-age=31536000, immutable")


def legacy_files(web):
    """Rescue only byte-identical public v2.6.7 assets for pages already in flight."""
    result = {}
    if web.is_file() and not web.is_symlink():
        data = json.loads(web.read_bytes())
        for rule in data.get("apps", {}).get("http", {}).get("servers", {}).get("subscription", {}).get("routes", []):
            for handler in rule.get("handle", []):
                if handler.get("handler") == "static_response" and isinstance(handler.get("body"), str):
                    content = handler["body"].encode()
                    stamp = hashlib.sha256(content).hexdigest()
                    for name in LEGACY.values():
                        if stamp == name.split(".")[0]:
                            result[name] = content
    return result


def plan(manifest, web, installed, *, available=None):
    """Derive the active and previous generations and retire older, unmodified files only."""
    if (ROOT.is_symlink() or ROOT.exists() and (not ROOT.is_dir() or os.name == "posix"
            and (ROOT.stat().st_mode & 0o022 or ROOT.stat().st_uid != os.geteuid()))
            or manifest.is_symlink()):
        raise RuntimeError("门户资源目录或安装清单不安全，请核对归属和权限。")
    known = json.loads(manifest.read_bytes()) if installed and manifest.is_file() else {}
    old = set(known.get("_assets", []))
    recorded = {Path(n).name for n in known.get("_programs", {}) if Path(n).parent == ROOT}
    if not old <= recorded or not all(map(valid_name, recorded)):
        raise ValueError("门户资源清单无效。")
    previous = recorded - old if old == ASSETS.keys() else old - ASSETS.keys()
    data = dict(ASSETS)
    if installed and not old:
        data.update(legacy_files(web))
        previous = data.keys() - ASSETS.keys()
    for name in sorted(recorded | data.keys()):
        path = ROOT / name
        if path.is_symlink() or path.exists() and (not path.is_file() or path.stat().st_size > (1 << 20)
                or hashlib.sha256(path.read_bytes()).hexdigest() != name.split(".")[0]):
            raise RuntimeError("检测到被替换的门户静态资源，保留现场，请核对 " + name)
        if name in previous and name not in data:
            if path.is_file():
                data[name] = path.read_bytes()
            elif available and name in available:
                data[name] = available[name]
            else:
                raise RuntimeError("上一版门户静态资源缺失，请先恢复备份。")
    for name, content in data.items():
        if not valid_name(name) or hashlib.sha256(content).hexdigest() != name.split(".")[0]:
            raise ValueError("门户资源摘要不符。")
    retired = recorded - data.keys()
    return sorted(previous), [(ROOT / key, data.get(key), 0o644) for key in sorted(data.keys() | retired)]
ONEVPN_PORTAL_END
cat > "$src/profiles.py" <<'ONEVPN_PROFILES_END'
"""OneVPN profiles. Nothing is written to system paths by this module."""
import base64
import portal
import ipaddress
import json
import re
import secrets
import subprocess
import tempfile
import uuid
from pathlib import Path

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
RECOMMENDED = ("reality", "trojan", "hy2")
# Keep the stable protocol table and state readable by v2.5.6 on downgrade.
# One listener exposes two transports in the same subscription.
PROTOCOLS = {**{k: v[2] for k, v in NODES.items()}, "naive": "NaiveProxy"}
DEFAULT_PROTOCOLS = (*RECOMMENDED, "naive")
NAIVE_NAMES = {"naive-https": "Naive HTTPS", "naive-quic": "Naive QUIC"}
# Prefer both Naive transports when present. The fallback order is independent
# of the manual selector and URL-test order. Exclusions still apply per export.
STABLE_ORDER = ("naive-https", "naive-quic", "reality", "trojan", "anytls", "hy2",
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
CLIENT_IPV6 = {"auto": "自动，交给客户端按本地网络决定 IPv6 和 Fake-IP 地址池",
               "ipv4": "仅 IPv4，关闭订阅的全局 IPv6 和 DNS AAAA",
               "dual": "双栈，启用 IPv6、DNS AAAA 和 IPv6 Fake-IP 地址池",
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
GEO_BASE = "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo"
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


def cn_ruleset(name, source, behavior):
    return {"type": "http", "format": "mrs", "behavior": behavior,
            "url": f"{GEO_BASE}/{source}/cn.mrs", "path": f"./ruleset/{name}.mrs",
            "interval": 86400, "proxy": "OneVPN"}


def split_dns(family="dual", client="legacy"):
    if client not in CLIENT_IPV6:
        raise ValueError("未知的客户端 IPv6 策略。")
    local = ["+." + domain for domain in LAN_SUFFIXES]
    overseas = [doh(ip) + "#OneVPN" for ip in resolvers(family)]
    policy = {pattern: ["system"] for pattern in local}
    policy["rule-set:" + DOMESTIC] = CN_DOH
    for name in STEAM_DOMAINS:
        policy["rule-set:" + name] = CN_DOH if name == STEAM_DL else overseas
    policy.update({"+.cn": CN_DOH, "rule-set:" + CN_SITE: CN_DOH})
    # Resolve node hostnames independently so the first proxied DNS request can connect.
    enabled = family != "ipv4" if client == "legacy" else client != "ipv4"
    dns = {"enable": True, "ipv6": enabled, "enhanced-mode": "fake-ip", "fake-ip-filter": local,
           "default-nameserver": ["https://223.5.5.5/dns-query", "https://223.6.6.6/dns-query"],
           "proxy-server-nameserver": CN_DOH, "nameserver-policy": policy, "nameserver": overseas}
    if client != "legacy":
        # A v4-only bootstrap list cannot start an IPv6-only client. This resolver
        # only bootstraps DoH hosts. Foreign destinations still use #OneVPN.
        dns["default-nameserver"] = ["system"]
    if client == "dual":
        dns["fake-ip-range6"] = FAKE6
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


def profile(nodes, family="dual", health_check="default", *, policy=None):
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
    dns = split_dns(family=family, client=(policy or {}).get("client_ipv6", "legacy"))
    cfg = {"mixed-port": 7890, "allow-lan": False, "mode": "rule", "log-level": "warning",
           "proxies": nodes, "proxy-groups": groups, "dns": dns, "ipv6": dns["ipv6"]}
    providers = {name: {"type": "inline", "behavior": "domain", "payload": list(domains)}
                 for name, domains in STEAM_DOMAINS.items()}
    providers[DOMESTIC] = {"type": "inline", "behavior": "domain",
                           "payload": ["+." + domain for domain in DOMESTIC_DOMAINS]}
    providers[CN_SITE] = cn_ruleset(CN_SITE, "geosite", "domain")
    providers[CN_IP] = cn_ruleset(CN_IP, "geoip", "ipcidr")
    providers[WEB] = {"type": "http", "format": "mrs", "behavior": "domain",
                      "url": f"{GEO_BASE}/geosite/gfw.mrs", "path": f"./ruleset/{WEB}.mrs",
                      "interval": 86400, "proxy": "OneVPN"}
    if (policy or {}).get("ads", True):
        providers[AD_RULESET] = {"type": "http", "behavior": "domain", "format": "mrs",
                                 "url": f"{GEO_BASE}/geosite/category-ads.mrs",
                                 "path": f"./ruleset/{AD_RULESET}.mrs", "interval": 86400, "proxy": "OneVPN"}
    guard = any(node.get("udp") is False for node in nodes)
    cfg.update({"rule-providers": providers, "rules": split_rules(policy, guard_udp=guard)})
    return cfg


def subscriptions(proxies, family="dual", hop=None, health_check="default", *, policy=None):
    """One complete subscription per identity. All clients receive the same YAML."""
    nodes = list(proxies.values())
    if hop and (policy or {}).get("hy2_client") != "fixed":
        nodes = [{**v, "ports": f"{v['port']},{hop[0]}-{hop[1]}", "hop-interval": 30}
                 if k == "hy2" else v for k, v in proxies.items()]
    return {"clash.yaml": yaml_text(profile(nodes, family, health_check, policy=policy))}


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


COPY_JS = portal.COPY_JS
COPY_HASH = portal.COPY_HASH
IMPORT_CSS = portal.IMPORT_CSS
import_styles = portal.import_styles


def import_route(settings, token, common=None):
    return portal.route(settings, token, subscription_base(settings, token), check_label(settings), common,
                        details=selection_summary(settings))


def subscription_body(text, common=None):
    """Only share literal policy sections. The proxy list stays on its own exact route."""
    if "{" in text or "}" in text:
        raise ValueError("订阅包含 Caddy 占位符。")
    if common is None:
        return text

    def literal(part):
        if part.startswith(("dns:", "rules:", "rule-providers:", "proxy-groups:")):
            name = common.setdefault(part, f"ovpolicy{len(common)}")
            return "{http.vars." + name + "}"
        return part

    return "".join(map(literal, re.split(r"(?m)(?=^[a-z][a-z-]*:)", text)))


def web_config(settings, token, cert, key, docs, common=None):
    page = import_route(settings, token, common)
    body = subscription_body(docs["clash.yaml"], common)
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
    routes[-1:-1] = portal.file_routes(tokens, settings.get("portal_previous", ()))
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


def architecture():
    arch = {"amd64": "amd64", "x86_64": "amd64", "aarch64": "arm64", "arm64": "arm64"}.get(
        platform.machine().lower())
    if not arch:
        raise ValueError("目前支持 x86_64 和 arm64 Linux。")
    return arch


def reusable(previous, recorded, pin):
    return (previous.is_file() and recorded.is_file() and not previous.is_symlink() and not recorded.is_symlink()
            and recorded.read_text() == pin + " " + digest(previous))


def preview(cache, reuse):
    """Hash only archives that installation would actually use. Never unpack or download."""
    arch = architecture()
    print("依赖架构  " + arch)
    missing = []
    size = 0
    for name, (_, version, pattern, sums) in PACKAGES.items():
        if reusable(reuse / name, reuse / (name + ".sha256"), sums[arch]):
            print("复用已核验程序  " + name)
            continue
        filename = pattern.format(v=version, arch=arch)
        if not cache:
            print("安装时下载并核验  " + filename)
            continue
        archive = Path(cache) / filename
        if not archive.is_file() or not os.access(archive, os.R_OK):
            missing.append(filename)
            continue
        if digest(archive) != sums[arch]:
            raise ValueError(filename + " 的 SHA-256 不匹配。")
        with tarfile.open(archive, "r:gz") as tar:
            members = [m for m in tar if m.isfile() and Path(m.name).name == name]
            if len(members) != 1:
                raise ValueError(filename + " 发布包结构不符。")
            size += members[0].size
        print("已核验离线包  " + filename)
    if missing:
        raise ValueError("离线目录缺少可读安装包 " + "、".join(missing))
    if cache:
        print(f"离线程序解压预计新增 {(size + (1 << 20) - 1) >> 20} MiB，另需配置与事务空间。")
    else:
        print("未下载的归档大小和解压空间将在安装时确定。")


def install_bins(folder, cache=None, reuse=None):
    arch = architecture()
    folder.mkdir(exist_ok=True)
    folder.chmod(0o755)
    for name, (repo, version, pattern, sums) in PACKAGES.items():
        filename = pattern.format(v=version, arch=arch)
        dest = folder / name
        stamp = folder / (name + ".sha256")
        previous = (reuse or folder) / name
        recorded = previous.with_name(stamp.name)
        if reusable(previous, recorded, sums[arch]):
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
import contextlib
import contextvars
import errno
import http.client
import io
import json
import os
import random
import re
import socket
import ssl
import subprocess
import time
from pathlib import Path
import kernel
import portal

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
ConditionPathExists=!{DATA}/removal.json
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
ConditionPathExists=!{DATA}/removal.json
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
ConditionPathExists=!{DATA}/removal.json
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
ConditionPathExists=!{DATA}/removal.json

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
ConditionPathExists=!{DATA}/removal.json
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
ConditionPathExists=!{DATA}/removal.json

[Timer]
OnCalendar=*-*-* 00,06,12,18:00:00
RandomizedDelaySec=15min
Persistent=true

[Install]
WantedBy=timers.target
"""}


_deadline = contextvars.ContextVar("health_deadline", default=None)


@contextlib.contextmanager
def health_budget(seconds):
    now = time.monotonic()
    end = now + seconds
    if _deadline.get() is not None:
        end = min(end, _deadline.get())
    token = _deadline.set(end)
    try:
        yield end
    finally:
        _deadline.reset(token)


def remaining(limit, stage):
    end = _deadline.get()
    if end is None:
        return limit
    left = end - time.monotonic()
    if left <= 0:
        raise TimeoutError(f"{stage} 已超过本次健康检查总时限。")
    return min(left, limit)


def ctl(*args, check=True):
    return subprocess.run(["systemctl", *args], check=check, timeout=remaining(100, "服务控制"))


def active(unit):
    return ctl("is-active", "--quiet", unit, check=False).returncode == 0


PROC = Path("/proc")
RUNTIME_ISSUES = {"unit": "服务定义被改动或尚未重新加载", "binary": "运行程序与磁盘版本不同",
                  "credential": "运行中加载的凭据与目标配置不同", "disk": "磁盘配置与候选配置不同",
                  "inactive": "服务未运行", "changed": "核对期间进程发生变化",
                  "access": "无法访问服务或进程凭据", "match": "程序、服务定义和加载的配置一致"}


# Deliberately small. Never trust Exec*, credential sources, dependencies,
# identities or environment overrides merely because the main unit matches.
LIMITS = {"MemoryMax", "MemoryHigh", "TasksMax", "CPUQuota", "CPUWeight", "IOWeight", "LimitNOFILE"}


def resource_limits(name):
    path = Path(name)
    try:
        if (not path.is_absolute() or path.suffix != ".conf" or path.is_symlink()
                or path.parent.is_symlink() or not path.is_file() or path.stat().st_size > 16384):
            return False
        if os.name == "posix" and any(p.stat().st_uid not in (0, os.geteuid()) or p.stat().st_mode & 0o022
                                      for p in (path.parent, path)):
            return False
        service_section = False
        for raw in path.read_text(encoding="utf-8").split("\n"):
            line = raw.strip()
            if not line or line.startswith(("#", ";")):
                continue
            if line == "[Service]":
                service_section = True
                continue
            key, sep, value = line.partition("=")
            if (not service_section or not sep or key.strip() not in LIMITS
                    or not re.fullmatch(r"(?:[0-9]+(?:\.[0-9]+)?[KMGT%]?|infinity)", value.strip())):
                return False
        return True
    except (ValueError, OSError):
        return False


def runtime_state(unit, candidate=None, binaries=None):
    """Use stable systemd snapshots on both sides of the process credential read."""
    program, document = ("caddy", "web.json") if unit == WEB else ("sing-box", "server.json")
    candidate, binaries = candidate or LIVE, binaries or BIN

    def snapshot():
        info = subprocess.check_output(["systemctl", "show", unit, "-p",
                                        "MainPID,ActiveState,FragmentPath,DropInPaths,NeedDaemonReload,InvocationID"],
                                       text=True, timeout=remaining(5, "加载凭据核对"), stderr=subprocess.DEVNULL)
        return dict(line.split("=", 1) for line in info.splitlines() if "=" in line)

    for _ in range(2):
        try:
            fields = snapshot()
            pid = fields.get("MainPID", "")
            if not pid.isdigit() or not fields.get("ActiveState"):
                return "unknown", "access"
            if pid == "0" or fields["ActiveState"] != "active":
                result = ("stopped", "inactive")
            elif (fields.get("NeedDaemonReload") != "no"
                  or not all(resource_limits(n) for n in fields.get("DropInPaths", "").split())
                  or fields.get("FragmentPath") != str(UNITS / unit) or (UNITS / unit).is_symlink()
                  or (UNITS / unit).read_text(encoding="utf-8") != service(unit)):
                result = ("stale", "unit")
            else:
                proc = PROC / pid
                loaded = proc / "root/run/credentials" / unit / document
                expected = (candidate / document).read_bytes()
                if not (proc / "exe").samefile(binaries / program):
                    result = ("stale", "binary")
                elif expected != (LIVE / document).read_bytes():
                    result = ("stale", "disk")
                elif loaded.read_bytes() != expected:
                    result = ("stale", "credential")
                else:
                    result = ("ok", "match")
            if snapshot() == fields:
                return result
        except FileNotFoundError:
            continue
        except (OSError, ValueError, subprocess.SubprocessError):
            return "unknown", "access"
    return "unknown", "changed"


def running_matches(unit, candidate, binaries):
    return runtime_state(unit, candidate, binaries)[0] == "ok"


def assert_loaded(strict=True):
    verified = True
    for unit in (CORE, WEB):
        status, reason = runtime_state(unit)
        if status == "ok":
            continue
        message = unit + " " + RUNTIME_ISSUES[reason]
        if status == "unknown":
            message += "。请在主机以 root 核对 /proc 权限后执行 sudo onevpn check。"
            if not strict:
                print("未能完整核验：" + message)
                verified = False
                continue
        else:
            message += "。请核对服务定义和程序版本，修复后执行 sudo onevpn restart。"
        raise RuntimeError(message)
    return verified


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
                                  text=True, timeout=remaining(5, "监听进程查询")).strip()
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
        required = {ports[n] for n in fixed if n != "naive" and "tcp" in transports(n)}
        if "naive" in fixed:
            required.add(settings["naive_port"])
        challenge = next((port for port in choices if port not in required
                          and free("tcp", port, allow_own=False)), None)
        if challenge is None:
            raise RuntimeError("自动签发需要 TCP 80 或 TCP 443，两个端口均已占用或与指定监听冲突。"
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


class ResponseStream(io.RawIOBase):
    """Recompute the budget before each raw read, even for slowly arriving headers."""
    def __init__(self, connection):
        self.connection = connection

    def makefile(self, mode):
        return io.BufferedReader(self)

    def readable(self):
        return True

    def readinto(self, data):
        self.connection.settimeout(remaining(4, "HTTPS 响应"))
        return self.connection.recv_into(data)


@contextlib.contextmanager
def local_response(settings, context, path, agent, leaf=None):
    host = settings["host"]
    target = ("127.0.0.1", settings["ports"]["web"])
    with health_budget(5), socket.create_connection(target, timeout=remaining(5, "HTTPS 建连")) as tcp:
        tcp.settimeout(remaining(5, "TLS 握手"))
        with context.wrap_socket(tcp, server_hostname=host) as conn:
            if leaf is not None and conn.getpeercert(binary_form=True) != leaf:
                raise RuntimeError("当前 HTTPS 服务证书与部署记录不一致。")
            conn.settimeout(remaining(5, "HTTPS 请求"))
            conn.sendall((f"GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: {agent}\r\n"
                          "Connection: close\r\n\r\n").encode())
            with http.client.HTTPResponse(ResponseStream(conn)) as response:
                response.begin()
                yield response
                remaining(5, "HTTPS 校验")


def verify_web(settings, token, documents, *, leaf=None, rejected=None, invalid=True, context=None):
    context = context or ssl.create_default_context()
    main = documents["clash.yaml"].encode("utf-8")
    checks = [(token, main, "OneVPN"), (token, main, "Shadowrocket")]
    if settings.get("naive_port"):
        checks.append((token, main, "FlClash/0.9.7"))
    if invalid:
        checks.append(("invalid", None, "OneVPN"))
    if rejected:
        checks.append((rejected, None, "OneVPN"))
    for identity, expected, agent in checks:
        with local_response(settings, context, f"/s/{identity}/clash.yaml", agent, leaf) as response:
            if expected is None:
                if response.status != 404:
                    raise RuntimeError("无效或已撤销的订阅令牌没有被拒绝。")
            elif (response.status != 200 or "no-store" not in response.getheader("Cache-Control", "")
                  or not response.getheader("Content-Type", "").startswith("text/yaml")
                  or response.read(len(expected) + 1) != expected):
                raise RuntimeError("HTTPS 订阅校验未通过 clash.yaml")


def verify_assets(settings):
    """Check the live responses and their cache boundary independently of private data."""
    context = ssl.create_default_context()
    for name, expected in portal.ASSETS.items():
        path = portal.ROOT / name
        if (portal.ROOT.is_symlink() or path.is_symlink() or not path.is_file()
                or path.stat().st_size != len(expected) or path.read_bytes() != expected):
            raise RuntimeError("门户资源丢失或被替换，请核对 /opt/onevpn/assets。")
        with local_response(settings, context, "/assets/" + name, "OneVPN") as response:
            if (response.status != 200 or response.getheader("Cache-Control") != "public, max-age=31536000, immutable"
                    or response.getheader("Referrer-Policy") != "no-referrer"
                    or response.getheader("Content-Type") != portal.MIME[name.split(".")[-1]]
                    or response.getheader("X-Content-Type-Options") != "nosniff"
                    or response.read(len(expected) + 1) != expected):
                raise RuntimeError("门户资源内容或响应头异常，请核对 Caddy 配置。")


def verify_naive(settings, docs):
    # Check the transport flags before trusting an equally stale HTTPS response.
    enabled = bool(settings.get("naive_port"))
    if not enabled and "type: naive" not in docs["clash.yaml"]:
        return
    import yaml
    try:
        nodes = yaml.safe_load(docs["clash.yaml"])["proxies"]
        pair = [n for n in nodes if n["type"] == "naive"]
        if enabled and len(pair) == 2 and all(
            node["protocol"] == protocol and node["quic"] is (protocol == "quic")
            and node["port"] == settings["naive_port"] and node["server"] == settings["host"]
            and node["username"] and node["password"] and not node.get("skip-cert-verify")
            for node, protocol in zip(pair, ("https", "quic"))
        ):
            return
    except (KeyError, TypeError, AttributeError, yaml.YAMLError):
        pass  # Never include parser output containing private configuration.
    raise RuntimeError("NaiveProxy 监听与主订阅的 HTTPS / QUIC 节点不一致。")


def web_evidence(settings, directory=LIVE):
    # A rollback runs the previous release's own validator in a fresh interpreter.
    # Never read or request a stray credential file as a subscription.
    if any(f.suffix in (".yaml", ".conf", ".txt") and f.name not in ("clash.yaml", "wg.conf")
           for f in directory.iterdir()):
        raise RuntimeError("检测到多余的旧订阅文件，请用当前安装包覆盖升级。")
    path = directory / "clash.yaml"
    if path.is_symlink() or not path.is_file():
        raise RuntimeError("缺少完整订阅。")
    docs = {"clash.yaml": path.read_text(encoding="utf-8")}
    verify_naive(settings, docs)
    leaf = None
    assets = False
    if (directory / "web.json").is_file():
        web = json.loads((directory / "web.json").read_text(encoding="utf-8"))
        assets = "file_server" in (directory / "web.json").read_text(encoding="utf-8")
        chain = web["apps"]["tls"]["certificates"]["load_pem"][0]["certificate"]
        _, begin, chain = chain.partition("-----BEGIN CERTIFICATE-----")
        pem, end, _ = chain.partition("-----END CERTIFICATE-----")
        leaf = ssl.PEM_cert_to_DER_cert(begin + pem + end)
    return docs, leaf, assets


def https_health(settings, token, evidence, rejected=None):
    docs, leaf, assets = evidence
    verify_web(settings, token, docs, leaf=leaf, **({"rejected": rejected} if rejected else {}))
    if assets:
        verify_assets(settings)


def health(settings, token, directory=LIVE, seconds=15, retired=(), *, strict=True, rejected=None):
    # Nonpositive seconds continues to mean a single attempt (used in tests).
    with health_budget(seconds if seconds > 0 else 15):
        result = _health(settings, token, directory, seconds, retired, strict, rejected)
        remaining(1, "运行状态核验")
        return result


def _health(settings, token, directory, seconds, retired, strict, rejected):
    deadline = min(time.monotonic() + seconds, _deadline.get())
    evidence = web_evidence(settings, directory)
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
            https_health(settings, token, evidence, **({"rejected": rejected} if rejected else {}))
            break
        except (OSError, RuntimeError, http.client.HTTPException):
            # Leave enough time for another attempt. A sleep that consumes
            # the remaining budget would hide the original diagnostic.
            if deadline - time.monotonic() <= 0.5:
                raise
            time.sleep(0.5)
    if directory == LIVE:
        return assert_loaded(strict=strict)
    return True


def validate(directory, binaries=BIN, *, readonly=False):
    # Parser errors can include credentials. Keep the raw output private.
    home = os.devnull if readonly else str(DATA)
    env = {**os.environ, "HOME": home}
    if readonly:
        env.update(XDG_DATA_HOME=home, XDG_CONFIG_HOME=home, XDG_CACHE_HOME=home)
    for cmd in ([binaries / "sing-box", "check", "-c", directory / "server.json"],
                [binaries / "caddy", "validate", "--config", directory / "web.json"]):
        proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=30,
                              env=env, cwd=directory)
        if proc.returncode:
            if readonly:
                raise RuntimeError(f"{cmd[0].name} 配置未通过。")
            (DATA / "check-error.log").write_bytes(proc.stdout)
            raise RuntimeError(f"{cmd[0].name} 配置未通过，详见 {DATA}/check-error.log，日志可能含密钥。")
    if not readonly:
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


def uninstall(strict=False):
    """Leave pre-existing and subsequently edited settings in the administrator's hands."""
    try:
        if _owned(SYSCTL, SYSCTL_TEXT):
            if current() == "bbr":
                _set("cubic")
                print("已恢复安装前的 TCP 拥塞控制 cubic。")
            SYSCTL.unlink()
        if _owned(MODULE, MODULE_TEXT):
            MODULE.unlink()
    except OSError as exc:
        print(f"请检查系统 TCP 拥塞控制配置。{exc}", file=sys.stderr)
        if strict:
            raise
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
MIB = 1024**2
MAX_DEB = 384 * MIB
RESERVE = 256 * MIB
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
            print("请在重启后 10 分钟内用原管理员账号从外网 SSH 登录。可执行 sudo onevpn kernel confirm。")
            print("定时器也会核验登录会话和服务。超时将回退并尝试重启。")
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


def space_by_device(costs):
    """Estimate simultaneous writes once per filesystem, including bind mounts."""
    totals = {}
    for path, amount in costs:
        dev = Path(path).stat().st_dev
        group = totals.setdefault(dev, {"paths": [], "additional": 0})
        group["paths"].append(str(path))
        group["additional"] += amount
    return totals.values()


def require_space(costs, stage):
    for group in space_by_device(costs):
        paths = group["paths"]
        free = min(shutil.disk_usage(directory).free for directory in paths)
        need = group["additional"] + RESERVE
        where = "、".join(paths)
        print(f"{stage}  {where}  可用 {free // MIB} MiB，预计还需 {(need + MIB - 1) // MIB} MiB"
              f"（含 {RESERVE // MIB} MiB 余量）")
        checked(free >= need, f"{where} 空间不足，未设置新的启动项")


def package_costs(listing, previous_initrd):
    # LC_ALL=C dpkg-deb --contents reports the uncompressed bytes in field 3.
    # Reserve a block per entry for directory and allocation overhead.
    unpack = images = modules = 0
    for line in listing.splitlines():
        fields = line.split(maxsplit=5)
        checked(len(fields) == 6 and fields[2].isdigit(), "无法核算内核包解压空间")
        size = ((int(fields[2]) + 4095) // 4096 + 1) * 4096
        unpack += size
        name = fields[-1].removeprefix("./")
        if name.startswith("boot/"):
            images += size
        elif name.startswith(("lib/modules/", "usr/lib/modules/")):
            modules += size
    checked(images and modules, "未找到内核与模块大小，停止准备")
    # The compressed initrd and its staging tree temporarily coexist. These
    # figures are estimates. A failed builder leaves the original boot intact.
    initrd = max(256 * MIB, 2 * previous_initrd + 64 * MIB)
    scratch = max(512 * MIB, modules + 128 * MIB, 3 * initrd)
    return unpack + scratch, images + initrd, modules + 96 * MIB


def preflight(*, prepared=False):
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
    require_space([("/boot", 0), ("/var/tmp", 0 if prepared else MAX_DEB + 16 * MIB),
                   (MODULES, 0), (STATE.parent if STATE.parent.is_dir() else STATE.parent.parent, 0)],
                  "启动前" if prepared else "下载前")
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
    checked(record.get("Size", "").isdigit() and 0 < int(record["Size"]) <= MAX_DEB, "内核包大小不符合限制")
    filename = record.get("Filename", "")
    checked(re.fullmatch(r"pool/[a-zA-Z0-9_./+~-]+\.deb", filename) and ".." not in filename, "内核包路径有误")
    deb = root / "linux.deb"
    print("已验证仓库签名，下载内核 " + ver, flush=True)
    fetch(BASE + filename, deb, MAX_DEB)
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
    if (record.is_file() and not record.is_symlink() and not image.is_symlink() and modules.is_dir()
            and not modules.is_symlink()):
        saved = json.loads(text(record))
        checked(all((image / n).is_file() and not (image / n).is_symlink()
                    for n in ("vmlinuz", "config", "initrd.img", "System.map")), "受管镜像文件不完整")
        checked(saved.get("package") == sha(deb) and saved.get("files") == image_hashes(image)
                and run("modinfo", "-k", ver, "-F", "version", "tcp_bbr") == "3",
                "试用镜像已变化，停止以免覆盖")
        print(f"已核对上次保留的受管镜像 {ver}，本次复用。")
        return image
    for path in (modules, image, config):
        checked(not path.exists() and not path.is_symlink(),
                f"{path} 已存在但无法确认整套受管镜像。请核对未完成的准备或外部文件，未覆盖。")
    old = Path("/boot") / ("initrd.img-" + platform.release())
    costs = package_costs(run("dpkg-deb", "--contents", str(deb), timeout=240), old.stat().st_size)
    require_space(zip((root, IMAGES.parent, MODULES), costs), "解包与生成 initrd 前")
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
            run("env", "TMPDIR=" + str(root), "mkinitramfs", "-o", str(initrd), ver, timeout=600)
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


def trial_open(state, automatic):
    # The systemd guard and the CLI hold the same OneVPN lock. Both must
    # restore the distro default on timeout, even if the CLI won the lock.
    raw = text("/proc/uptime").split()
    checked(raw and re.fullmatch(r"\d+(?:\.\d+)?", raw[0]), "无法核实启动时限，未确认内核")
    if float(raw[0]) < WINDOW:
        return True
    print("未在时限内验证远程访问和 OneVPN，恢复原内核。", flush=True)
    rollback(state, reboot=True)
    checked(automatic, "试启动已超时，未确认新内核")
    return False


def confirm(state, *, automatic=False):
    if state.get("phase") != "trial" or state["boot"] == boot_id():
        checked(automatic, "需要先启动待验证的内核")
        return
    if platform.release() != state["version"]:
        rollback(state)
        checked(automatic, "未启动试用内核，已恢复系统默认启动项")
        return
    if not trial_open(state, automatic):
        return
    uid = state["uid"]
    if not automatic:
        checked(os.environ.get("SUDO_UID", str(os.getuid())) == uid, "请使用安装时的原管理员账号确认")
    if not remote_login(uid):
        checked(automatic, "尚未确认原管理员账号的活动 SSH 会话，请从外网重新登录后再确认")
        return
    healthy(state)
    managed(state)
    # A slow service check can outlive the session or the 600-second window.
    if not trial_open(state, automatic):
        return
    contents = state["menu"] + DEFAULT
    verify_menu(contents)
    checked(remote_login(uid), "原管理员 SSH 会话已结束，未确认新内核")
    if not trial_open(state, automatic):
        return
    managed(state)
    atomic(CUSTOM, contents)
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
                        "-p", "Active", "-p", "User").splitlines()
        if {"Remote=yes", "Service=sshd", "Active=yes", "User=" + uid} <= set(info):
            return True
    return False


def guard():
    confirm(read_state(), automatic=True)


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
    # Recheck the full boot configuration after the download and unpack tree
    # have gone. A completed, fingerprinted image is safe to reuse on retry.
    try:
        checked((code, grub) == preflight(prepared=True), "系统配置已变化，请重新预检")
    except ERRORS:
        print(f"已保留受管镜像 {ver}，未设置试启动。排除问题后可重试 sudo onevpn kernel install。",
              file=sys.stderr)
        raise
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
            print(f"{preflight()[0]} 通过下载前预检。核验签名后将按包内容、模块和 initrd 核算解包峰值。")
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
        with os.fdopen(fd, "wb") as f:
            f.write(text.encode("utf-8") if isinstance(text, str) else text)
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
        import performance
        arm({"challenge": rules, "boot": performance.boot_id(),
             "drift": exposure.drift({"hop": exposure.load(LIVE).get("hop")})})
        exposure.allow_diff({}, rules)
        yield
    finally:
        # prepare() promotes the same journal atomically. A successful commit
        # already removed it, and a failed full rollback retains its evidence.
        if JOURNAL.exists() and "challenge" in json.loads(JOURNAL.read_text()):
            recover()
        elif not JOURNAL.exists() and TX.exists():
            clear()


def listener_layout(folder):
    """Compare both declared ports and actual rendered listeners before a content change."""
    import profiles
    settings = json.loads((folder / "state.json").read_bytes())["settings"]
    server = json.loads((folder / "server.json").read_bytes())
    web = json.loads((folder / "web.json").read_bytes())
    keys = ("type", "tag", "network", "listen", "listen_port", "system")
    listeners = [[{k: item[k] for k in keys if k in item} for item in server.get(kind, [])]
                 for kind in ("inbounds", "endpoints")]
    sites = {name: (s.get("listen"), s.get("protocols")) for name, s in web["apps"]["http"]["servers"].items()}
    return profiles.bindings(settings), settings.get("hy2_hop"), listeners, sites


def prepare(candidate, files, udp, *, web_only=False, content_only=False, revoke=False):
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
    if revoke:
        if not content_only or web_only or early or files or udp or not log["old"]:
            raise RuntimeError("紧急停用只能独立更新现有设备身份。")
        # This transaction has no file publication or network/system changes.
        # Once armed, interruption must NEVER re-enable the revoked credentials.
        log["revocation"] = snapshot(candidate)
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
        if source is None:
            if target.parent != Path("/opt/onevpn/assets") or not re.fullmatch(r"[0-9a-f]{64}\.(css|js|webp|png)", target.name):
                raise ValueError("只允许移除已确认归属的旧门户资源。")
            if before and before[0] != target.stem:
                raise ValueError("门户资源内容被修改，已停止。")
        elif isinstance(source, Path):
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
    import performance
    log["boot"] = performance.boot_id()
    target_network = exposure.load(candidate)
    if content_only or web_only:
        if (early or not log["old"] or files or udp or exposure.load(LIVE) != target_network
                or listener_layout(LIVE) != listener_layout(candidate)):
            raise RuntimeError("监听或防火墙目标已变，不能只更新凭据或订阅，请先预览完整升级。")
        log["drift"] = exposure.drift(target_network)
        exposure.report_drift(log["drift"])
    else:
        if log["old"] and (LIVE / "state.json").is_file() and (candidate / "state.json").is_file():
            import profiles
            old_cfg = json.loads((LIVE / "state.json").read_bytes())["settings"]
            new_cfg = json.loads((candidate / "state.json").read_bytes())["settings"]
            if profiles.handoff(old_cfg, new_cfg):
                log["handoff"] = True
        network = [exposure.current_network(LIVE, target_network), target_network]
        if any(network):
            log["network"] = network
    if early:
        lines = exposure.ufw_state()
        for key, tag in challenge_rules.items():
            if network[1].get("ufw", {}).get(key) != tag or not exposure.owned(lines, key, tag):
                raise RuntimeError("证书验证规则与部署目标不一致。")
            network[0].get("ufw", {}).pop(key, None)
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
        if item["after"] is None:
            target.unlink()
        else:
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
        if hasattr(onevpn, "verify_endpoints"):
            if onevpn.verify_endpoints(cfg, cred, strict=False) is False:
                raise RuntimeError("恢复后无法核实进程加载的凭据，运行 sudo onevpn check 前请先核对 /proc 权限。")
        elif hasattr(services, "assert_loaded"):
            services.health(cfg, cred["token"], strict=False)
        else:
            services.health(cfg, cred["token"])
    except ssl.SSLCertVerificationError as exc:
        if exc.verify_code == 10:  # X509_V_ERR_CERT_HAS_EXPIRED
            return EXPIRED
        raise
    if cred.get("devices") and not hasattr(onevpn, "verify_endpoints"):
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
    if hasattr(exposure, "drift"):
        exposure.report_drift(exposure.drift(exposure.load(LIVE)))
    else:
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
    frozen = TX / "deployment.py"
    return subprocess.run(["/usr/bin/python3", "-IB", str(frozen), *args], timeout=timeout)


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


def finish_revocation(log):
    """A durable, forward-only decision. Retry both loads after any interruption."""
    active = current()
    target = DATA / log["new"]
    if (active not in (log["old"], log["new"]) or not log["old"] or log["files"] or log["udp"]
            or "network" in log or not re.fullmatch(r"set-[a-z0-9_]{8}", log["new"])
            or snapshot(target) != log["revocation"]):
        raise RuntimeError("撤销目标与记录不符，请核对目录和文件归属。")
    if active != log["new"]:
        if snapshot(DATA / log["old"]) != log["baseline"]:
            raise RuntimeError("配置在撤销期间发生变化，请核对原配置。")
        switch_to(target)
    errors = []
    for unit in (UNITS[1], UNITS[0]):
        try:
            ctl("restart", unit)
            ctl("is-active", "--quiet", unit)
        except (OSError, subprocess.SubprocessError, RuntimeError):
            errors.append(unit)
    if errors:
        raise RuntimeError("已写入停用决定，服务加载未确认 " + "、".join(errors))
    close()


def restore_hop(log):
    """Same boot restores observed state. Across boots the oneshot may have been skipped."""
    import exposure
    import performance
    if "boot" in log:
        old, now = log["boot"], performance.boot_id()
        if not old or not now:
            if exposure.load(LIVE).get("hop"):
                raise RuntimeError("无法确认本次启动，已保留 HY2 规则。")
            return
        if old == now and "hop" in log.get("drift", {}):
            issues = exposure.drift({"hop": exposure.load(LIVE).get("hop")})
            if issues.get("hop") != log["drift"]["hop"]:
                raise RuntimeError("HY2 规则与操作前现场不一致，请核对现有规则。")
            exposure.report_drift(issues)
            return
    exposure.reconcile_hop()


def rollback(repair_tls=False):
    log = json.loads(JOURNAL.read_text())
    if "revocation" in log:
        finish_revocation(log)
        print("已继续上次设备停用并重启服务。请使用 sudo onevpn check 确认运行凭据及 HTTPS。", file=sys.stderr)
        return True
    import exposure
    if "challenge" in log:
        exposure.allow_diff(log["challenge"], {})
        exposure.verify_restored({}, {"ufw": log["challenge"]})
        restore_hop(log)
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
    if not restart and current() == log["new"]:
        ctl("disable", "--now", *UNITS)
    # Validate the entire restore set before replacing even one program.
    # Keep independent system settings recoverable despite unrelated failures.
    errors, progress = [], {}

    def attempt(stage, operation):
        try:
            if operation() is False:
                raise RuntimeError("归属冲突，已保留现场")
            progress[stage] = "ok"
            return True
        except (ValueError, RuntimeError, OSError, subprocess.SubprocessError) as exc:
            progress[stage] = type(exc).__name__
            errors.append((stage, exc))
            return False

    def restore_files():
        todo = []
        for item in reversed(log["files"]):
            target = Path(item["target"])
            now = fingerprint(target)
            if now == item["before"]:
                continue
            if now != item["after"]:
                raise RuntimeError(f"检测到外部修改，保留文件 {target}")
            backup = Path(item["staged"] + ".original") if item["before"] else None
            if backup and fingerprint(backup) != item["before"]:
                raise RuntimeError(f"备份不完整 {target}")
            todo.append((target, backup, item))
        for target, backup, item in todo:
            if fingerprint(target) != item["after"]:
                raise RuntimeError(f"恢复期间文件被修改，保留 {target}")
            if backup:
                backup.replace(target)
            else:
                target.unlink()
            sync(target.parent)

    files_ok = attempt("受管文件", restore_files)
    if log["udp"]:
        import performance
        attempt("UDP 参数", lambda: performance.undo(log["udp"], log.get("udp_id")))
    network = log.get("network")
    if network:
        import performance
        before, after = network
        if log["old"] and log.get("boot") and performance.boot_id() not in ("", log["boot"]):
            old_hop = exposure.load(DATA / log["old"]).get("hop")
            if old_hop:
                before = {**before, "hop": old_hop}
        attempt("网络规则", lambda: exposure.transition(after, before, restoring=True))
    switched = files_ok and (repaired or attempt("配置与身份", lambda: switch_to(DATA / log["old"] if log["old"] else None)))
    if switched:
        if network:
            attempt("网络核验", lambda: exposure.verify_restored(before, after))
        elif log.get("old") and (log.get("web_only") or "drift" in log):
            attempt("HY2 跳跃", lambda: restore_hop(log))

    def restore_services():
        nonlocal repaired
        ctl("daemon-reload")
        if not restart:
            return
        units = UNITS[:1] if log.get("web_only") and not repaired else UNITS
        if log.get("handoff"):
            ctl("stop", UNITS[1])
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

    if switched:
        attempt("服务与运行凭据", restore_services)
    else:
        progress["服务与运行凭据"] = "skipped"
    if errors:
        # Keep the original undo data. Persist only stage results, not command
        # output, paths to credential files, tokens or exceptions.
        log["recovery"] = progress
        try:
            atomic(JOURNAL, json.dumps(log))
        except OSError:
            print("无法追加恢复进度，原始恢复记录仍需保留。", file=sys.stderr)
        done = "、".join(k for k, v in progress.items() if v == "ok") or "无"
        failed = "、".join(k for k, v in progress.items() if v != "ok")
        raise RuntimeError(f"已恢复或核验 {done}。待处理 {failed}。{errors[0][1]}") from errors[0][1]
    close()
    print("已恢复上一套程序及配置，旧版健康检查通过。" if restart else "已撤销本次部署。", file=sys.stderr)
    return TLS_REPAIRED if repaired else True


def recover(repair_tls=False):
    if JOURNAL.exists():
        try:
            return rollback(repair_tls=repair_tls) or True
        except Exception as exc:
            raise RuntimeError(f"联合回滚失败或停用未完成，保留 {TX}。请排除故障后运行 systemctl restart {GUARD.name} 并检查日志。{exc}") from exc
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
        return True
    except ValueError as exc:
        print(conflict(exc))
        return False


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
            return True
        if incomplete(data):
            print(guidance(data))
        for k in rollback_keys(data):
            v = data["before"][k]
            print(k, f"{LIMIT} → {v}" if limits()[k] == LIMIT else "保留实时值（已变更或不可读）")
        if not preview:
            revert(data)
            print("已移除受管 UDP 配置，保留其他系统设置。")
        return True
    except (ValueError, OSError) as exc:
        print(conflict(exc))
        if not preview and isinstance(exc, OSError):
            raise
        return False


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


def listeners(cfg):
    """Use the same transport map as deployment. No hop range is a bound socket."""
    import services
    if not cfg or not cfg.get("nodes"):
        return {}
    try:
        return services.ports_for(cfg)
    except (ValueError, KeyError, TypeError):
        return {}


def core_inodes():
    import services
    try:
        return services.service_sockets(services.CORE) or None
    except (OSError, ValueError, subprocess.SubprocessError):
        return None


def transports(cfg):
    import services
    configured = listeners(cfg)
    owners = core_inodes() if configured else None
    try:
        table = services.proc_ports() if configured else {}
    except (OSError, ValueError, IndexError):
        table = None

    def observed(net, name):
        pair = next((pair for pair, target in configured.items() if pair[0] == net and target == name), None)
        if not pair:
            return "disabled"
        if table is None or owners is None:
            return "unknown"
        current = table.get(pair, set())
        return "owned" if current & owners else "foreign" if current else "missing"

    quic = [name for name in ("hy2", "tuic") if observed("udp", name) != "disabled"]
    if observed("udp", "naive") != "disabled":
        quic.append("Naive QUIC")
    return {"quic": quic, "naive_https": observed("tcp", "naive"), "naive_quic": observed("udp", "naive"),
            "web_h3": bool(cfg.get("web_h3")), "client_transport": "unknown"}


def udp_observations(cfg):
    udp = {port: name for (net, port), name in listeners(cfg).items() if net == "udp"}
    if not udp:
        return []
    owners = core_inodes()
    result = []
    seen = set()
    for family in (4, 6):
        # -O keeps socket memory on the same line as its inode. Never infer ownership from the port.
        output = run("ss", "-HulnmeO", "-" + str(family))
        for line in output.splitlines():
            row = line.split()
            if len(row) < 5 or row[0] != "UNCONN":
                continue
            port = number(row[3].rsplit(":", 1)[-1])
            if port not in udp:
                continue
            seen.add(port)
            mem = re.search(r"skmem:\(r(\d+),rb(\d+),t(\d+),tb(\d+),[^)]*?,d(\d+)\)", line)
            inode = re.search(r"\bino:(\d+)\b", line)
            owner = ("unknown" if not owners or not inode else "owned" if inode[1] in owners else "foreign")
            rx, rb, tx, tb, drops = map(int, mem.groups()) if mem else (None,)*5
            result.append(dict(protocol=udp[port], port=port, family=family, owner=owner,
                               rx=rx, rx_limit=rb, tx=tx, tx_limit=tb, drops=drops))
    for port in sorted(udp.keys() - seen):
        result.append(dict(protocol=udp[port], port=port, family=None, owner="unknown",
                           rx=None, rx_limit=None, tx=None, tx_limit=None, drops=None))
    return result


def sockets(cfg):
    rows = udp_observations(cfg)
    if not rows and cfg and not listeners(cfg):
        print("UDP 监听清单未确认")
    labels = {"unknown": "按端口观察，进程归属未确认", "owned": "已核实核心进程", "foreign": "其他进程"}
    for row in rows:
        proto = "Naive QUIC" if row["protocol"] == "naive" else row["protocol"]
        label = f"{proto} UDP/{row['port']} IPv{row['family'] or '?'}"
        if row["drops"] is None:
            print(label, "套接字内存和丢弃数未确认")
        else:
            print(label, f"接收 {row['rx']}/{row['rx_limit']}  发送 {row['tx']}/{row['tx_limit']} 字节"
                         f"  累计 drops={row['drops']}（{labels[row['owner']]}）")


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
    details = transports(cfg)
    print("节点 QUIC（配置启用）", "、".join(details["quic"]) or ("无" if listeners(cfg) else UNKNOWN))
    labels = {"unknown": UNKNOWN, "owned": "已核实核心监听", "missing": "未监听",
              "foreign": "其他进程占用", "disabled": "未启用"}
    print("Naive HTTPS", labels[details["naive_https"]], " · Naive QUIC", labels[details["naive_quic"]])
    print("网页 HTTP/3", ("启用" if details["web_h3"] else "关闭") if cfg else UNKNOWN,
          " · 客户端当前使用的传输方式未确认。")
    if "hy2" in nodes:
        print("Hysteria 2  未指定带宽，服务端与配套 Mihomo 默认自适应 BBR。接收流/连接窗口初始及上限 8/20 MiB。")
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


MODES = ("manual", "stable", "fast")
TRANSPORTS = ("unknown", "reality", "ss", "snell", "hy2", "tuic", "anytls", "trojan", "vmess",
              "vless", "wg", "ovpn", "https", "naive-https", "naive-quic")
WINDOW = 900
TARGET = "cloudflare-1m"


def portal_target(value):
    # Never put this private URL in a process argument, an error or the report.
    pattern = r"https://(?:[a-zA-Z0-9.-]{1,253}|\[[0-9a-fA-F:]+\])(?::\d{1,5})?/s/[A-Za-z0-9_-]{32,128}/"
    if not value.endswith("clash.yaml") or not re.fullmatch(pattern, value[:-10], re.ASCII):
        raise ValueError("请使用原始 HTTPS clash.yaml 订阅地址。")
    return value[:-10] + "speed"


def timed_download(url, size, family="dual", port=None):
    import http.client
    from urllib.parse import urlsplit

    start = time.monotonic()
    result = dict(ok=False, bytes=0, first_ms=None, total_ms=None, cache="unknown", http="unknown")
    conn = None
    try:
        target = urlsplit(url)
        if target.scheme != "https" or target.username or target.fragment:
            raise ValueError()
        if port is None:
            source = {"ipv4": ("0.0.0.0", 0), "ipv6": ("::", 0), "dual": None}[family]
            conn = http.client.HTTPSConnection(target.hostname, target.port, timeout=12, source_address=source)
        else:
            conn = http.client.HTTPSConnection("127.0.0.1", port, timeout=12)
            conn.set_tunnel(target.hostname, target.port or 443)
        path = target.path + ("?" + target.query if target.query else "")
        conn.request("GET", path, headers={"Cache-Control": "no-cache", "Accept-Encoding": "identity"})
        with conn.getresponse() as response:
            result["http"] = {10: "1.0", 11: "1.1"}.get(response.version, "unknown")
            cache = (response.getheader("CF-Cache-Status") or response.getheader("X-Cache") or "").lower()
            if cache in ("hit", "miss", "bypass", "dynamic"):
                result["cache"] = cache
            elif "no-store" in response.getheader("Cache-Control", "").lower():
                result["cache"] = "no-store"
            if response.status == 200:
                while result["bytes"] <= size and time.monotonic()-start < 20:
                    block = response.read1(min(65536, size+1-result["bytes"]))
                    if not block:
                        result["ok"] = result["bytes"] == size
                        break
                    if result["first_ms"] is None:
                        result["first_ms"] = round((time.monotonic()-start)*1000, 2)
                    result["bytes"] += len(block)
    except (OSError, ValueError, http.client.HTTPException):
        pass
    finally:
        if conn:
            conn.close()
        result["total_ms"] = round((time.monotonic()-start)*1000, 2)
    return result


def statistics_for(rows):
    import math
    from statistics import median

    summary = dict(attempts=len(rows), failed=sum(not row["ok"] for row in rows),
                   bytes=sum(row["bytes"] for row in rows))
    for key in ("first_ms", "total_ms"):
        values = sorted(row[key] for row in rows if row["ok"])
        summary[key] = ({"median": round(median(values), 2), "p95": values[math.ceil(len(values)*.95)-1]}
                        if values else None)
    return summary


def baseline(family, repeat):
    if family not in ("ipv4", "ipv6", "dual") or not 1 <= repeat <= 10:
        raise ValueError("出口或重复次数无效。")
    _, url, _, size = SPEED_TARGETS[-1]
    data = dict(schema=1, target=TARGET, run_id=secrets.token_hex(8), family=family, started=int(time.time()))
    data["server"] = [timed_download(url, size, family) for _ in range(repeat)]
    data["finished"] = int(time.time())
    data["summary"] = statistics_for(data["server"])
    return data


def read_baseline(path):
    import math
    if not path.is_file() or path.is_symlink() or path.stat().st_size > 16384:
        raise ValueError("请使用本轮生成的基准报告。")
    with path.open("rb") as f:
        data = json.loads(f.read(16385))
    try:
        if (set(data) != {"schema", "target", "run_id", "family", "started", "finished", "server", "summary"}
                or type(data["schema"]) is not int or data["schema"] != 1 or data["target"] != TARGET
                or not re.fullmatch("[0-9a-f]{16}", data["run_id"]) or data["family"] not in ("ipv4", "ipv6", "dual")
                or not all(type(data[k]) is int for k in ("started", "finished"))
                or not 0 < data["started"] <= data["finished"] <= int(time.time())
                or int(time.time()) - data["started"] > WINDOW
                or not isinstance(data["server"], list) or not 1 <= len(data["server"]) <= 10):
            raise ValueError
        for row in data["server"]:
            if (set(row) != {"ok", "bytes", "first_ms", "total_ms", "cache", "http"}
                    or type(row["ok"]) is not bool or type(row["bytes"]) is not int
                    or not 0 <= row["bytes"] <= 1048577 or row["ok"] and row["bytes"] != 1048576
                    or row["cache"] not in ("hit", "miss", "dynamic", "bypass", "no-store", "unknown")
                    or row["http"] not in ("1.0", "1.1", "unknown")):
                raise ValueError
            for k in ("first_ms", "total_ms"):
                if k == "first_ms" and row[k] is None and not row["ok"]:
                    continue
                if type(row[k]) not in (float, int) or not math.isfinite(row[k]) or not 0 <= row[k] <= 120000:
                    raise ValueError
            if row["first_ms"] is not None and row["first_ms"] > row["total_ms"]:
                raise ValueError
        data["summary"] = statistics_for(data["server"])
    except (TypeError, KeyError, ValueError, OverflowError):
        raise ValueError("基准格式或时钟异常，请在 15 分钟内使用同一轮结果。") from None
    return data


def paired(server, port, mode, protocol, subscription):
    if not 1 <= port <= 65535 or mode not in MODES or protocol not in TRANSPORTS:
        raise ValueError("代理端口、模式或协议无效。")
    endpoint = portal_target(subscription)
    _, url, _, size = SPEED_TARGETS[-1]
    report = dict(schema=1, run_id=server["run_id"], target=TARGET, server=server, mode=mode,
                  declared_protocol=protocol, started=int(time.time()), portal=[], proxy=[])
    for _ in server["server"]:
        if time.time() - server["started"] > WINDOW:
            break
        report["portal"].append(timed_download(endpoint + "?sample=" + secrets.token_hex(8), 2 << 20))
        report["proxy"].append(timed_download(url, size, port=port))
    report["finished"] = int(time.time())
    report["within_window"] = (len(report["portal"]) == len(server["server"]) and
                               server["finished"] <= report["started"] <= report["finished"] <= server["started"]+WINDOW)
    report["summary"] = {key: statistics_for(report[key]) for key in ("portal", "proxy")}
    return report


def main():
    import argparse
    import getpass
    import sys
    import warnings

    parser = argparse.ArgumentParser(description="主动测速。输出匿名 JSON 时仅包含配置标签和测量数据。",
                                     allow_abbrev=False)
    paths = parser.add_mutually_exclusive_group(required=True)
    paths.add_argument("--baseline", choices=("ipv4", "ipv6", "dual"), help="服务器直出基准，每次下载 1 MiB")
    paths.add_argument("--proxy-port", type=int, help="本机 HTTP 代理端口")
    parser.add_argument("--repeat", type=int, choices=range(1, 11))
    parser.add_argument("--compare", type=Path, help="15 分钟内的基准文件，每轮另下载 2 MiB 门户和 1 MiB 代理样本")
    parser.add_argument("--mode", choices=MODES, help="实际选择模式，由使用者标注")
    parser.add_argument("--protocol", choices=TRANSPORTS, help="协议由使用者标注，无法确认时选 unknown")
    args = parser.parse_args()
    if (args.repeat and not args.baseline or args.compare and (not args.proxy_port or not args.mode)
            or not args.compare and (args.mode or args.protocol)):
        parser.error("--repeat 仅用于 --baseline，--compare 需同时指定 --proxy-port 和 --mode。")
    try:
        if args.baseline:
            data = baseline(args.baseline, args.repeat or 3)
            successful = not data["summary"]["failed"]
        elif args.compare:
            server = read_baseline(args.compare)
            with warnings.catch_warnings():
                warnings.simplefilter("error", getpass.GetPassWarning)
                url = getpass.getpass("在本机输入私密 clash.yaml 地址（隐藏输入，不保存）> ")
            data = paired(server, args.proxy_port, args.mode, args.protocol or "unknown", url)
            successful = (data["within_window"] and not server["summary"]["failed"]
                          and all(not row["failed"] for row in data["summary"].values()))
        else:
            speed(port=args.proxy_port)
            return
        print(json.dumps(data, indent=2, allow_nan=False))
        if not successful:
            sys.exit(1)
    except (RuntimeError, ValueError, OSError, EOFError, getpass.GetPassWarning, RecursionError):
        parser.exit(1, "测速未完成，请核对参数、交互终端、报告时效及网络。\n")


if __name__ == "__main__":
    main()
ONEVPN_PERFORMANCE_END
cat > "$src/exposure.py" <<'ONEVPN_EXPOSURE_END'
"""Least-privilege host rules. Only act on known, unmodified OneVPN objects."""
import configparser
import json
import shlex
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


class UfwSnapshot(list):
    """Persistent rules with distinct, observed unrestricted accepts per family."""
    def __init__(self, records, families):
        super().__init__(records)
        self.families = families

    def absent(self, key):
        return [family for family, ports in self.families.items() if key not in ports]


def ufw_enabled():
    if not shutil.which("ufw"):
        return False
    try:
        lines = Path("/etc/ufw/ufw.conf").read_text(encoding="utf-8")
    except OSError as exc:
        raise RuntimeError("无法读取 UFW 启用状态，请核对权限。") from exc
    state = re.search(r"(?im)^\s*ENABLED\s*=\s*[\"']?(yes|no)[\"']?\s*(?:#.*)?$", lines)
    if not state:
        raise RuntimeError("无法确认 UFW 启用状态。")
    return state[1].lower() == "yes"


def ufw_state():
    if not ufw_enabled():
        raise RuntimeError("UFW 未启用，无法确认放行规则。")
    records, loaded = inspect_ufw()
    return records if isinstance(records, UfwSnapshot) else UfwSnapshot(records, {"运行中": loaded})


def port_in(spec, key):
    port, proto = key.split("/")
    numbers, sep, net = spec.partition("/")
    if sep and net != proto:
        return False
    if not re.fullmatch(r"\d+(?::\d+)?(?:,\d+(?::\d+)?)*", numbers):
        return None
    return any(int(item.split(":")[0]) <= int(port) <= int(item.split(":")[-1]) for item in numbers.split(","))


def application(name, key):
    # Only read local UFW profile metadata. An unknown service must not be
    # mistaken for permission to create a new, unrestricted grant.
    profiles = configparser.ConfigParser(interpolation=None, strict=False)
    try:
        profiles.read(Path("/etc/ufw/applications.d").glob("*"), encoding="utf-8")
        if profiles.has_option(name, "ports"):
            return any(port_in(part.strip(), key) is not False for part in profiles.get(name, "ports").split("|"))
    except (configparser.Error, OSError, UnicodeError):
        pass
    return True


def applies(line, key):
    if not line.strip().startswith("ufw "):
        return False
    try:
        words = shlex.split(line)[1:]
    except ValueError:
        return True
    if "comment" in words:
        words = words[:words.index("comment")]
    if not words or words[0] == "route" or words[1:2] == ["out"]:
        return False
    if words[0] not in ("allow", "deny", "reject", "limit"):
        return True
    if "proto" in words:
        pos = words.index("proto")
        if words[pos+1:pos+2] not in ([key.split("/")[1]], ["any"]):
            return False
        del words[pos:pos+2]
    if "to" in words:
        # A source port is never a destination. A rule with no destination
        # port may apply to *all* ports for a limited source or interface.
        target = words[words.index("to")+1:]
        if "port" in target and target.index("port")+1 < len(target):
            return port_in(target[target.index("port")+1], key) is not False
        if "app" in target and target.index("app")+1 < len(target):
            return application(target[target.index("app")+1], key)
        return True
    if "from" in words:
        return True
    item = words[-1]
    match = port_in(item, key)
    return application(item, key) if match is None else match


def matches(lines, key):
    return [line.strip() for line in lines if applies(line, key)]


def owned(lines, key, tag):
    # UFW deletes by rule shape. A scoped, outbound or forwarded rule on
    # this number is not the same rule. Duplicate unscoped rules are ambiguous.
    same = [s.strip() for s in lines if s.strip().partition(" comment ")[0] == f"ufw allow {key}"]
    return len(same) == 1 and same[0] in (f"ufw allow {key} comment '{tag}'", f"ufw allow {key} comment {tag}")


def require_loaded(lines, key):
    if isinstance(lines, UfwSnapshot) and (missing := lines.absent(key)):
        raise RuntimeError(f"UFW 配置中有 {key}，但 {'、'.join(missing)} 未加载这条入站规则。"
                           "请先核对实际防火墙规则和 SSH 放行，手动修复后重试。未重置 UFW。")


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
                require_loaded(lines, key)
                continue
            if matches(lines, key):
                if restoring:
                    print("回滚时保留外部修改的 UFW 规则，请自行核对", key)
                    continue
                raise RuntimeError("UFW 规则已变化，停止添加 " + key)
            run("ufw", *args)
            applied = ufw_state()
            if not owned(applied, key, tag):
                raise RuntimeError("无法核验新增 UFW 规则 " + key)
            require_loaded(applied, key)
        elif owned(lines, key, tag):
            run("ufw", "--force", "delete", *args)
            if owned(ufw_state(), key, tag):
                raise RuntimeError("UFW 规则清理失败 " + key)
        elif matches(lines, key):
            print("保留外部修改的 UFW 规则", key)


def current_network(folder, target):
    """Only roll back rules we actually found, never stale ownership records."""
    data = load(folder)
    if data.get("hop"):
        if not nft_present():
            del data["hop"]
        elif not nft_owned(data["hop"]):
            raise RuntimeError("同名 nft 表已修改，保留现状。")
    if data.get("ufw"):
        lines = ufw_state()
        for key, tag in data["ufw"].items():
            if target.get("ufw", {}).get(key) == tag:
                if not owned(lines, key, tag):
                    raise RuntimeError("预检后 UFW 规则已变化，请重新核对 " + key)
                require_loaded(lines, key)
        data["ufw"] = {k: v for k, v in data["ufw"].items() if owned(lines, k, v)}
    return data


def inspect_ufw():
    """UFW's normal status command truncates /run/ufw.lock even for a query.

    Read configured comments with its dry-run formatter, and independently check
    that its IPv4 (and, if enabled, IPv6) user chains are actually loaded.
    """
    defaults = Path("/etc/default/ufw").read_text(encoding="utf-8")
    family = re.search(r'''(?im)^\s*IPV6\s*=\s*["']?(yes|no)["']?\s*(?:#.*)?$''', defaults)
    if not family:
        raise RuntimeError("无法确认 UFW 地址族。")
    checks = [("iptables-save", "ufw-user-")]
    if family[1].lower() == "yes":
        checks.append(("ip6tables-save", "ufw6-user-"))
    records = run("ufw", "--dry-run", "show", "added").splitlines()
    allowed = {}
    for binary, prefix in checks:
        lines = run(binary).splitlines()
        if not all(any(s.startswith(":" + prefix + suffix + " ") for s in lines)
                   for suffix in ("input", "output", "forward")):
            raise RuntimeError("UFW 未加载。")
        ports = set()
        for line in lines:
            match = re.fullmatch(r"-A " + prefix + r"input -p (tcp|udp) -m \1 --dport (\d+) -j ACCEPT", line)
            if match:
                ports.add(f"{match[2]}/{match[1]}")
        allowed["IPv4" if binary == "iptables-save" else "IPv6"] = ports
    return UfwSnapshot(records, allowed), set.intersection(*allowed.values())


def drift(data, *, readonly=False):
    """Observation only. Absence, conflict and lack of access have distinct meanings."""
    issues = {}
    if data.get("hop"):
        try:
            if not nft_present():
                issues["hop"] = "missing"
            elif not nft_owned(data["hop"]):
                issues["hop"] = "conflict"
        except (OSError, subprocess.SubprocessError, RuntimeError):
            issues["hop"] = "unknown"
    if data.get("ufw"):
        try:
            if readonly:
                lines, loaded = inspect_ufw()
            else:
                lines, loaded = ufw_state(), None
        except (OSError, subprocess.SubprocessError, RuntimeError):
            issues["ufw"] = "unknown"
        else:
            for key, tag in data["ufw"].items():
                if not owned(lines, key, tag):
                    issues["ufw:" + key] = "conflict" if matches(lines, key) else "missing"
                elif isinstance(lines, UfwSnapshot) and lines.absent(key):
                    issues["ufw:" + key] = "unloaded-" + "+".join(lines.absent(key))
                elif loaded is not None and key not in loaded:
                    issues["ufw:" + key] = "unloaded"
    return issues


def report_drift(issues):
    if any(k.startswith("ufw") for k in issues):
        print("已有 UFW 规则存在差异或无法核实。保留原规则，请核对 ufw status 和 ufw show added，"
              "确认缺失后可用 sudo onevpn install --plan --ufw 预览修复。")
    if "hop" in issues:
        print("HY2 跳跃规则缺失、冲突或无法核实。请检查 nft list table inet onevpn_hy2。")


def reconcile_hop():
    """The boot oneshot can be skipped while any deployment journal exists."""
    hop = load(LIVE).get("hop")
    if hop:
        redirect(None, hop)


def verify_restored(before, after):
    """Verify the actual pre-transaction rules, including removal of new grants."""
    if drift(before):
        raise RuntimeError("回滚前实际存在的 UFW 或 HY2 规则未能恢复，请核对归属后重试。")
    added = {k: tag for k, tag in after.get("ufw", {}).items() if before.get("ufw", {}).get(k) != tag}
    if added:
        lines = ufw_state()
        # Even an extra external rule on the same port must not hide our own grant.
        for key, tag in added.items():
            if any(owned([line], key, tag) for line in lines):
                raise RuntimeError("本次新增的 UFW 规则仍然存在，请核对 ufw show added 后重试。")
    if not before.get("hop") and after.get("hop") and nft_present():
        raise RuntimeError("回滚后仍有同名 nft 表，请核对跳跃规则。")
    report_drift(drift(load(LIVE)))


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
    if add or rules or desired and ufw_enabled():
        lines = ufw_state()
        missing = []
        conflicts = []
        for key in sorted(desired):
            existing = matches(lines, key)
            if any(re.match(r"ufw (deny|reject|limit)\b", item) for item in existing):
                conflicts.append(key)
            elif key in rules and owned(lines, key, rules[key]):
                require_loaded(lines, key)
                keep[key] = rules[key]
            elif not existing:
                missing.append(key)
                if key in rules:
                    print("缺少受管 UFW 规则", key)
            elif key in rules:
                conflicts.append(key)
                print("保留外部修改的 UFW 规则", key)
            else:
                broad = any(s.partition(" comment ")[0] in ("ufw allow " + key, "ufw allow " + key.split("/")[0])
                            for s in existing)
                if broad:
                    require_loaded(lines, key)
                    print("保留已有 UFW 规则，请自行核对", key)
                else:
                    print("UFW 涉及限定来源、接口、地址族、端口范围或未知应用，未扩大放行。请核对入站范围", key)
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
    try:
        redirect(old.get("hop"), new.get("hop"))
    except (RuntimeError, ValueError, OSError, subprocess.SubprocessError):
        if restoring:
            # A foreign nft table must never block withdrawal of unrelated grants.
            allow_diff(old.get("ufw", {}), new.get("ufw", {}), restoring=True)
        raise
    allow_diff(old.get("ufw", {}), new.get("ufw", {}), restoring=restoring)


def verify(*, inspect_live=False):
    data = load(LIVE)
    if data.get("hop") and not (nft_present() and nft_owned(data["hop"])):
        raise RuntimeError("HY2 跳跃规则缺失或已修改，请运行安装器核对。")
    if data.get("ufw"):
        issues = drift({"ufw": data["ufw"]}, readonly=inspect_live)
        if issues:
            detail = "、".join(k + " " + v for k, v in issues.items())
            raise RuntimeError("UFW 受管规则不匹配，请核对持久配置和已加载的入站规则。" + detail)


if __name__ == "__main__":
    # The dedicated oneshot owns no listener and runs only on opted-in systems.
    redirect(None, load(LIVE).get("hop"))
ONEVPN_EXPOSURE_END
cat > "$src/downloads.py" <<'ONEVPN_DOWNLOADS_END'
"""On-demand client mirror. Only Caddy can delegate requests to this Unix socket."""
import contextlib
import hashlib
import http.client
from http.server import BaseHTTPRequestHandler
import io
import json
import math
import os
from pathlib import Path
import re
import shutil
import socket
import socketserver
import stat
import struct
import tempfile
import threading
import time
import weakref
from urllib.error import HTTPError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

ONECLASH = "GuyueHermit/OneClash"
FL = "concord-net/FlClash"
VERGE = "clash-verge-rev/clash-verge-rev"
CMFA = "MetaCubeX/ClashMetaForAndroid"
KARING = "KaringX/karing"
MI = "KaringX/clashmi"
PARTY = "mihomo-party-org/clash-party"
APK = b"PK\x03\x04"
DMG = b"koly"  # UDIF signature at the start of the final 512-byte trailer.
# Stable relative paths, not user-provided URLs. Retain the original defaults.
CLIENTS = {
    "windows-oneclash-amd64": (ONECLASH, "OneClash-{}-win-x64-setup.exe", b"MZ"),
    "windows-oneclash-arm64": (ONECLASH, "OneClash-{}-win-arm64-setup.exe", b"MZ"),
    "android-oneclash-universal": (ONECLASH, "OneClash-{}-android-universal.apk", APK),
    "windows": (VERGE, "Clash.Verge_{}_x64-setup.exe", b"MZ"),
    "windows-arm64": (VERGE, "Clash.Verge_{}_arm64-setup.exe", b"MZ"),
    "android": (FL, "FlClash-{}-android-arm64.apk", APK),
    "android-fl-armv7": (FL, "FlClash-{}-android-armv7.apk", APK),
    "android-fl-amd64": (FL, "FlClash-{}-android-amd64.apk", APK),
    "android-meta-universal": (CMFA, "cmfa-{}-meta-universal-release.apk", APK),
}
# Both projects publish combined ARM packages. Neither includes x86.
for key, repo, stem in (("mi", MI, "clashmi"), ("karing", KARING, "karing")):
    CLIENTS["windows-" + key] = (repo, stem + "_{}_windows_x64.exe", b"MZ")
    CLIENTS["macos-" + key] = (repo, stem + "_{}_macos_universal.dmg", DMG)
    CLIENTS["android-" + key + "-arm"] = (repo, stem + "_{}_android_arm.apk", APK)
    for arch, abi in (("arm64", "arm64-v8a"), ("armv7", "armeabi-v7a")):
        CLIENTS["android-" + key + "-" + arch] = (repo, stem + "_{}_android_" + abi + ".apk", APK)
    for ext, magic in (("deb", b"!<arch>\n"), ("rpm", b"\xed\xab\xee\xdb"), ("AppImage", b"\x7fELF")):
        CLIENTS[f"linux-{key}-amd64-{ext.lower()}"] = (repo, stem + "_{}_linux_amd64." + ext, magic)
for arch, abi in (("arm64", "arm64-v8a"), ("armv7", "armeabi-v7a"), ("amd64", "x86_64")):
    CLIENTS["android-oneclash-" + arch] = (ONECLASH, "OneClash-{}-android-" + abi + ".apk", APK)
    CLIENTS["android-meta-" + arch] = (CMFA, "cmfa-{}-meta-" + abi + "-release.apk", APK)
for arch, cpu in (("amd64", "x64"), ("arm64", "aarch64")):
    apple = "x64" if arch == "amd64" else "arm64"
    rpm = "x86_64" if arch == "amd64" else "aarch64"
    CLIENTS[f"windows-party-{arch}"] = (PARTY, "clash-party-windows-{}-" + apple + "-setup.exe", b"MZ")
    CLIENTS[f"macos-party-{arch}"] = (PARTY, "clash-party-macos-{}-" + apple + ".pkg", b"xar!")
    CLIENTS[f"linux-party-{arch}-deb"] = (PARTY, "clash-party-linux-{}-" + arch + ".deb", b"!<arch>\n")
    CLIENTS[f"linux-party-{arch}-rpm"] = (PARTY, "clash-party-linux-{}-" + rpm + ".rpm", b"\xed\xab\xee\xdb")
    CLIENTS[f"linux-verge-{arch}-deb"] = (VERGE, "Clash.Verge_{}_" + arch + ".deb", b"!<arch>\n")
    CLIENTS[f"linux-verge-{arch}-rpm"] = (VERGE, "Clash.Verge-{}-1." + rpm + ".rpm", b"\xed\xab\xee\xdb")
    CLIENTS["windows-fl-" + arch] = (FL, "FlClash-{}-windows-" + arch + "-setup.exe", b"MZ")
    CLIENTS["macos-fl-" + arch] = (FL, "FlClash-{}-macos-" + arch + ".dmg", DMG)
    CLIENTS["macos-verge-" + arch] = (VERGE, "Clash.Verge_{}_" + cpu + ".dmg", DMG)
    for ext, magic in (("deb", b"!<arch>\n"), ("rpm", b"\xed\xab\xee\xdb"), ("AppImage", b"\x7fELF")):
        CLIENTS[f"linux-{arch}-{ext.lower()}"] = (
            FL, "FlClash-{}-linux-" + arch + "." + ext, magic)
# Only these six fixed OneClash assets can use the alternate download route.
OFFICIAL = {k + "-github": k for k, (repo, _, _) in CLIENTS.items() if repo == ONECLASH}
ROOT = Path("/var/cache/onevpn-download")
QUOTA = Path("/opt/onevpn/download-quota")
BUDGET = 1 << 30
INDEX = ".onevpn-cache-v1.json"
STAGING = INDEX + ".tmp."
PERSIST = BATCH = DEFERRED = False
STATS = ".onevpn-http-v1.json"
COUNTERS = {"opens", "head", "full", "partial", "invalid", "unavailable", "preparing",
            "sent", "complete", "interrupted", "damaged", "rejected", "busy"}
TOTALS = {}
LEGACY = {"oversize": "quota", "busy": "quota", "pending": "source", "rate": "source", "missing": "source"}
WRITE_LOCK = threading.Lock()
PREPARING = set()
USAGE = {}
INFLIGHT = {}
READERS = weakref.WeakSet()
REASONS = {"disk": "磁盘余量不足", "quota": "配额不足或缓存正在使用",
           "source": "上游不可用或未通过校验", "local": "缓存文件异常", "": "无",
           "rate": "上游限流", "oversize": "单个安装包已超过总配额，配额不足",
           "pending": "正在准备安装包", "missing": "当前发行尚未提供这个构建", "busy": "下载服务繁忙"}
BLOCK = 256 * 1024
MAX_SIZE = 200 << 20
RESERVE = 128 << 20
HEADER = 256
TTL = 300
NEGATIVE = 30
LOCKS = {k: threading.Lock() for k in CLIENTS}
CHECKS = {}
VERIFIED = {}
SPACE_LOCK = threading.RLock()
RESERVED = 0
RELEASE_LOCK = threading.Lock()
RELEASE_INFO = {}
FETCH_ERRORS = (OSError, ValueError, KeyError, AttributeError, TypeError, RecursionError, http.client.HTTPException)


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


def validate(info, key=None):
    # Only the official Clash Party desktop installers exceed 200 MiB.
    limit = (256 << 20) if key and CLIENTS[key][0] == PARTY else MAX_SIZE
    version, digest, size = info
    if (not isinstance(version, str) or not re.fullmatch(r"[0-9]{1,8}(?:\.[0-9]{1,8}){2,3}", version)
            or not isinstance(digest, str) or not re.fullmatch("[a-f0-9]{64}", digest)
            or type(size) is not int or not 4 <= size <= limit):
        raise ValueError("invalid package metadata")
    parts = tuple(map(int, version.split(".")))
    # The pre-1.2.5 cache used the same route for a portable application.
    # Never present that file as an offline installer during an upstream outage.
    if key in ("windows-oneclash-amd64", "windows-oneclash-arm64") and parts < (1, 2, 5):
        raise ValueError("obsolete OneClash distribution")
    return parts


def release_metadata(repo):
    with fetch(f"https://api.github.com/repos/{repo}/releases/latest") as response:
        return json.loads(response.read(2 << 20))


def asset_info(key, release):
    repo, template, _ = CLIENTS[key]
    tag = release["tag_name"]
    if release["draft"] or release["prerelease"] or not tag.startswith("v"):
        raise ValueError("not a stable release")
    version = tag[1:]
    if version.count(".") != (3 if repo in (KARING, MI) else 2):
        raise ValueError("unexpected version format")
    name = template.format(version)
    asset, = [a for a in release["assets"] if a["name"] == name]
    digest = asset["digest"]
    if not digest.startswith("sha256:") or asset["state"] != "uploaded":
        raise ValueError("missing SHA-256")
    info = (version, digest[7:], asset["size"])
    validate(info, key)
    return info


def latest(key):
    return asset_info(key, release_metadata(CLIENTS[key][0]))


class Unavailable(OSError):
    def __init__(self, reason, until=None):
        super().__init__(reason)
        self.reason = reason
        self.until = until if until is not None else time.monotonic() + NEGATIVE


def unavailable(error):
    if isinstance(error, Unavailable):
        return error
    if isinstance(error, HTTPError) and error.code in (403, 429):
        headers = error.headers or {}
        retry = headers.get("Retry-After", "")
        reset = headers.get("X-RateLimit-Reset", "")
        delay = int(retry) if re.fullmatch("[0-9]{1,8}", retry) else 60
        if re.fullmatch("[0-9]{1,12}", reset) and headers.get("X-RateLimit-Remaining") == "0":
            delay = max(delay, math.ceil(int(reset) - time.time()))
        return Unavailable("rate", time.monotonic() + max(1, delay))
    return Unavailable("source")


def current(key):
    # A missing build gets a short shared retry window. Successful builds
    # keep their source expiry even when another architecture is unavailable.
    if CLIENTS[key][0] != ONECLASH:
        return latest(key)
    with RELEASE_LOCK:
        now = time.monotonic()
        prior = RELEASE_INFO.get("assets", {})
        if key in prior and now < RELEASE_INFO["until"]:
            return prior[key]
        if now < RELEASE_INFO.get("retry", 0):
            raise Unavailable(RELEASE_INFO["reason"], RELEASE_INFO["retry"])
        try:
            release = release_metadata(ONECLASH)
        except FETCH_ERRORS as exc:
            failure = unavailable(exc)
            RELEASE_INFO.update(reason=failure.reason, retry=failure.until)
            raise failure from exc
        assets = {}
        for candidate in OFFICIAL.values():
            try:
                assets[candidate] = asset_info(candidate, release)
            except (ValueError, KeyError, AttributeError, TypeError):
                continue
        now = time.monotonic()
        if assets:
            RELEASE_INFO.update(until=now+TTL, assets=assets)
        RELEASE_INFO.update(reason="missing", retry=now+NEGATIVE)
        if key not in assets:
            raise Unavailable("missing", RELEASE_INFO["retry"])
        return assets[key]


def check_state(key):
    until, status, proof = CHECKS.get(key, (0, "cached", None))
    if CLIENTS[key][0] == ONECLASH and RELEASE_INFO.get("assets"):
        # An atomic dictionary snapshot is sufficient here. Do not block
        # If-Range readers on a potentially slow metadata request.
        known = RELEASE_INFO.get("assets", {}).get(key)
        if status == "verified":
            until = min(until, RELEASE_INFO.get("until", 0)) if proof == known else 0
        elif (status == "fallback" and known and proof is None
              and time.monotonic() < RELEASE_INFO.get("until", 0)):
            until = 0
    return until, status, proof


def asset_url(key, version):
    repo, template, _ = CLIENTS[key]
    return f"https://github.com/{repo}/releases/download/v{version}/{template.format(version)}"


def official_url(route):
    key = OFFICIAL[route]
    try:
        version, _, _ = current(key)
    except FETCH_ERRORS:
        return f"https://github.com/{ONECLASH}/releases/latest"
    return asset_url(key, version)


class Damaged(ValueError):
    """Positive proof of a bad payload, distinct from an unreadable file."""


def check_stream(source, key, info, dest=None, *, blocks=None):
    remaining = info[2]
    deadline = time.monotonic() + 180
    h = hashlib.sha256()
    magic = CLIENTS[key][2]
    prefix = trailer = b""
    while remaining:
        chunk = source.read(min(BLOCK, remaining))
        if time.monotonic() > deadline:
            raise TimeoutError("transfer timeout")
        if not chunk:
            raise Damaged("incomplete transfer")
        if magic == DMG:
            trailer = (trailer + chunk[-512:])[-512:]
        elif len(prefix) < len(magic):
            prefix = (prefix + chunk[:len(magic)])[:len(magic)]
            if not magic.startswith(prefix):
                raise Damaged("unexpected package format")
        h.update(chunk)
        if blocks is not None:
            # Only used with a buffered, regular local file. Build this index
            # in the same pass that authenticates the complete release digest.
            if len(chunk) != min(BLOCK, remaining):
                raise Damaged("short cache block")
            blocks.append(hashlib.sha256(chunk).digest())
        if dest:
            dest.write(chunk)
        remaining -= len(chunk)
    if (magic == DMG and (len(trailer) != 512 or not trailer.startswith(DMG))) or (
            magic != DMG and prefix != magic):
        raise Damaged("unexpected package format")
    if source.read(1) or h.hexdigest() != info[1]:
        raise Damaged("package digest mismatch")


def signature(f):
    s = os.fstat(f.fileno())
    return s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns


def quota_text(mib):
    if type(mib) is not int or not 1 <= mib <= 65536:
        raise ValueError("下载配额应为 1 到 65536 MiB。")
    return f"# OneVPN download quota (MiB)\n{mib}\n"


def regular(path):
    try:
        s = path.lstat()
        return stat.S_ISREG(s.st_mode) and s.st_nlink == 1
    except FileNotFoundError:
        return False


def limit():
    if not QUOTA.is_symlink() and not QUOTA.exists():
        return BUDGET
    if regular(QUOTA) and QUOTA.stat().st_size <= 64:
        raw = QUOTA.read_text(encoding="ascii")
        if re.fullmatch(r"# OneVPN download quota \(MiB\)\n[1-9]\d{0,4}\n", raw):
            n = int(raw.splitlines()[-1])
            if quota_text(n) == raw:
                return n << 20
    raise ValueError("下载配额文件不属于 OneVPN 或已损坏，已停止写入。")


def directory():
    """Admin view of systemd DynamicUser's CacheDirectory, without following arbitrary links."""
    private = ROOT.parent / "private" / ROOT.name
    if ROOT.parent.is_symlink() or private.parent.is_symlink() or private.is_symlink():
        raise ValueError("下载缓存路径被重定向，已停止。")
    if ROOT.is_symlink():
        if os.readlink(ROOT) not in (str(private), "private/" + ROOT.name):
            raise ValueError("下载缓存链接与 systemd 目录不符。")
        return private
    if ROOT.exists() and private.exists():
        raise ValueError("存在两份缓存目录，请先核对归属。")
    return private if private.exists() else ROOT


@contextlib.contextmanager
def lease(root, exclusive=False):
    # All HTTP transfers hold a shared directory lock until sendfile closes the fd.
    # An administrator can never clean a partially sent version, even from another process.
    if exclusive and (INFLIGHT or any(not f.closed for f in READERS) or any(l.locked() for l in LOCKS.values())):
        raise BlockingIOError("下载正在进行，请稍后重试。")
    if os.name != "posix":
        yield
        return
    import fcntl
    fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
    try:
        try:
            fcntl.flock(fd, (fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH) | fcntl.LOCK_NB)
        except BlockingIOError:
            raise BlockingIOError("缓存正忙，请稍后重试。") from None
        yield
    finally:
        os.close(fd)


class Reader(io.BufferedReader):
    def __init__(self, path, guard):
        super().__init__(io.FileIO(path, "rb"))
        self.guard = guard
        with SPACE_LOCK:
            READERS.add(self)

    def close(self):
        with SPACE_LOCK:
            if not self.closed:
                try:
                    detached = os.fstat(self.fileno()).st_nlink == 0
                    super().close()
                    READERS.discard(self)
                    if detached:
                        save_index()
                finally:
                    self.guard.close()


def active():
    result = {}
    for reader in list(READERS):
        if not reader.closed:
            s = os.fstat(reader.fileno())
            result[s.st_dev, s.st_ino] = s.st_size if not s.st_nlink else 0
    return result


def metadata(path, key):
    """Read only the bounded header here. The download path still rechecks the entire body."""
    if not regular(path):
        return None
    try:
        with path.open("rb") as f:
            stamp = signature(f)
            info = tuple(json.loads(f.read(HEADER)))
            validate(info, key if CLIENTS[key][0] == PARTY else None)
            return info[0], stamp
    except (ValueError, TypeError, RecursionError, FileNotFoundError):
        return None


def index(root):
    return read_index(root / INDEX)


def read_index(path):
    if not regular(path) or path.stat().st_size > 32768:
        return {}
    try:
        data = json.loads(path.read_bytes())
        if (not isinstance(data, dict) or set(data) != {"format", "usage", "pending", "detached"}
                or data["format"] != "OneVPN-cache-1" or not isinstance(data["usage"], dict)):
            return {}
        for key, row in data["usage"].items():
            if key not in CLIENTS or set(row) != {"hits", "fallbacks", "failures", "reason", "used"}:
                return {}
            if row["reason"] not in REASONS or not all(type(row[k]) is int and 0 <= row[k] < 2**64
                                                      for k in row if k != "reason"):
                return {}
        if not all(type(v) is int and 0 <= v < 2**40 for v in [data["detached"], *data["pending"].values()]):
            return {}
        if not data["pending"].keys() <= CLIENTS.keys():
            return {}
        return data
    except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError):
        return {}


def read_totals(path):
    if not regular(path) or path.stat().st_size > 4096:
        return {}
    try:
        data = json.loads(path.read_bytes())
        if (data.keys() == {"format", "counts"} and data["format"] == "OneVPN-http-1"
                and data["counts"].keys() <= COUNTERS
                and all(type(v) is int and 0 <= v < 2**64 for v in data["counts"].values())):
            return data
    except (OSError, ValueError, TypeError, AttributeError, RecursionError):
        pass
    return {}


def write_snapshot(target, key, data, reader):
    # Never replace unrecognized files. Losing recent counters on a crash is
    # acceptable. Authenticity and hard limits never depend on a snapshot.
    path = ROOT / target
    try:
        if (path.is_symlink() or path.exists()) and not reader(path):
            return
        fd, name = tempfile.mkstemp(dir=ROOT, prefix=STAGING + key + ".")
        tmp = Path(name)
        try:
            with os.fdopen(fd, "w", encoding="ascii") as f:
                json.dump(data, f, separators=(",", ":"))
            os.replace(tmp, path)
        finally:
            tmp.unlink(missing_ok=True)
    except OSError:
        pass


def flush_index():
    global DEFERRED
    with WRITE_LOCK:
        with SPACE_LOCK:
            DEFERRED = False
            # Keep the strict v2.7.0 LRU schema readable after a downgrade.
            usage = {k: dict(v, reason=LEGACY.get(v["reason"], v["reason"])) for k, v in USAGE.items()}
            state = dict(format="OneVPN-cache-1", usage=usage, pending=dict(INFLIGHT),
                         detached=sum(active().values()))
            counts = dict(TOTALS)
        write_snapshot(INDEX, "index", state, read_index)
        if counts:
            write_snapshot(STATS, "http", dict(format="OneVPN-http-1", counts=counts), read_totals)


def save_index():
    global DEFERRED
    if not PERSIST:
        return
    if not BATCH:
        return flush_index()
    # All mutations run under SPACE_LOCK. At most one more batch can queue
    # behind an in-progress write. No disk wait on request threads.
    if not DEFERRED:
        DEFERRED = True
        try:
            threading.Timer(.25, flush_index).start()
        except RuntimeError:
            DEFERRED = False


def count(**increments):
    with SPACE_LOCK:
        for key, amount in increments.items():
            TOTALS[key] = min(2**64-1, TOTALS.get(key, 0)+amount)
        save_index()


def note(key, hit, fallback, failed, reason=""):
    with SPACE_LOCK:
        row = USAGE.setdefault(key, dict(hits=0, fallbacks=0, failures=0, used=0, reason=""))
        row["hits"] += int(hit)
        row["fallbacks"] += int(fallback)
        row["failures"] += int(failed)
        if not failed:
            TOTALS["opens"] = TOTALS.get("opens", 0) + 1
            # Filesystems with coarse clocks and clock corrections must not reorder hits.
            row["used"] = max(time.time_ns(), max(r["used"] for r in USAGE.values()) + 1)
        if reason or not (failed or fallback):
            row["reason"] = reason
        save_index()


def inventory(root, external=False, locked=False):
    with SPACE_LOCK:
        live = active()
        saved = index(root) if external else {}
        usage = saved.get("usage", {}) if external else USAGE
        pending = dict(INFLIGHT)
        detached = sum(live.values())
        busy = bool(live or pending)
        if external and root.exists() and not locked:
            try:
                with lease(root, exclusive=True):
                    pass
            except BlockingIOError:
                busy = True
                pending = saved.get("pending", {})
                detached = saved.get("detached", 0)
        files = []
        if root.exists():
            for key in CLIENTS:
                for ext in (".part", ".pkg"):
                    path = root / (key + ext)
                    item = metadata(path, key)
                    if not item:
                        continue
                    version, stamp = item
                    files.append(dict(key=key, path=path, version=version, size=stamp[2], stamp=stamp,
                                      used=usage.get(key, {}).get("used", stamp[3]) if ext == ".pkg" else 0,
                                      busy=(external and busy) or stamp[:2] in live or LOCKS[key].locked()
                                      or key in pending))
                    if ext == ".part" and key in pending:
                        pending[key] = max(0, pending[key] - stamp[2])
        used = sum(row["size"] for row in files) + sum(pending.values()) + detached
        return dict(used=used, reserved=sum(pending.values()), detached=detached, busy=busy,
                    files=sorted(files, key=lambda r: r["used"]), usage=usage,
                    totals=read_totals(root / STATS).get("counts", {}) if external else dict(TOTALS))


def discard(row):
    key, path = row["key"], row["path"]
    if metadata(path, key) != (row["version"], row["stamp"]):
        raise OSError("缓存对象发生变化，已停止清理。")
    path.unlink()
    if path.suffix == ".pkg":
        VERIFIED.pop(key, None)
        CHECKS.pop(key, None)
    return row["size"]


def trim(root, keep, external=False):
    with SPACE_LOCK:
        contents = inventory(root, external=external, locked=True)
        saved = 0
        for row in contents["files"]:
            if contents["used"] - saved <= keep:
                break
            saved += discard(row)
        return saved


def clean(root):
    if not root.exists():
        return 0
    with lease(root, exclusive=True):
        return trim(root, 0)


def start_cache():
    with lease(ROOT, exclusive=True):
        USAGE.update(index(ROOT).get("usage", {}))
        TOTALS.update(read_totals(ROOT / STATS).get("counts", {}))
        try:
            budget = limit()
        except (OSError, ValueError):
            # Preserve existing files when the administrator's policy is unknown.
            # New writes still require a valid quota in reserve().
            return
        # A dated backup of the index also has an eight-character suffix.
        # Reclaim only our staging namespace with a complete, recognized header.
        for path in ROOT.glob(STAGING + "*"):
            match = re.fullmatch(r"([a-z0-9-]+)\.[a-z0-9_]{8}", path.name[len(STAGING):])
            if not match or not regular(path):
                continue
            key = match[1]
            if ((key == "index" and read_index(path)) or (key == "http" and read_totals(path)) or
                    (key in CLIENTS and path.stat().st_size == HEADER and metadata(path, key))):
                path.unlink()
        for row in inventory(ROOT)["files"]:
            if row["path"].suffix == ".part":
                discard(row)
        # Pre-quota installations and a crash between committing a lower
        # limit and eviction must converge even if all future requests hit.
        trim(ROOT, budget)
        save_index()


class NoSpace(Unavailable):
    pass


def reserve(key, charge):
    global RESERVED
    budget = limit()
    if charge > budget:
        raise NoSpace("oversize")
    if shutil.disk_usage(ROOT).free < RESERVED + charge + RESERVE:
        raise NoSpace("disk")
    contents = inventory(ROOT)
    need = contents["used"] + charge - budget
    victims = [r for r in contents["files"] if r["key"] != key and not r["busy"]]
    if need > sum(r["size"] for r in victims):
        raise NoSpace("quota")
    with contextlib.ExitStack() as locks:
        chosen = []
        for row in victims:
            if need <= 0:
                break
            lock = LOCKS[row["key"]]
            if not lock.acquire(False):
                continue
            locks.callback(lock.release)
            chosen.append(row)
            need -= row["size"]
        if need > 0:
            raise NoSpace("quota")
        for row in chosen:
            discard(row)
    RESERVED += charge
    INFLIGHT[key] = charge
    save_index()


def check_cached_blocks(f, info, blocks, requested, resume):
    # Even a same-size write can leave mtime and ctime unchanged in one
    # filesystem clock tick. A stat match alone never authorizes a response.
    _, digest, size = info
    start, end = 0, size - 1
    if requested and (resume is None or resume == '"' + digest + '"'):
        try:
            start, end = byte_range(requested, size)
        except ValueError:
            return  # The handler will return 416 without any package bytes.
    first, last = start // BLOCK, end // BLOCK
    f.seek(HEADER + first * BLOCK)
    for i in range(first, last + 1):
        chunk = f.read(min(BLOCK, size - i * BLOCK))
        if hashlib.sha256(chunk).digest() != blocks[i]:
            raise Damaged("cache block changed")


def cached(path, key, requested=None, resume=None, *, damaged=None):
    try:
        if not regular(path):
            return None
        with path.open("rb") as f:
            stamp = signature(f)
            info = tuple(json.loads(f.read(HEADER)))
            validate(info, key)
            previous = VERIFIED.get(key)
            if previous and previous[0] == stamp:
                if info != previous[1]:
                    raise ValueError("cache header changed")
                blocks = previous[2]
                check_cached_blocks(f, info, blocks, requested, resume)
            else:
                blocks = []
                check_stream(f, key, info, blocks=blocks)
            if signature(f) != stamp:
                raise ValueError("cache changed")
            VERIFIED[key] = (stamp, info, tuple(blocks))
            return info
    except (OSError, ValueError, TypeError, RecursionError) as error:
        if isinstance(error, Damaged):
            count(damaged=1)
            if damaged is not None:
                damaged.append((stamp, info))
        # After any observed damage, only full verification can restore trust.
        VERIFIED.pop(key, None)
        return None


def begin_part(path, info):
    # If killed while waiting for the network, leave a recognizable header,
    # never an unidentifiable empty .part that might also be the user's file.
    fd, name = tempfile.mkstemp(dir=path.parent, prefix=STAGING + path.stem + ".")
    staging = Path(name)
    try:
        with os.fdopen(fd, "wb") as out:
            out.write(json.dumps(info).encode().ljust(HEADER))
            out.flush()
            os.fsync(out.fileno())
        if path.exists() or path.is_symlink():
            raise FileExistsError("cache part changed")
        os.replace(staging, path)
    finally:
        staging.unlink(missing_ok=True)


def retire_damaged(path, key, evidence, charge):
    # Only reclaim a recognisable, corrupt and idle object. Re-read it
    # before removal in case its bytes changed within a single stat tick.
    stamp, info = evidence
    if metadata(path, key) != (info[0], stamp):
        raise Unavailable("local")
    with SPACE_LOCK:
        if stamp[:2] in active():
            raise Unavailable("busy")
        if charge > limit():
            raise NoSpace("oversize")
    with path.open("rb") as f:
        if signature(f) != stamp or tuple(json.loads(f.read(HEADER))) != info:
            raise Unavailable("local")
        try:
            check_stream(f, key, info)
        except Damaged:
            if signature(f) != stamp:
                raise Unavailable("local")
        else:
            raise Unavailable("local")
    with SPACE_LOCK:
        if stamp[:2] in active():
            raise Unavailable("busy")
        discard(dict(key=key, path=path, version=info[0], stamp=stamp, size=stamp[2]))


def replace(path, key, info):
    validate(info, key)
    url = asset_url(key, info[0])
    # Metadata and bytes share a single atomic commit. Existing readers keep their old fd.
    tmp = path.with_suffix(".part")
    # Concurrent downloads of different architectures must not each claim
    # the same remaining free space. Count the active writes conservatively.
    global RESERVED
    charge = info[2] + HEADER
    with SPACE_LOCK:
        original = metadata(path, key)
        if path.is_symlink() or path.exists() and not original:
            raise Unavailable("local")
        if tmp.is_symlink() or tmp.exists() and not metadata(tmp, key):
            raise Unavailable("local")
        tmp.unlink(missing_ok=True)
        reserve(key, charge)
    created = False
    try:
        begin_part(tmp, info)
        created = True
        with tmp.open("ab") as out:
            with fetch(url) as response:
                try:
                    check_stream(response, key, info, out)
                except Damaged:
                    count(rejected=1)
                    raise
            out.flush()
            os.fsync(out.fileno())
        with SPACE_LOCK:
            if path.is_symlink() or metadata(path, key) != original or original is None and path.exists():
                raise Unavailable("local")
            os.replace(tmp, path)
            created = False
            RESERVED -= INFLIGHT.pop(key)
            save_index()
        if os.name == "posix":
            fd = os.open(ROOT, os.O_RDONLY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
    finally:
        with SPACE_LOCK:
            if key in INFLIGHT:
                RESERVED -= INFLIGHT.pop(key)
                if created:
                    tmp.unlink(missing_ok=True)
                save_index()


def acquire(key, refresh=True, resume=None, requested=None):
    path = ROOT / (key + ".pkg")
    with LOCKS[key], contextlib.ExitStack() as guards:
        guards.enter_context(lease(ROOT))
        until, status, proof = check_state(key)
        now = time.monotonic()
        reason = USAGE.get(key, {}).get("reason", "") if status == "fallback" else ""
        damaged = []
        # For normal GETs fetch expired metadata before the only cache pass.
        # An explicit If-Range must prefer its old, still-verified object.
        looked_up, failure, info = False, None, None
        if refresh and not resume and now >= until:
            looked_up = True
            try:
                info = current(key)
            except FETCH_ERRORS as error:
                failure = unavailable(error)
        old = cached(path, key, requested, resume, damaged=damaged)
        previous = old
        if old and resume == '"' + old[1] + '"':
            refresh = False
        if refresh and (looked_up or now >= until or (status == "verified" and old != proof)):
            replacing = False
            try:
                if failure:
                    raise failure
                if not looked_up:
                    info = current(key)
                if old and validate(info, key) < validate(old, key):
                    raise Unavailable("source")
                if old != info:
                    if damaged:
                        retire_damaged(path, key, damaged[0], info[2]+HEADER)
                    elif not old and (path.exists() or path.is_symlink()):
                        raise Unavailable("local")
                    replacing = True
                    replace(path, key, info)
                    old = cached(path, key, requested, resume)
                    if old != info:
                        raise Unavailable("local")
                elif not looked_up:
                    # A delayed mismatched resume queried the upstream after
                    # checking local bytes. Do not trust a stale stat alone.
                    old = cached(path, key, requested, resume)
                status, until, reason = "verified", time.monotonic() + TTL, ""
                if CLIENTS[key][0] == ONECLASH:
                    until = min(until, RELEASE_INFO.get("until", until))
            except FETCH_ERRORS as exc:
                issue = unavailable(exc)
                status, until, reason = "fallback", issue.until, issue.reason
                if replacing and old:
                    old = cached(path, key, requested, resume)
            CHECKS[key] = (until, status, info)
            proof = info
        if not old:
            reason = reason or ("local" if damaged else "pending")
            if refresh:
                note(key, False, False, True, reason)
            raise Unavailable(reason, until)
        if status == "verified" and (old != proof or check_state(key)[0] <= time.monotonic()):
            status = "cached"
        file = Reader(path, guards)
        if signature(file) != VERIFIED[key][0]:
            file.close()
            note(key, False, False, True, "local")
            raise Unavailable("local")
        file.guard = guards.pop_all()
        note(key, previous == old, status == "fallback", False, reason)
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


def prepare(key):
    """Opt-in cold GET. Polls never queue behind a network read or consume a second worker."""
    with SPACE_LOCK:
        if key in PREPARING or LOCKS[key].locked():
            raise Unavailable("pending", time.monotonic()+3)
        until, status, _ = check_state(key)
        if until > time.monotonic() and (status == "fallback" or regular(ROOT / (key + ".pkg"))):
            return
        if len(PREPARING) >= 2:
            raise Unavailable("busy", time.monotonic()+5)
        PREPARING.add(key)

    def warm():
        try:
            reader, _, _ = acquire(key, requested="bytes=0-0")
            reader.close()
        except OSError:
            pass  # acquire caches the specific error and retry window.
        finally:
            with SPACE_LOCK:
                PREPARING.discard(key)

    try:
        threading.Thread(target=warm).start()
    except RuntimeError:
        with SPACE_LOCK:
            PREPARING.discard(key)
        raise Unavailable("busy", time.monotonic()+5) from None
    raise Unavailable("pending", time.monotonic()+3)


def send_body(connection, file, start, length):
    # socket.sendfile advances file.tell() even after a partial write.
    # The immediate peer is Caddy. This cannot certify a browser save.
    offset = HEADER + start
    sent = 0
    try:
        file.seek(offset)
        sent = connection.sendfile(file, offset=offset, count=length)
    except OSError:
        sent = max(0, min(length, file.tell()-offset))
        raise
    finally:
        count(sent=sent, complete=int(sent == length), interrupted=int(sent != length))


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        key = self.path.removeprefix("/")
        if key not in CLIENTS and key not in OFFICIAL and key != "speed":
            return self.send_error(404)
        if "prefetch" in (self.headers.get("Sec-Purpose", "") + self.headers.get("Purpose", "")).lower():
            return self.send_error(403)
        if key in OFFICIAL:
            # Redirect only to a known public release. Never use browser-supplied
            # URLs or the browser_download_url field from the API.
            self.send_response(302)
            self.send_header("Location", official_url(key))
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Cache-Control", "private, no-store")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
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
        if self.command == "HEAD":
            count(head=1)
        try:
            resume = self.headers.get("If-Range") if self.headers.get("Range") else None
            if (self.command == "GET" and not resume and self.headers.get("Range")
                    and self.headers.get("X-OneVPN-Prepare") == "1"):
                prepare(key)
            file, (version, digest, size), status = acquire(key, self.command == "GET", resume,
                                                           self.headers.get("Range"))
        except OSError as error:
            reason = error.reason if isinstance(error, Unavailable) else "busy" if isinstance(error, BlockingIOError) else "local"
            if reason == "pending" and self.command == "GET":
                count(preparing=1)
            else:
                count(unavailable=1)
            detail = REASONS.get(reason, "无法核实安装包") + "。"
            body = (detail + "暂时无法获取已校验的安装包。请返回上一页，打开「下载帮助」前往官方发布页，或稍后再试。").encode()
            self.send_response(503)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-OneVPN-Reason", reason)
            if reason not in ("disk", "oversize", "local"):
                remaining = math.ceil(getattr(error, "until", 0) - time.monotonic())
                self.send_header("Retry-After", str(max(1, remaining) if reason == "rate" else max(1, min(30, remaining))))
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if self.command == "GET":
                self.wfile.write(body)
            return
        with file:
            repo, template, _ = CLIENTS[key]
            etag = '"' + digest + '"'
            partial = self.headers.get("Range") if self.headers.get("If-Range", etag) == etag else None
            try:
                start, end = byte_range(partial, size) if partial else (0, size - 1)
            except ValueError:
                count(invalid=1)
                self.send_response(416)
                self.send_header("Content-Range", f"bytes */{size}")
                self.end_headers()
                return
            if self.command == "GET":
                count(**{"partial" if partial else "full": 1})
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
            self.send_header("X-OneVPN-Version", version)
            self.send_header("Accept-Ranges", "bytes")
            self.send_header("ETag", etag)
            self.send_header("Link", f'<https://github.com/{repo}/tree/v{version}>; rel="describedby"')
            self.end_headers()
            if self.command == "HEAD":
                return
            send_body(self.connection, file, start, length)

    do_HEAD = do_GET


def web_user(uid, runtime=Path("/run/onevpn-web")):
    """Match the peer with systemd's private RuntimeDirectory, including minimal images without nss-systemd."""
    import pwd
    try:
        entry = runtime.lstat()
        if (uid == 0 or uid != entry.st_uid or not stat.S_ISDIR(entry.st_mode)
                or stat.S_IMODE(entry.st_mode) != 0o700):
            return False
        try:
            return uid == pwd.getpwnam("onevpn-web").pw_uid
        except KeyError:
            # /run is root-owned. systemd creates this directory before starting Caddy
            # and removes it before releasing the dynamic UID. Do not follow symlinks.
            return True
    except OSError:
        return False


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
        _, uid, _ = struct.unpack("3i", conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
        return web_user(uid)

    def process_request(self, conn, address):
        if not self.slots.acquire(False):
            count(busy=1)
            try:
                # Do not close a Unix stream over unread headers. Caddy can
                # otherwise see ECONNRESET and replace our 503 with a 502.
                # Only the verified local peer can reach this bounded drain.
                end = time.monotonic() + .2
                head = bytearray()
                while b"\r\n\r\n" not in head and len(head) < 65536:
                    conn.settimeout(max(.001, end - time.monotonic()))
                    part = conn.recv(8192)
                    if not part or time.monotonic() >= end:
                        break
                    head.extend(part)
                conn.sendall(b"HTTP/1.0 503 Busy\r\nRetry-After: 5\r\nX-OneVPN-Reason: busy\r\n"
                             b"Cache-Control: no-store\r\nContent-Length: 0\r\n\r\n")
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
    PERSIST = True
    start_cache()
    BATCH = True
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
from pathlib import Path
import ssl
import subprocess
import sys
import time

import deployment

WARN_HOURS = 48
URGENT_HOURS = 24
DUE = 6 * 3600 + 30 * 60  # six hours + 15 min random delay + 15 min catch-up
SEVERE = 12 * 3600 + 30 * 60
CATCHUP = 15 * 60


def uptime():
    try:
        return float(Path("/proc/uptime").read_text().split()[0])
    except (OSError, ValueError, IndexError):
        return None


def timer_status(unit):
    try:
        text = subprocess.check_output(["systemctl", "show", unit, "-p",
                                        "UnitFileState,ActiveState,NextElapseUSecRealtime"],
                                       env={**os.environ, "LC_ALL": "C", "TZ": "UTC"}, text=True,
                                       stderr=subprocess.DEVNULL, timeout=5)
        info = dict(line.split("=", 1) for line in text.splitlines() if "=" in line)
        value = info["NextElapseUSecRealtime"]
        return dict(enabled=info["UnitFileState"] == "enabled", active=info["ActiveState"] == "active",
                    next=None if value in ("", "0", "n/a", "infinity") else value)
    except (OSError, ValueError, KeyError, subprocess.SubprocessError):
        return dict(enabled=None, active=None, next=None)


def start_time(data, cfg):
    try:
        value = json.loads((data / "renewal-start.json").read_text(encoding="utf-8"))
        if not isinstance(value, dict) or type(value.get("since")) is not int or value["since"] <= 0:
            raise ValueError("续期起点无效。")
        if value.get("host") == cfg["host"] and value.get("external") == bool(cfg.get("cert")):
            return value["since"]
    except FileNotFoundError:
        pass
    return None


def mark_start(data, cfg):
    """Anchor the first expected check without moving it on each install or device operation."""
    try:
        if start_time(data, cfg) is None:
            value = dict(since=int(time.time()), host=cfg["host"], external=bool(cfg.get("cert")))
            deployment.atomic(data / "renewal-start.json", json.dumps(value))
    except (OSError, ValueError):
        print("未能记录首次续期时间，请核对数据目录并执行 sudo onevpn renew。", file=sys.stderr)


def freshness(data, cfg, record):
    stamp = record.get("last") or start_time(data, cfg)
    if not stamp:
        return "unknown"
    now = time.time()
    if max(stamp, record.get("success", 0)) > now + 60:
        return "clock"
    if now - stamp <= DUE:
        return "fresh" if record else "first"
    up = uptime()
    if up is not None and 0 <= up <= CATCHUP and not record.get("failures"):
        return "catchup"
    return "severe" if now - stamp > SEVERE else "overdue"


def read(data, cfg):
    try:
        entry = json.loads((data / "renewal.json").read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {}
    if not isinstance(entry, dict) or entry.get("state") not in ("running", "failed", "ok") or not all(
            type(entry.get(k)) is int and 0 <= entry[k] <= 253402300799 for k in ("last", "success", "failures")):
        raise ValueError("续期记录格式错误。")
    if (not entry["last"] or entry["state"] == "ok" and (not entry["success"] or entry["failures"])
            or entry["state"] == "failed" and not entry["failures"]):
        raise ValueError("续期结果与时间或次数不一致。")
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
            return True
        except (OSError, ValueError, RuntimeError, KeyError):
            print("无法更新续期记录，请检查数据目录及磁盘空间。", file=sys.stderr)
            return False

    save("running")
    try:
        yield
    except BaseException:
        save("failed")
        raise
    else:
        if save("ok") is False:
            raise RuntimeError("续期操作已结束，但记录未保存。请核对磁盘空间并重新运行 sudo onevpn renew。")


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
    try:
        return time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(value))
    except (OSError, ValueError, OverflowError):
        return "时间无效"


def report(data, cfg, expires, unit, *, timer=None):
    """Print status and return any failure that 'check' should report after testing live traffic."""
    left = ssl.cert_time_to_seconds(expires) - time.time()
    hours = left / 3600
    remaining = f"剩余 {hours:.1f} 小时" if left > 0 else "已过期"
    print(f"HTTPS 证书到期  {expires}  ·  {remaining}")
    if timer is not None:
        enabled = {True: "已启用", False: "未启用", None: "无法确认"}
        print("定时器  " + enabled[timer["enabled"]] + "  ·  下次计划  " + (timer["next"] or "无法确认"))
    result = service_result(unit)
    labels = {"unknown": "无法确认", "unseen": "暂无本次启动记录", "running": "正在执行",
              "retrying": "失败，等待重试", "failed": "失败", "limited": "启动次数达到上限", "ok": "成功"}
    print("定时续期服务  " + labels[result])
    try:
        record = read(data, cfg)
        age = freshness(data, cfg, record)
    except (OSError, ValueError):
        return "无法读取续期记录，请检查数据目录并重新执行 sudo onevpn renew。"
    failures = record.get("failures", 0)
    state = record.get("state")
    print("检查时效  " + {"fresh": "正常", "first": "等待首次检查", "unknown": "缺少时间基准", "overdue": "已逾期",
          "severe": "严重逾期", "catchup": "开机补跑宽限期内", "clock": "系统时钟可能回拨"}[age])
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
    failed = failures or state == "failed" or result in ("retrying", "failed", "unknown", "limited") or interrupted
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
    if timer is not None and not (timer["enabled"] and timer["active"] and timer["next"]):
        return "续期定时器未启用、未运行或无法确认下次计划。请检查 systemctl status onevpn-renew.timer。"
    if age == "unknown":
        return "没有可核验的续期起点或近期记录，无法确认时效。请运行 sudo onevpn renew。"
    if age == "clock":
        return "续期记录晚于当前系统时钟，请核对时间同步，校时后执行 sudo onevpn renew。"
    if age == "severe":
        return "证书续期检查严重逾期，请核对定时器和系统时钟并执行 sudo onevpn renew。"
    if age == "overdue":
        print("检查已逾期，请查看 systemctl list-timers onevpn-renew.timer 并执行 sudo onevpn renew。")
    if hours <= WARN_HOURS:
        print("证书临近到期，请检查外部续签工具。" if external else "证书临近到期，请关注下次自动续期结果。")
    return ""
ONEVPN_RENEWAL_END
cat > "$src/removal.py" <<'ONEVPN_REMOVAL_END'
#!/usr/bin/python3 -I
# OneVPN managed file
"""Resumable uninstall. This file also becomes the final, stdlib-only CLI."""
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys

DATA = Path("/var/lib/onevpn")
APP = Path("/opt/onevpn")
CLI = Path("/usr/local/sbin/onevpn")
UNITS = Path("/etc/systemd/system")
JOURNAL = DATA / "removal.json"
STEPS = {"ufw": "UFW 规则", "hop": "HY2 转发", "stop": "服务与定时器",
         "settings": "系统参数", "cache": "安装包缓存", "units": "服务文件", "files": "程序与命令"}


def fingerprint(path):
    if path.parent.is_symlink() or path.is_symlink():
        raise ValueError(f"卸载拒绝重定向路径 {path}。")
    if not path.exists():
        return None
    if not path.is_file():
        raise ValueError(f"卸载目标不是普通文件 {path}。")
    h = hashlib.sha256()
    with path.open("rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return [h.hexdigest(), path.stat().st_mode & 0o7777]


def sync(path):
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def remove(path, stamp):
    before = fingerprint(path)
    if before is not None:
        if before != stamp:
            raise RuntimeError(f"卸载期间 {path} 被修改，已保留。请备份并核对后重试。")
        path.unlink()
        sync(path.parent)


def pending():
    if JOURNAL.is_symlink() or DATA.is_symlink():
        raise ValueError("卸载记录或数据目录被重定向。")
    if not JOURNAL.exists():
        return None
    log = json.loads(JOURNAL.read_text(encoding="utf-8"))
    if (not isinstance(log, dict) or log.get("schema") != 1 or log.get("step") not in STEPS
            or not re.fullmatch(r"set-[a-z0-9_]{8}", str(log.get("set", "")))):
        raise ValueError("卸载记录损坏，请核对备份。")
    return log


def remaining(log):
    steps = list(STEPS)
    todo = "、".join(STEPS[k] for k in steps[steps.index(log["step"]):])
    return f"未完成的卸载步骤为 {todo}。排除问题后执行 sudo onevpn uninstall 继续。"


def program(path):
    return ((path.parent == APP and (path.suffix == ".py" or path.name == "download-quota"))
            or (path.parent == APP / "bin" and re.fullmatch(r"(caddy|sing-box|lego)(\.sha256)?", path.name))
            or (path.parent == APP / "assets" and re.fullmatch(r"[0-9a-f]{64}\.(css|js|png|webp|svg|avif)", path.name)))


def finish(log):
    """No installed imports here. The CLI is removed only after every other object."""
    if log["step"] != "files" or APP.is_symlink() or DATA.is_symlink():
        raise RuntimeError("无法确认卸载收尾条件。")
    if fingerprint(CLI) not in (log["helper"], None):
        raise RuntimeError("命令入口已被替换，已停止收尾。")
    for name, stamp in log["programs"].items():
        path = Path(name)
        if not program(path):
            raise ValueError("卸载清单中存在未知路径。")
        remove(path, stamp)
    remove(CLI, log["helper"])
    JOURNAL.unlink()
    sync(DATA)
    print(f"服务和命令已移除，密钥和证书保留在 {DATA}。请核对云安全组和手工放行的端口。")


def standalone():
    import fcntl
    if (Path(__file__) != CLI or sys.argv[1:] != ["uninstall"] or os.geteuid() != 0
            or DATA.is_symlink() or (DATA / "lock").is_symlink()):
        raise RuntimeError("卸载尚未完成，请执行 sudo onevpn uninstall。")
    with (DATA / "lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        log = pending()
        if log:
            finish(log)


def inspect_units(names):
    from services import resource_limits
    for name in names:
        probe = subprocess.run(["systemctl", "show", name, "-p",
                                "LoadState,ActiveState,FragmentPath,DropInPaths,NeedDaemonReload"],
                               text=True, timeout=8, capture_output=True)
        info = dict(line.split("=", 1) for line in probe.stdout.splitlines() if "=" in line)
        path = UNITS / name
        overrides = set(info.get("DropInPaths", "").split())
        # A unit that has never been loaded can still have local overrides.
        local = {str(file) for file in (UNITS / (name + ".d")).glob("*.conf")}
        for item in sorted(overrides | local):
            if not name.endswith(".service") or not resource_limits(item):
                raise RuntimeError(f"{name} 存在无法确认的附加定义 {item}，请核对 systemctl cat {name}。")
            print("保留服务资源限制", item)
        if info.get("NeedDaemonReload") == "yes" or path.is_file() and not local <= overrides:
            raise RuntimeError(f"{name} 有待加载的配置，请先核对并运行 sudo systemctl daemon-reload。")
        if (not path.exists() and info.get("LoadState") == "not-found"
                and info.get("ActiveState") == "inactive"):
            continue
        if (probe.returncode or info.get("LoadState") != "loaded" or path.is_symlink()
                or info.get("FragmentPath") != str(path) or info.get("NeedDaemonReload") != "no"):
            raise RuntimeError(f"无法确认 {name} 归属或服务有自定义配置，请核对 systemctl cat 和 daemon-reload。")


def check_cache():
    import downloads
    downloads.limit()
    root = downloads.directory()
    if root.exists():
        with downloads.lease(root, exclusive=True):
            owned = {row["path"] for row in downloads.inventory(root)["files"]}
            if downloads.index(root):
                owned.add(root / downloads.INDEX)
            if downloads.read_totals(root / downloads.STATS):
                owned.add(root / downloads.STATS)
            if any(p not in owned for p in root.iterdir()):
                print("下载缓存有未确认归属的文件，将保留这些文件。")


def check_settings():
    import bbr
    import performance
    state = performance.record()
    if state:
        for key in performance.rollback_keys(state):
            if performance.limits()[key] is None:
                raise RuntimeError("无法核对 UDP 参数，请先运行 sudo onevpn performance restore --plan。")
    for path, body in ((bbr.MODULE, bbr.MODULE_TEXT), (bbr.SYSCTL, bbr.SYSCTL_TEXT)):
        if path.is_symlink() or path.exists() and not bbr._owned(path, body):
            print("保留自行修改的系统文件", path)
    if bbr._owned(bbr.SYSCTL, bbr.SYSCTL_TEXT) and bbr.current() == "未知":
        raise RuntimeError("无法读取 TCP 拥塞控制，暂缓卸载。")


def preflight(names):
    import deployment
    import downloads
    import exposure
    import services as svc
    current = deployment.current()
    if not current:
        raise ValueError("未找到受管安装。")
    manifest = DATA / "managed.json"
    if manifest.is_symlink() or not manifest.is_file():
        raise ValueError("缺少安装清单，无法确认文件归属。")
    known = json.loads(manifest.read_text(encoding="utf-8"))
    digests = known.get("_programs", {})
    if not digests or not all(str(APP / name) in digests for name in names):
        raise ValueError("安装清单缺少程序摘要，请先核对或完成升级。")
    programs = {}
    for name, expected in digests.items():
        path = Path(name)
        if not program(path) or fingerprint(path) not in (None, expected):
            raise RuntimeError(f"程序文件已定制或路径异常，请备份并核对 {path}。")
        programs[name] = expected
    units = {}
    for name in svc.service_files():
        path = UNITS / name
        if path.exists():
            if str(path) not in known or path.read_text(encoding="utf-8") != known[str(path)]:
                raise RuntimeError(f"服务文件 {name} 已改变。")
            units[name] = fingerprint(path)
    if (not CLI.exists() or CLI.read_text(encoding="utf-8") != known.get(str(CLI))
            or not os.access(CLI, os.X_OK)):
        raise RuntimeError("卸载命令入口不完整。")
    inspect_units(svc.service_files())
    check_settings()
    check_cache()
    if downloads.QUOTA.exists():
        programs[str(downloads.QUOTA)] = fingerprint(downloads.QUOTA)
    recorded = exposure.load(svc.LIVE)
    actual = exposure.current_network(svc.LIVE, {})
    review = {}
    for key, tag in recorded.get("ufw", {}).items():
        if not re.fullmatch(r"\d{1,5}/(tcp|udp)", key) or not re.fullmatch(r"OneVPN-[a-f0-9]{16}", tag):
            raise ValueError("防火墙记录受损，请先核对。")
        if key == "22/tcp":
            actual.get("ufw", {}).pop(key, None)
        if key not in actual.get("ufw", {}):
            review[key] = tag
            print("跳过缺失、已变更或受保护的 UFW 规则", key)
    if recorded.get("hop"):
        exposure.nft_body(recorded["hop"])
    exposure.redirect(recorded.get("hop"), None, preview=True)
    refs = {name: fingerprint(DATA / current / name) for name in ("hop.json", "ufw.json")}
    return dict(schema=1, step="ufw", programs=programs, units=units, refs=refs, set=current,
                cli=fingerprint(CLI), helper=[fingerprint(Path(__file__))[0], 0o755],
                rules=actual.get("ufw", {}), review=review, hop=recorded.get("hop"))


def stop(units):
    import kernel
    import services as svc
    enabled = (svc.TIMER, kernel.TIMER, svc.CORE, svc.WEB)
    for name in enabled:
        if name in units:
            svc.ctl("disable", name)
    for name in (svc.TIMER, kernel.TIMER, svc.RENEW, "onevpn-boot-check.service", svc.CORE, svc.WEB,
                 "onevpn-hop.service", svc.DOWNLOAD_SOCKET, svc.DOWNLOAD_SERVICE):
        if name in units:
            svc.ctl("stop", name)
    for name in units:
        if svc.active(name):
            raise RuntimeError(f"{name} 仍在运行。")


def save_review(entries):
    """Retain evidence of unresolved rules. Never use it to authorize a deletion."""
    if not entries:
        return
    import deployment
    path = DATA / "ufw-review.json"
    if path.is_symlink():
        raise RuntimeError("UFW 待核对清单被重定向。")
    prior = json.loads(path.read_text()) if path.exists() else {}
    if not isinstance(prior, dict):
        raise ValueError("UFW 待核对清单格式不符。")
    for key, tag in entries.items():
        if not re.fullmatch(r"[0-9]{1,5}/(tcp|udp)", key) or not re.fullmatch(r"OneVPN-[0-9a-f]{16}", tag):
            raise ValueError("待核对的 UFW 规则记录无效。")
        prior[tag] = key
    deployment.atomic(path, json.dumps(prior, sort_keys=True))
    print("请自行核对保留的 UFW 记录", "、".join(sorted(entries)), path)


def step(log):
    import bbr
    import deployment
    import downloads
    import exposure
    import performance
    import services as svc
    stage = log["step"]
    if deployment.current() != log["set"]:
        raise RuntimeError("卸载期间当前配置发生变化。")
    if stage in ("ufw", "hop", "stop"):
        inspect_units(svc.service_files())
        for name, stamp in log["units"].items():
            if fingerprint(UNITS / name) != stamp:
                raise RuntimeError(f"卸载期间服务定义 {name} 发生变化。")
    if stage == "ufw":
        unresolved = dict(log.get("review", {}))
        if log["rules"]:
            before = exposure.ufw_state()
            unresolved.update((key, tag) for key, tag in log["rules"].items()
                              if not exposure.owned(before, key, tag) and exposure.matches(before, key))
        save_review(unresolved)
        exposure.allow_diff(log["rules"], {})
        if log["rules"]:
            lines = exposure.ufw_state()
            if any(exposure.owned(lines, key, tag) for key, tag in log["rules"].items()):
                raise RuntimeError("仍有受管 UFW 放行规则。")
            save_review({key: tag for key, tag in log["rules"].items()
                         if any(tag in line for line in lines)})
    elif stage == "hop":
        exposure.redirect(log["hop"], None)
        if log["hop"] and exposure.nft_present():
            raise RuntimeError("无法确认 HY2 跳跃规则已移除。")
    elif stage == "stop":
        stop(log["units"])
    elif stage == "settings":
        state = performance.record()
        if state:
            performance.revert(state)
        bbr.uninstall(strict=True)
    elif stage == "cache":
        root = downloads.directory()
        if root.exists():
            with downloads.lease(root, exclusive=True):
                downloads.trim(root, 0)
                if downloads.index(root):
                    (root / downloads.INDEX).unlink()
                if downloads.read_totals(root / downloads.STATS):
                    (root / downloads.STATS).unlink()
    elif stage == "units":
        for name, stamp in log["refs"].items():
            if name not in ("hop.json", "ufw.json"):
                raise ValueError("无法识别规则记录。")
            remove(DATA / log["set"] / name, stamp)
        for name, stamp in log["units"].items():
            if name not in svc.service_files():
                raise ValueError("无法识别服务记录。")
            remove(UNITS / name, stamp)
        svc.ctl("daemon-reload")
    elif stage == "files":
        if fingerprint(CLI) == log["cli"]:
            if fingerprint(Path(__file__))[0] != log["helper"][0]:
                raise RuntimeError("卸载程序已被替换。")
            deployment.atomic(CLI, Path(__file__).read_text(encoding="utf-8"), 0o755)
        finish(log)


def run(names, verify):
    import deployment
    import kernel
    kernel.check_uninstall()
    log = pending()
    if not log:
        verify()
        log = preflight(names)
        deployment.atomic(JOURNAL, json.dumps(log), exclusive=True)
    try:
        sequence = list(STEPS)
        for current in sequence[sequence.index(log["step"]):]:
            print("卸载正在处理", STEPS[current], flush=True)
            step(log)
            if current == "files":
                return
            log = dict(log, step=sequence[sequence.index(current)+1])
            deployment.atomic(JOURNAL, json.dumps(log))
    except BaseException:
        print(remaining(pending() or log), file=sys.stderr)
        raise


if __name__ == "__main__":
    try:
        standalone()
    except (OSError, RuntimeError, ValueError, KeyError, TypeError) as exc:
        sys.exit(f"保留卸载入口，请排查后执行 sudo onevpn uninstall。{exc}")
ONEVPN_REMOVAL_END
cat > "$src/doctor.py" <<'ONEVPN_DOCTOR_END'
"""Read-only local diagnostics. No raw child output, config data, exceptions or identifiers."""
import contextlib
import io
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import signal
import socket
import ssl
import stat
import subprocess
import sys
import time
from urllib.parse import urlsplit

import deployment
import downloads
import exposure
import performance
import portal
import profiles
import release
import renewal
import services as svc

SCHEMA = 1
LOCAL_SECONDS, NETWORK_SECONDS, CLIENT_SECONDS = 60, 18, 2
HEADER_LIMIT = 8192
ORDER = ("fail", "warn", "unknown", "pass", "na")
LABEL = {"pass": "通过", "warn": "警告", "fail": "失败", "unknown": "无法确认", "na": "不适用"}
CLIENT_FIELDS = ("transport", "subscription", "request", "selection")
CLIENT_NAMES = ("oneclash-windows", "oneclash-android", "shadowrocket", "other")
CLIENT_METADATA = {"measured_at", "client_version", "core_version", "run_id"}
CLIENT_MAX_AGE = 24 * 3600
ADVISORY = ("cloud", "client", "inbound")
FIX = "请先运行 sudo onevpn check，核对后再决定是否修复。"


class Deadline(BaseException):
    """Library handlers catching OSError/Exception must not consume our total deadline."""


@contextlib.contextmanager
def bounded(seconds):
    if not hasattr(signal, "setitimer"):
        yield
        return

    def expire(*unused):
        raise Deadline()
    old = signal.signal(signal.SIGALRM, expire)
    alarm = signal.setitimer(signal.ITIMER_REAL, seconds)
    try:
        yield
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, old)
        if alarm[0]:
            signal.setitimer(signal.ITIMER_REAL, *alarm)


class Report:
    def __init__(self):
        self.rows = []
        self.policy = None
        self.changed_at = None

    def add(self, layer, subject, name, status, evidence, impact="", step=""):
        if status not in ORDER:
            raise ValueError()
        self.rows.append(dict(layer=layer, object=subject, name=name, status=status, evidence=evidence,
                              impact=impact or ("本项正常" if status == "pass" else "本次未覆盖"),
                              next=step or ("无需处理" if status in ("pass", "na") else FIX)))

    def test(self, layer, subject, name, probe, impact, step=FIX):
        try:
            status, text = probe()
        except (PermissionError, subprocess.TimeoutExpired, TimeoutError, NotImplementedError):
            status, text = "unknown", "权限不足或检查超时"
        except Exception:
            status, text = "fail", "校验失败，已省略原始错误"
        self.add(layer, subject, name, status, text, *(() if status in ("pass", "na") else (impact, step)))
        return status

    def section(self, layer, name, seconds, action):
        # Also suppress output from old check helpers that normally print directly.
        try:
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()), bounded(seconds):
                action()
        except Deadline:
            self.add(layer, name, "检查时限", "unknown", f"超过 {seconds} 秒", "本层未完成", "核对系统负载后重试。")
        except Exception:
            self.add(layer, name, "检查未完成", "unknown", "无法取得完整证据", "本层结论不完整", FIX)

    def result(self, version):
        rows = sorted(self.rows, key=lambda r: ORDER.index(r["status"]))
        counted = {r["status"] for r in rows if r["object"] not in ADVISORY or r["status"] != "unknown"}
        code = 1 if "fail" in counted else 3 if "unknown" in counted else 2 if "warn" in counted else 0
        core = next((r["status"] for r in rows if r["object"] == "core"), None)
        summary = {"pass": "核心进程与目标配置一致", "fail": "核心停止或运行内容不一致"}.get(core, "核心状态尚未确认")
        inbound = next((r["status"] for r in rows if r["object"] == "inbound"), None)
        summary += "，" + {"pass": "客户端报告公网连接成功", "fail": "客户端报告公网连接失败"}.get(
            inbound, "公网可达性尚未验证")
        return dict(schema=SCHEMA, version=version, exit_code=code, summary=summary, checks=rows)


def programs(app):
    managed = json.loads((svc.DATA / "managed.json").read_bytes())
    entries = managed["_programs"]
    files = [svc.APP / name for name in app.MODULES]
    files.extend(svc.BIN / (name + ext) for name in release.PACKAGES for ext in ("", ".sha256"))
    files.extend(portal.ROOT / name for name in portal.ASSETS)
    for path in files:
        if path.parent.is_symlink() or not path.is_file() or deployment.fingerprint(path) != entries[str(path)]:
            return "fail", "安装清单、文件内容或权限不一致"
    for path in (svc.CLI, *(svc.UNITS / name for name in svc.service_files())):
        if path.is_symlink() or path.read_text(encoding="utf-8") != managed[str(path)]:
            return "fail", "命令入口或服务定义已变化"
    return "pass", "模块、程序、静态资源、命令和服务文件与安装清单一致"


def candidate(app, cfg, cred):
    pem = app.live_pem()
    files = profiles.render(cfg, cred, pem["certificate"], pem["key"])
    if not app.matches_render(files):
        return "fail", "由当前策略和凭据重新生成的候选内容与磁盘不一致"
    return "pass", "主配置、设备配置和订阅与本版渲染一致"


def runtime(unit):
    outcome, reason = svc.runtime_state(unit)
    return {"ok": "pass", "unknown": "unknown", "stopped": "fail", "stale": "fail"}[outcome], svc.RUNTIME_ISSUES[reason]


def listeners(cfg):
    instances = {unit: svc.service_sockets(unit) for unit in (svc.WEB, svc.CORE)}
    table = svc.proc_ports()
    matched = [bool(table.get(pair, set()) & instances[svc.WEB if label == "web" else svc.CORE])
               for pair, label in svc.ports_for(cfg).items() if label != "acme"]
    if not all(instances.values()):
        return "unknown", "无法取得所有服务的套接字归属"
    return ("pass" if all(matched) else "fail"), f"已核实归属 {sum(matched)}/{len(matched)} 个主监听"


def udp(cfg):
    rows = performance.udp_observations(cfg)
    if not rows:
        return "na", "未配置 UDP 主监听"
    known = [row for row in rows if row["owner"] == "owned" and row["drops"] is not None]
    total = sum(row["drops"] for row in known)
    foreign = sum(row["owner"] == "foreign" for row in rows)
    unknown = len(rows) - len(known) - foreign
    clear = sum(row["drops"] == 0 for row in known)
    status = "warn" if total or foreign else "unknown" if unknown else "pass"
    evidence = (f"已核实 {len(known)}/{len(rows)} 个受管套接字，累计丢弃 {total}，其中 {clear} 个零丢弃。"
                f"其他进程 {foreign} 个，归属或计数未知 {unknown} 个。仅为当前套接字累计值，未测增量")
    return status, evidence


def schedule():
    timer = renewal.timer_status(svc.TIMER)
    if timer["enabled"] is None:
        return "unknown", "无法读取 systemd 定时器"
    if not timer["enabled"] or not timer["active"] or not timer["next"]:
        return "fail", "未启用、未运行或缺少下次触发计划"
    return "pass", "已启用、运行中且有下次触发计划"


def history(app, cfg):
    expires = app.expiry(app.live_pem()["certificate"])
    # Use exactly the 'check' verdict, including rate limiting, clock and pending retries.
    issue = renewal.report(svc.DATA, cfg, expires, svc.RENEW)
    record = renewal.read(svc.DATA, cfg)
    fresh = renewal.freshness(svc.DATA, cfg, record)
    seconds = ssl.cert_time_to_seconds(expires) - time.time()
    state = {"first": "待首次检查", "fresh": "未逾期", "overdue": "已逾期", "severe": "严重逾期",
             "clock": "时钟异常", "catchup": "开机补跑期", "unknown": "无法确认时效"}[fresh]
    details = f"{state}，连续失败 {record.get('failures', 0)} 次，证书剩余 {seconds/3600:.1f} 小时"
    if fresh == "unknown" and seconds > 0 and issue.startswith("没有可核验"):
        return "unknown", details
    return ("fail" if issue else "warn" if fresh == "overdue" or seconds <= renewal.WARN_HOURS * 3600 else "pass"), details


def challenge(cfg):
    if cfg.get("cert"):
        return "na", "自备证书无需本机 ACME 验证"
    port = 443 if cfg.get("challenge") == "tls" else 80
    if ("tcp", port) in svc.proc_ports():
        return "warn", f"验证端口 TCP {port} 当前被占用，可能正在验证"
    return "pass", f"未发现 TCP {port} 监听，未测试公网入站"


def network_rules(attr):
    rules = exposure.load(svc.LIVE)
    if not rules.get(attr):
        return "na", "未托管此类规则"
    issues = exposure.drift({attr: rules[attr]}, readonly=True)
    if not issues:
        return "pass", "受管规则与实际状态相符"
    if "unknown" in issues.values():
        return "unknown", "防火墙未运行、工具不可用或无权读取"
    if unloaded := [v.split("-", 1)[-1] for v in issues.values() if v.startswith("unloaded")]:
        return "fail", "UFW 持久配置仍在，运行规则缺失，涉及 " + "、".join(sorted(set(unloaded)))
    return "fail", "受管规则缺失、冲突或被修改"


def volume(directory):
    # A socket-activated cache need not exist yet. Only ENOENT permits
    # climbing to a parent. Never turn EACCES into an optimistic result.
    while True:
        try:
            info = directory.lstat()
        except FileNotFoundError:
            if directory == directory.parent:
                raise
            directory = directory.parent
            continue
        if not stat.S_ISDIR(info.st_mode):
            raise ValueError("磁盘检查路径不是普通目录")
        return info.st_dev, shutil.disk_usage(directory).free


def cache():
    root = downloads.directory()
    data_dev, data_free = volume(svc.DATA)
    cache_dev, cache_free = volume(root)
    state, limit = downloads.inventory(root, external=True), downloads.limit()
    reserved = state["reserved"]
    quota = limit - state["used"]
    free = cache_free - reserved - downloads.RESERVE
    capacity = max(0, min(quota - downloads.HEADER, free - downloads.HEADER, downloads.MAX_SIZE))
    space = (f"数据与缓存同卷，可用 {cache_free >> 20} MiB" if data_dev == cache_dev else
             f"数据卷可用 {data_free >> 20} MiB，缓存卷可用 {cache_free >> 20} MiB")
    status = "warn" if data_free < downloads.RESERVE or quota < 0 or free <= downloads.HEADER else "pass"
    detail = (f"{space}。缓存已计入 {state['used']} 字节，配额 {limit} 字节。"
              f"待写入 {reserved} 字节，磁盘预留 {downloads.RESERVE >> 20} MiB。"
              f"不淘汰旧包时，按当前快照单包至多 {capacity >> 20} MiB，实际以下载时校验为准")
    return status, detail


def local(report, app):
    if not sys.platform.startswith("linux") or not hasattr(os, "geteuid") or os.geteuid():
        report.add(1, "access", "检查权限", "unknown", "需要 Linux 主机的进程和私有文件读取权限",
                   "无法核实安装状态", "请在服务器上运行 sudo onevpn doctor。")
        return
    if deployment.JOURNAL.exists() or (svc.DATA / "removal.json").exists():
        report.add(1, "transaction", "未完成操作", "fail", "检测到部署或卸载进度，本次未尝试恢复",
                   "配置可能处于切换中", "请核对 sudo onevpn status 和恢复服务日志，按提示恢复或重试卸载。")
        return
    if not deployment.current():
        report.add(1, "state", "安装状态", "fail", "没有当前配置", "本机尚未完成安装", "请先预览安装计划。")
        return
    with (svc.DATA / "lock").open("rb") as lock:
        import fcntl
        try:
            fcntl.flock(lock, fcntl.LOCK_SH | fcntl.LOCK_NB)
        except BlockingIOError:
            report.add(1, "transaction", "并发操作", "unknown", "另一个事务正在执行", "尚无稳定快照", "请稍后重试。")
            return
        if deployment.JOURNAL.exists() or (svc.DATA / "removal.json").exists():
            raise RuntimeError()
        cfg, cred = app.read_state()
        report.changed_at = int(svc.LIVE.lstat().st_mtime)
        report.policy = (cfg.get("egress", "dual"), profiles.check_url(cfg) if profiles.selection(cfg)[1] else None)
        checks(report, app, cfg, cred)


def checks(report, app, cfg, cred):
    test = report.test
    files = test(1, "programs", "安装清单", lambda: programs(app), "可能运行了不同版本", "请备份并核对安装来源和定制文件。")
    rendered = test(1, "candidate", "候选与当前配置", lambda: candidate(app, cfg, cred), "下发内容可能不一致",
                    "请核对磁盘文件和版本，使用安装器 --plan 预览。")
    trusted = files == rendered == "pass"
    def validate():
        svc.validate(svc.LIVE, readonly=True)
        return "pass", "sing-box 和 Caddy 均接受当前配置"
    if trusted:
        test(1, "validate", "配置解析", validate, "服务可能无法重启")
    else:
        report.add(1, "validate", "配置解析", "unknown", "文件或候选内容未确认，未调用校验程序")
    steps = ("服务可能停止或仍使用旧身份", "请核对服务定义和版本，修复后执行 sudo onevpn restart。")
    test(2, "core", "代理核心", lambda: runtime(svc.CORE), *steps)
    web = test(2, "web", "订阅服务", lambda: runtime(svc.WEB), *steps)
    test(2, "listeners", "监听归属", lambda: listeners(cfg), "部分节点可能不可用")
    def https():
        svc.https_health(cfg, cred["token"], svc.web_evidence(cfg))
        return "pass", "已核验本机 TLS、订阅正文、无效令牌和静态资源"
    def devices():
        if not cred.get("devices"):
            return "na", "没有独立设备"
        app.verify_devices(cfg, cred)
        return "pass", "独立设备的 HTTPS 订阅与各自凭据相符"
    if trusted and web == "pass":
        if test(2, "https", "本机 HTTPS", https, "客户端可能无法安全刷新订阅") == "pass":
            test(2, "devices", "独立设备", devices, "独立设备可能收到错误配置")
        else:
            report.add(2, "devices", "独立设备", "unknown", "HTTPS 核验未通过，未发送设备请求")
    else:
        report.add(2, "https", "本机 HTTPS", "unknown", "文件或服务未确认，未发送本机私密请求")
        report.add(2, "devices", "独立设备", "unknown", "未发送设备请求")
    test(2, "timer", "续期计划", schedule, "自动续期可能停止", "请核对 systemctl status onevpn-renew.timer。")
    test(2, "renewal", "证书与续期历史", lambda: history(app, cfg), "证书可能不能按期更换",
         "请运行 sudo onevpn status 查看记录，核对验证端口或外部签发工具后再续期。")
    if "ovpn" in cfg["nodes"]:
        test(2, "openvpn", "OpenVPN 独立证书", lambda: app.ovpn_status(cred["ovpn"]),
             "原生客户端可能无法建立新连接", "核对最近轮换时间，重新导入 client.ovpn。")
    test(2, "challenge", "验证端口", lambda: challenge(cfg), "下次签发可能失败", "请核对占用者和续期进程。")
    test(2, "ufw", "UFW", lambda: network_rules("ufw"), "主机入站规则可能不符",
         "请核对 ufw show added，缺失时先预览 sudo onevpn install --plan --ufw。")
    test(2, "hop", "HY2 跳跃", lambda: network_rules("hop"), "跳跃端口可能不可用",
         "请核对 nft list table inet onevpn_hy2，不要删除外部同名表。")
    def listener():
        if not svc.active(svc.DOWNLOAD_SOCKET) or not Path("/run/onevpn-download.sock").is_socket():
            return "fail", "下载套接字不可用"
        return "pass", "本机下载套接字已就绪，未触发下载"
    test(2, "download", "下载套接字", listener, "网页安装包下载可能失败", "请检查 systemctl status onevpn-download.socket。")
    test(2, "disk", "磁盘与缓存", cache, "可能无法更新安装包", "请检查 sudo onevpn cache status 和磁盘余量。")
    test(2, "udp", "UDP 统计", lambda: udp(cfg), "无法排除接收队列丢包", "请用 sudo onevpn diagnose 对比增量。")


def resolve(host):
    families = {}
    try:
        for family, _, _, _, addr in socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM):
            ip = ipaddress.ip_address(addr[0])
            if family in (socket.AF_INET, socket.AF_INET6) and ip.is_global and not ip.is_multicast:
                families.setdefault(family, addr)
    except OSError:
        pass
    return families


def direct(family, addr, target):
    # Exactly one connection to a fixed destination. Never follow a redirect
    # or use proxy environment variables. Read only a bounded response header.
    with socket.socket(family, socket.SOCK_STREAM) as raw:
        raw.settimeout(2.5)
        raw.connect(addr)
        host = target.hostname
        with ssl.create_default_context().wrap_socket(raw, server_hostname=host) as tls:
            tls.sendall(f"HEAD {target.path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode("ascii"))
            headers = bytearray()
            while len(headers) < HEADER_LIMIT:
                block = tls.recv(min(1024, HEADER_LIMIT - len(headers)))
                if not block:
                    break
                headers.extend(block)
                if b"\r\n\r\n" in headers:
                    return headers.partition(b"\r\n")[0].split()[1:2] == [b"204"]
    return False


def network(report):
    results = {socket.AF_INET: [], socket.AF_INET6: []}
    labels = {socket.AF_INET: "IPv4", socket.AF_INET6: "IPv6"}
    policy = report.policy
    selected = None
    found = 0
    for label, url, _, _ in performance.SPEED_TARGETS[:2]:
        target = urlsplit(url)
        endpoints = resolve(target.hostname)
        found += int(bool(endpoints))
        hits = 0
        paths = {}
        for family, values in results.items():
            ok, evidence = None, "DNS 无可用公网记录"
            if family in endpoints:
                try:
                    ok = direct(family, endpoints[family], target)
                    evidence = "HTTPS 204" if ok else "HTTP 响应不符"
                except OSError as error:
                    ok = False
                    evidence = "TLS 失败" if isinstance(error, ssl.SSLError) else "连接失败"
            values.append(ok)
            paths[family] = (ok, labels[family] + " " + evidence)
            hits += int(bool(ok))
        if policy and policy[1] == url:
            selected = label, paths
        report.add(3, "probe." + label.lower(), label + " 检测目标",
                   "pass" if hits else "fail" if endpoints else "unknown",
                   "VPS 直出，" + "，".join(row[1] for row in paths.values()),
                   "该目标可达" if hits else "选线探测可能超时",
                   "无需处理" if hits else "请先检查 DNS、出口和 TLS，必要时切换检测目标。")
    report.add(3, "dns", "系统 DNS", ("fail", "warn", "pass")[found],
               f"两个探测域名中 {found} 个返回公网地址", "解析正常" if found == 2 else "可能影响域名访问",
               "无需处理" if found == 2 else "请核对系统 DNS 和上游解析器。")
    for family, name in ((socket.AF_INET, "IPv4"), (socket.AF_INET6, "IPv6")):
        values = results[family]
        count = sum(v is not None for v in values)
        passed = sum(bool(v) for v in values)
        status = "na" if not count else "pass" if count == passed else "warn"
        report.add(3, "direct." + name.lower(), name + " 直出", status,
                   f"收到 {passed}/{count} 个预期响应" if count else "没有此地址族的解析结果",
                   "只代表 VPS 直出", "请对照实际代理结果和出口设置。" if status != "pass" else "无需处理。")
    if not policy:
        return
    if not policy[1]:
        report.add(3, "egress.probe", "当前出口与选线目标", "na", "本次订阅没有自动检测组")
        return
    if not selected or policy[0] not in profiles.EGRESS:
        report.add(3, "egress.probe", "当前出口与选线目标", "unknown", "无法确认当前出口或目标")
        return
    label, paths = selected
    allowed = [row for family, row in paths.items() if policy[0] in ("dual", labels[family].lower())]
    hit = any(row[0] for row in allowed)
    status = "pass" if hit else "fail" if any(row[0] is False for row in allowed) else "unknown"
    detail = f"{label} · " + "，".join(row[1] for row in allowed) + "。仅测允许地址族的 VPS 直出，未验证实际代理"
    report.add(3, "egress.probe", "当前出口与选线目标", status, detail,
               "选线目标在允许的地址族可达" if hit else "自动组的目标可能不可用",
               "请在客户端实测节点。" if hit else "请核对出口策略、DNS 和选线目标，再用客户端复测。")


def read_client(path):
    def unique(items):
        data = dict(items)
        if len(data) != len(items):
            raise ValueError()
        return data
    if path.is_symlink() or not path.is_file():
        raise ValueError()
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    with os.fdopen(os.open(path, flags), "rb") as source:
        info = os.fstat(source.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > 4096:
            raise ValueError()
        raw = source.read(4097)
    if len(raw) > 4096:
        raise ValueError()
    data = json.loads(raw.decode("utf-8"), object_pairs_hook=unique)
    required = {"schema", "client", "scope", *CLIENT_FIELDS}
    if (not isinstance(data, dict) or not required <= set(data) <= required | CLIENT_METADATA
            or type(data["schema"]) is not int or data["schema"] != SCHEMA or data["client"] not in CLIENT_NAMES
            or data["scope"] not in ("lab", "public") or any(data[k] not in ORDER for k in CLIENT_FIELDS)):
        raise ValueError()
    for field in ("client_version", "core_version"):
        if field in data and (not isinstance(data[field], str)
                              or not re.fullmatch(r"\d{1,5}\.\d{1,5}(?:\.\d{1,5})?", data[field], re.ASCII)):
            raise ValueError()
    if "measured_at" in data and (type(data["measured_at"]) is not int or not 0 < data["measured_at"] <= 253402300799):
        raise ValueError()
    if "run_id" in data and (not isinstance(data["run_id"], str) or not re.fullmatch("[0-9a-f]{16}", data["run_id"])):
        raise ValueError()
    return data


def evidence_age(data, changed_at):
    stamp = data.get("measured_at")
    if stamp is None:
        return False, "时效未知"
    age = int(time.time()) - stamp
    if age < 0:
        return False, "时间晚于服务器，请校时"
    if changed_at and stamp < changed_at:
        return False, "早于当前配置切换"
    if age > CLIENT_MAX_AGE:
        return False, "距今超过 24 小时"
    return True, f"距今 {age // 60} 分钟"


def client(report, path):
    inbound = "unknown"
    if path is None:
        report.add(4, "client", "客户端证据", "unknown", "未提供客户端结果", "无法判断设备侧连接",
                   "如需对照，请用 --client 指定匿名结果文件。")
    else:
        try:
            data = read_client(path)
        except Exception:
            report.add(4, "client.format", "客户端证据", "fail", "无法读取或不符合匿名格式",
                       "未采用客户端结论", "只提供约定字段，文件不超过 4096 字节。")
        else:
            public = data["scope"] == "public"
            fresh, age = evidence_age(data, report.changed_at)
            if public and fresh and data["transport"] in ("pass", "fail"):
                inbound = data["transport"]
            prefix = "客户端自报" if public else "隔离联调"
            meta = [age]
            if "measured_at" in data:
                meta.append(renewal.timestamp(data["measured_at"]))
            for k, name in (("client_version", "客户端"), ("core_version", "内核"), ("run_id", "测试标识")):
                if k in data:
                    meta.append(name + " " + data[k])
            report.add(4, "client.scope", "报告来源与时间", "na", " · ".join((prefix, *meta)),
                       "一次自报结果，未核实设备与服务器的关联", "请用相同测试标识核对本轮记录。"
                       if "run_id" in data else "请对照测试时间，必要时重新测量。")
            for field, name in zip(CLIENT_FIELDS, ("连接到服务器", "订阅导入", "实际代理请求", "自动选线")):
                status = data[field]
                report.add(4, "client." + field, name, status, f"{prefix} · {data['client']} · {LABEL[status]}",
                           "仅代表这次客户端测试", "请在该设备上复测。" if status in ("warn", "fail", "unknown") else "无需处理")
    report.add(4, "inbound", "公网入站", inbound,
               "仅依据近期客户端自报，未独立确认本次连接" if inbound != "unknown" else "没有时效可确认的公网客户端结果",
               "本机检查不能证明公网入站", "请在目标网络上从客户端验证。")


def diagnose(args, app):
    report = Report()
    report.section(1, "local", LOCAL_SECONDS, lambda: local(report, app))
    report.add(2, "cloud", "云安全组", "unknown", "未读取云平台配置", "无法核实公网放行规则",
               "请在云控制台对照 sudo onevpn ports。")
    if args.network:
        report.section(3, "network", NETWORK_SECONDS, lambda: network(report))
        if report.policy is None:
            report.add(3, "egress.probe", "当前出口与选线目标", "unknown", "没有可核实的配置快照，未判断代理路径")
    else:
        report.add(3, "network", "直出与 DNS", "na", "未请求联网检查",
                   "未验证外部探测目标", "如需测试请加 --network。")
    report.section(4, "client.input", CLIENT_SECONDS, lambda: client(report, args.client))
    return report.result(app.VERSION)


def run(args, app):
    if sys.platform.startswith("linux"):
        os.environ["PATH"] = "/usr/sbin:/usr/bin:/sbin:/bin"
    data = diagnose(args, app)
    if args.json:
        print(json.dumps(data, ensure_ascii=False, separators=(",", ":")))
    else:
        print(data["summary"])
        for row in data["checks"]:
            print(f"L{row['layer']}  {LABEL[row['status']]}  {row['name']}  ·  {row['evidence']}")
            if row["status"] in ("fail", "warn", "unknown"):
                print(f"    {row['impact']}。{row['next']}")
    return data["exit_code"]
ONEVPN_DOCTOR_END
cat > "$src/onevpn.py" <<'ONEVPN_ONEVPN_END'
#!/usr/bin/env python3
"""OneVPN command-line entry point, run via install.sh or the installed onevpn wrapper."""
import argparse
import contextlib
import copy
from dataclasses import dataclass
import errno
import hashlib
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
import time
import ssl

import bbr
import certs
import deployment
import downloads
import exposure
import kernel
import performance
import portal
import profiles as p
import release
import removal
import renewal
import services as svc
from services import APP, BIN, DATA, LIVE, CLI, UNITS, WEB, CORE, TIMER, RENEW, MARKER

SOURCE = Path(__file__).resolve().parent
VERSION = "v2.7.1"
MODULES = ("portal.py", "profiles.py", "release.py", "services.py", "certs.py", "bbr.py", "kernel.py",
           "deployment.py", "performance.py", "exposure.py", "downloads.py", "renewal.py", "removal.py",
           "doctor.py", "onevpn.py")
# Keep existing custom menu numbers independent of the lite preset.
CUSTOM_ORDER = tuple(dict.fromkeys(("hy2", "reality", "trojan", "ss", *p.PROTOCOLS)))
POLICY_KEYS = ("health_check", "ads", "allow_domain", "remove_domain", "clear_allowlist", "probe", "hy2_client",
               "client_ipv6")


class Parser(argparse.ArgumentParser):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, allow_abbrev=False, **kwargs)


def parser():
    cli = Parser(prog="onevpn", description="管理个人 VPN 和 Mihomo 订阅")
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
                        help="新装推荐 4 个协议（含 NaiveProxy），lite 精简 2 个，full 全部 13 个。升级保留当前协议")
    naive = deploy.add_mutually_exclusive_group()
    naive.add_argument("--naive", action="store_true", help="为现有协议增加 Naive HTTPS 和 QUIC（OneClash、FlClash 0.9.7+ 或 Mihomo 1.19.36+）")
    naive.add_argument("--no-naive", action="store_true", help="停用 NaiveProxy，删除专用监听和密码，链接不变")
    subscription = cmds.add_parser("subscription", help="查看或修改订阅策略，不重启代理核心")
    subscription.add_argument("--plan", action="store_true", help="预览订阅策略和容量，不写入")
    for target in (deploy, subscription):
        target.add_argument("--health-check", metavar="default|off|all|列表",
                            help="订阅后台检查。default 只测推荐协议，off 仅手选，all 测可用节点，或指定 reality,hy2 等")
        target.add_argument("--probe", choices=p.CHECK_URLS, help="自动组检测网址，默认 google")
        target.add_argument("--client-ipv6", choices=p.CLIENT_IPV6,
                            help="客户端 IPv6 策略。新装 auto，旧用户保持原行为，legacy 恢复跟随 VPS 出口")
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
    mirror = cmds.add_parser("cache", help="管理门户按需下载的客户端安装包，不影响离线安装目录")
    mirror.add_argument("operation", choices=("status", "quota", "clean"), nargs="?", default="status")
    mirror.add_argument("mib", type=int, nargs="?", help="quota 的总预算，单位 MiB，默认为 1024")
    mirror.add_argument("--plan", action="store_true", help="只读预览配额和清理范围")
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
    report = cmds.add_parser("doctor", help="只读分层诊断，默认不联网、不修复、不显示私密配置")
    report.add_argument("--json", action="store_true", help="输出版本化 JSON")
    report.add_argument("--network", action="store_true", help="额外检查系统 DNS 和两种直出路径，最多四次 HTTPS 请求")
    report.add_argument("--client", type=Path, help="读取本地匿名客户端结果文件，不上传")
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
             "推荐" if group in (set(p.RECOMMENDED), set(p.DEFAULT_PROTOCOLS)) else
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
        print("  2  推荐" + ("" if old else "（默认）") + " " + "、".join(p.PROTOCOLS[n] for n in p.DEFAULT_PROTOCOLS))
        print(f"  3  自定义 从全部 {len(p.PROTOCOLS)} 个协议中选择")
        if old:
            current = p.protocols(old)
            print("  4  保留当前协议（默认）  " + mode_summary(current) + "  " + "、".join(current))
            choices["4"] = None
        print("Windows 和 Android 推荐 OneClash。iPhone 和 iPad 推荐 Shadowrocket（小火箭）。")
        print("NaiveProxy 提供 HTTPS 和 QUIC。使用这两条线路需兼容内核，如 Mihomo 1.19.36+。")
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
        return list(p.DEFAULT_PROTOCOLS)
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
    decision = egress_plan(None, family, network_status())
    if decision.reason:
        raise ValueError(f"{decision.reason}，请核对出口路由。保留现有配置。")


def allow_domain(value):
    domain = p.clean_host(value)
    if p.is_ip(domain):
        raise ValueError("广告过滤例外请使用域名，不支持 IP 地址。")
    return domain


def set_policy(args, cfg):
    if args.client_ipv6 == "legacy":
        cfg.pop("client_ipv6", None)
    elif args.client_ipv6:
        cfg["client_ipv6"] = args.client_ipv6
    if args.health_check is not None:
        policy = args.health_check.strip().lower()
        if policy == "default":
            cfg.pop("health_check", None)
        elif policy in ("all", "off"):
            cfg["health_check"] = policy
        else:
            keys = [k.strip() for k in policy.split(",")]
            if len(set(keys)) != len(keys) or not all(k in p.protocols(cfg) and k in p.PROTOCOLS for k in keys):
                raise ValueError("--health-check 请使用 default、off、all 或不重复的已启用协议，例如 reality,hy2。")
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
    cfg = copy.deepcopy(old or {"ports": p.PORTS, "client_ipv6": "auto"})
    for legacy in ("web_h3", "naive", "naive_port"):
        cfg.pop(legacy, None)
    cfg["egress"] = args.egress or cfg.get("egress", "dual")
    selected = select_nodes(args, old)
    custom = args.mode == "custom" or args.only not in (None, "all")
    if selected.count("naive") > 1 or (custom and args.no_naive and "naive" in selected):
        raise ValueError("NaiveProxy 不能重复选择，也不能同时指定 naive 和 --no-naive。")
    cfg["nodes"] = [n for n in selected if n != "naive"]
    if not cfg["nodes"]:
        raise ValueError("请至少搭配一个基础协议，例如 --only reality,naive。")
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
    fixed_values = {}
    for item in args.port:
        name, eq, port = item.partition("=")
        if (name not in p.PORTS and name != "naive") or not eq or not port.isdecimal():
            raise ValueError("端口格式错误，请使用 --port reality=8443 等。")
        if name != "web" and name not in p.protocols(cfg):
            raise ValueError(f"本次没有启用 {name}，请去掉对应 --port 或先在 --only 中选择该协议。")
        if name in fixed_values and fixed_values[name] != int(port):
            raise ValueError(f"重复指定的端口不一致，{name}={fixed_values[name]} 与 {item} 冲突。")
        fixed_values[name] = int(port)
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
    # The saved ACME choice is a preference. A requested TCP listener has
    # priority, but preflight must still find a genuinely free challenge port.
    if cfg.get("challenge") == "tls" and any(
            cfg.get("naive_port") == 443 if n == "naive" else
            cfg["ports"][n] == 443 and "tcp" in p.transports(n) for n in fixed):
        cfg.pop("challenge")
    p.bindings(cfg, svc.pending_nodes(cfg, old, fixed) | svc.random_nodes(cfg, old, fixed))
    if not args.plan or args.host:
        cfg["host"] = p.clean_host(args.host or cfg.get("host") or ask_address())
    if not cfg.get("cert"):
        email = args.email or cfg.get("email", "")
        if email and (not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", email) or email.startswith("-")):
            raise ValueError("证书账户邮箱格式错误。")
        if args.plan:
            return cfg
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


def show_client_policy(cfg):
    choice = cfg.get("client_ipv6", "legacy")
    print(f"客户端 IPv6  {choice}  {p.CLIENT_IPV6[choice]}。")
    if choice == "legacy":
        print("可用 sudo onevpn subscription --client-ipv6 auto --plan 预览独立设置。")
    if choice == "auto":
        print("若本地 IPv6 可用，代理传域名能访问，但应用单查 AAAA 失败，可预览 "
              "sudo onevpn subscription --client-ipv6 dual --plan。")
    if choice == "ipv4":
        print("纯 IPv6 网络下，OneClash 可能为保持连接覆盖此设置。")
    if set(cfg["nodes"]) & {"wg", "ovpn"}:
        print("原生 WireGuard 和 OpenVPN 配置仍按 VPS 出口使用全隧道。")


def show_checks(cfg):
    show_client_policy(cfg)
    show_hy2_client(cfg)
    print("测速偏好  " + cfg.get("health_check", "default"))
    print("主订阅  " + p.selection_summary(cfg))
    device_cfg = p.device_settings(cfg)
    if device_cfg["nodes"]:
        print("独立设备  " + (p.selection_summary(device_cfg) if device_cfg != cfg else "与主订阅相同"))
    else:
        print("当前协议不提供独立设备订阅。")
    _, checked = p.selection(cfg)
    if checked:
        labels = {**p.PROTOCOLS, **p.NAIVE_NAMES}
        print("稳定优先顺序  " + " → ".join(labels[k] for k in p.stable_keys(checked)))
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
    print("用浏览器打开下方链接即可下载并导入。Windows 和 Android 推荐 OneClash。")
    print("iPhone 和 iPad 推荐 Shadowrocket（小火箭）。用 Safari 打开同一链接，点「一键导入」并选用配置。")
    if cfg.get("naive_port"):
        print("使用 Naive HTTPS 和 QUIC 需兼容内核，如 Mihomo 1.19.36+ 或 FlClash 0.9.7+。")
    print(base + "clash.yaml")


def urls(cfg, cred):
    print("\n主链接（含广告过滤） · 请勿分享" if cfg.get("ads", True) else "\n主链接（广告过滤已关闭） · 请勿分享")
    subscription_links(cfg, cred["token"])
    print("用浏览器打开可下载客户端并一键导入，也可直接粘贴到客户端。")
    print("再次查看请运行 sudo onevpn url")
    for name, content in p.native_files(cfg, cred).items():
        path = LIVE / name
        if not path.is_symlink() and path.is_file() and path.read_bytes() == content.encode("utf-8"):
            print("原生客户端配置  " + str(path))
        else:
            print(name + " 缺失或已改变，请先执行 sudo onevpn check。")


def policy_requested(args):
    return args.health_check is not None or any(getattr(args, key) for key in POLICY_KEYS[1:])


def policy_install(args):
    """Do not interpret an actual release upgrade as a subscription edit."""
    if not policy_requested(args):
        return False
    defaults = vars(parser().parse_args(["install"]))
    if any(value != defaults[key] for key, value in vars(args).items()
           if key not in (*POLICY_KEYS, "no_bbr", "plan", "asset_repairs")):
        return False
    return SOURCE == APP or all((APP / name).is_file() and (APP / name).read_bytes() == (SOURCE / name).read_bytes()
                                for name in MODULES)


def matches_render(files):
    for name, body in files.items():
        path = LIVE / name
        if path.is_symlink() or not path.is_file() or path.read_bytes() != body.encode("utf-8"):
            return False
    for name in ("wg.conf", "client.ovpn"):
        if name not in files and ((LIVE / name).is_symlink() or (LIVE / name).exists()):
            return False
    return True


def unchanged(cfg, cred, files):
    """A no-op requires a matching renderer, disk, live credentials and useful services."""
    if not matches_render(files):
        raise RuntimeError("磁盘配置与当前版本不符，请先预览并执行完整升级。")
    for unit in (CORE, WEB, TIMER, svc.DOWNLOAD_SOCKET):
        if not svc.active(unit):
            raise RuntimeError(f"{unit} 未运行，请执行 sudo onevpn check 并修复服务。")
    verify_endpoints(cfg, cred, seconds=3)
    exposure.report_drift(exposure.drift(exposure.load(LIVE)))


def subscription(args, previous, cred):
    cfg = copy.deepcopy(previous)
    set_policy(args, cfg)
    print("代理出口  " + p.EGRESS[cfg.get("egress", "dual")])
    show_checks(cfg)
    if not policy_requested(args) and not args.plan:
        return
    if deployment.JOURNAL.exists():
        raise RuntimeError("软件更新尚未提交，须先恢复上次部署。")
    if cfg.get("web_h3") or bool(cfg.get("naive_port")) != bool(cfg.get("naive")):
        raise RuntimeError("检测到旧版监听设置，请先使用新安装包执行完整升级。")
    if args.plan:
        show_capacity(cfg, cred)
        print(migration_notice(previous, cfg))
    if cfg == previous:
        if not args.plan:
            pem = live_pem()
            unchanged(cfg, cred, p.render(cfg, cred, pem["certificate"], pem["key"]))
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
    activate(cfg, cred, files, web_only=True)
    print("已更新订阅策略，代理核心未重启。请在使用主链接和独立链接的设备上刷新订阅。")


def show_capacity(cfg, cred, *, listing=False, supplied=False):
    pem = live_pem() if (LIVE / "web.json").is_file() else {}
    if supplied:
        # Price a replacement chain and key without reading their contents during --plan.
        for field, option in (("certificate", "cert"), ("key", "key")):
            path = Path(cfg[option])
            if path.is_file():
                size = path.stat().st_size
                if size > p.budget("web.json"):
                    raise ValueError("web.json 预计超过 systemd 凭据预算，请检查证书链和私钥大小。")
                pem[field] = "x" * size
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
        print("按所选、现有或示例证书长度估算，最终以安装时的实际字节数为准。")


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
    device_cfg = p.device_settings(cfg)
    if op != "remove" and not device_cfg["nodes"]:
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
        # Never turn a revocation into a repair of unrelated identity drift.
        import doctor
        if doctor.candidate(sys.modules[__name__], cfg, cred)[0] != "pass":
            raise RuntimeError("尚未撤销，当前配置与保存的身份不一致，请先执行 sudo onevpn doctor。")
        revoked = devices.pop(name)["token"]
    elif op == "rotate":
        devices[name] = p.new_device(devices[name]["slot"])
    if op != "url":
        pem = live_pem()
        p.credentials(cfg["host"], BIN / "sing-box", nodes=p.protocols(cfg), existing=cred)
        expired = activate(cfg, cred, p.render(cfg, cred, pem["certificate"], pem["key"]), revoke=op == "remove")
    if op == "remove":
        try:
            svc.assert_loaded()
            if expired:
                print("已从运行中的代理和网页凭据移除设备", name)
                print("网页证书已过期，未通过 HTTPS 验证旧链接。请修复证书并运行 sudo onevpn renew 和 sudo onevpn check。")
                return
            verify_endpoints(cfg, cred, rejected=revoked)
        except (RuntimeError, ValueError, OSError, subprocess.SubprocessError) as exc:
            raise RuntimeError("设备停用已写入磁盘，尚未完整核实运行状态或旧链接。"
                               "请运行 sudo onevpn check 并检查服务。") from exc
        print("已撤销设备链接和凭据", name, "。已核对运行配置和旧链接拒绝响应。")
    else:
        print("设备", name, "独立节点", p.selection_summary(device_cfg))
        if op == "rotate":
            print("原设备链接及凭据已失效，请重新导入新的 clash.yaml。")
        print("私密订阅，请勿分享")
        subscription_links(cfg, devices[name]["token"])


def preflight_installation(*, preview=False):
    """Keep incompatible systemd overrides and damaged shared files out of the journal."""
    removal.inspect_units([*svc.service_files(), deployment.GUARD.name])
    manifest = DATA / "managed.json"
    if manifest.is_symlink() or portal.ROOT.is_symlink():
        raise RuntimeError("拒绝使用被重定向的资源目录或安装清单。")
    if not manifest.is_file():
        return
    known = json.loads(manifest.read_bytes())
    entries = known.get("_programs", {})
    missing = []
    for name in known.get("_assets", ()):
        if not portal.valid_name(name):
            raise RuntimeError("安装清单中的门户资源名称无效。")
        path = portal.ROOT / name
        expected = [path.stem, 0o644]
        if entries.get(str(path)) != expected or path.is_symlink() or path.exists() and not path.is_file():
            raise RuntimeError(f"无法确认门户资源归属 {name}。")
        if not path.exists():
            missing.append(path)
        elif deployment.fingerprint(path) != expected:
            raise RuntimeError(f"门户资源内容或权限发生变化 {name}，请核对安装清单，未切换配置。")
    if not known.get("_assets"):
        return
    if (not portal.ROOT.is_dir() or os.name == "posix" and
            (portal.ROOT.stat().st_mode & 0o7777 != 0o755 or portal.ROOT.stat().st_uid != os.geteuid())):
        raise RuntimeError("门户资源目录归属或权限不符，请检查 /opt/onevpn/assets。")
    repairs = {}
    for path in missing:
        content = portal.ASSETS.get(path.name)
        if content is None and SOURCE != APP:
            # A new bundle may have different assets. Only use the old renderer
            # after verifying its code and local import against its manifest.
            for module in ("portal.py", "downloads.py"):
                code = APP / module
                if code.is_symlink() or not code.is_file() or deployment.fingerprint(code) != entries.get(str(code)):
                    raise RuntimeError("未找到可核验的同版门户资源，请恢复备份。")
            content = subprocess.check_output([
                sys.executable, "-IB", "-c", "import sys; sys.path.insert(0,sys.argv[1]); "
                "import portal; sys.stdout.buffer.write(portal.ASSETS[sys.argv[2]])", str(APP), path.name],
                stderr=subprocess.DEVNULL, timeout=10)
        if content is None or hashlib.sha256(content).hexdigest() != path.stem:
            raise RuntimeError(f"没有与安装清单相符的资源 {path.name}，未切换配置。")
        repairs[path] = content
    for path, content in repairs.items():
        if not preview:
            deployment.atomic(path, content, 0o644, exclusive=True)
        print("将从同版资源补齐" if preview else "已从同版资源补齐", path.name)
    return {path.name: data for path, data in repairs.items()}


def check_owned():
    for path in (BIN, APP / "assets", DATA / "managed.json", DATA / "lock", APP / ".onevpn", DATA / ".onevpn"):
        if path.is_symlink():
            raise RuntimeError(f"拒绝操作被重定向的路径 {path}。")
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


def managed_files(programs=()):
    wrapper = f'#!/bin/sh\n{MARKER}\nexec /usr/bin/python3 -EsB {APP}/onevpn.py "$@"\n'
    external = [(CLI, wrapper, 0o755)] + [(UNITS / n, body, 0o644) for n, body in svc.service_files().items()]
    manifest = DATA / "managed.json"
    known = json.loads(manifest.read_text()) if manifest.exists() else {}
    for path, body, mode in external:
        if path.is_symlink() or (path.exists() and path.read_text(encoding="utf-8") != known.get(str(path), body)):
            raise RuntimeError(f"受管文件已定制，请先备份并核对 {path}。")
    contents = {str(path): body for path, body, _ in external}
    if programs:
        contents["_assets"] = sorted(portal.ASSETS)
        contents["_programs"] = {
            str(path): deployment.fingerprint(source) if isinstance(source, Path) else
            [hashlib.sha256(source.encode("utf-8") if isinstance(source, str) else source).hexdigest(), mode]
            for path, source, mode in programs if source is not None}
    return external + [(manifest, json.dumps(contents), 0o600)]


def install_files(binaries):
    """Prepare the complete file list before replacing anything in the running installation."""
    CLI.parent.mkdir(parents=True, exist_ok=True, mode=0o755)
    BIN.mkdir(exist_ok=True)
    BIN.chmod(0o755)
    _, files = portal.plan(DATA / "managed.json", LIVE / "web.json", CLI.is_file())
    portal.ROOT.mkdir(mode=0o755, exist_ok=True)
    portal.ROOT.chmod(0o755)
    for name in release.PACKAGES:
        for suffix in ("", ".sha256"):
            files.append((BIN / (name + suffix), binaries / (name + suffix), None))
    for name in MODULES:
        code = (SOURCE / name).read_text(encoding="utf-8")
        compile(code, name, "exec")
        files.append((APP / name, code, 0o644))
    return files + managed_files(files)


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
                            text=True, capture_output=True, check=True, timeout=5)
    return result.stdout.strip().split("=", 1)[-1]


def ovpn_status(identity):
    try:
        dates = {kind: ssl.cert_time_to_seconds(expiry(identity[name])) for kind, name in (
            ("CA", "ca.crt"), ("服务端", "server.crt"), ("客户端", "client.crt"))}
    except (KeyError, ValueError, OSError, subprocess.SubprocessError):
        return "unknown", "OpenVPN 独立证书无法核验，请检查本机配置和 OpenSSL。"
    left = min(dates.values()) - time.time()
    status = "fail" if left <= 0 else "warn" if left <= 7 * 86400 else "pass"
    message = "OpenVPN 证书到期  " + "，".join(f"{kind} {renewal.timestamp(ts)}" for kind, ts in dates.items())
    if identity.get("rotated"):
        message += "。最近轮换 " + renewal.timestamp(identity["rotated"]) + "，使用旧文件的设备请重新导入 client.ovpn"
    if status != "pass":
        message += ("。已过期" if status == "fail" else "。7 天内到期")
        message += "，请检查续期任务。轮换后需刷新订阅或重新导入 client.ovpn"
    return status, message + "。"


def activate(cfg, cred, files, install=False, web_only=False, retired=(), enable_bbr=False,
             binaries=BIN, udp=None, revoke=False):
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
        expired = False
        if "web.json" in files:
            leaf = json.loads(files["web.json"])["apps"]["tls"]["certificates"]["load_pem"][0]["certificate"]
            try:
                deployment.verify_chain(cfg["host"], leaf)
            except RuntimeError:
                if not revoke or leaf != live_pem()["certificate"]:
                    raise
                deployment.verify_chain(cfg["host"], leaf, expired=True)
                expired = True
        svc.validate(candidate, binaries)
        if revoke:
            if install or web_only or udp:
                raise RuntimeError("停用设备不能与其他变更同时提交。")
            log = deployment.prepare(candidate, [], None, content_only=True, revoke=True)
            deployment.finish_revocation(log)
            return expired
        reuse_core = install and not udp and svc.running_matches(CORE, candidate, binaries)
        reuse_web = ((install or web_only) and svc.running_matches(WEB, candidate, binaries)
                     and svc.active(svc.DOWNLOAD_SOCKET))
        if install:
            print("候选程序及配置校验通过，正在准备更新…", flush=True)
        log = deployment.prepare(candidate, install_files(binaries) if install else [], udp,
                                 web_only=web_only, content_only=not install)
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
        if log.get("handoff"):
            # Free all destination sockets before Caddy's first bind.
            svc.ctl("stop", CORE)
            reuse_web = reuse_core = False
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
        verified = verify_endpoints(cfg, cred, retired=retired, strict=False)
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
        if "drift" in log:
            issues = exposure.drift(exposure.load(LIVE))
            if any(log["drift"].get(k) != v for k, v in issues.items()):
                raise RuntimeError("更新期间受管网络规则发生新的变化，请检查 UFW 和 HY2 跳跃规则。")
        else:
            exposure.verify()
        deployment.close()
    except BaseException:
        if revoke and deployment.JOURNAL.exists():
            raise RuntimeError("已记录停用决定，尚未确认生效。请排除故障后运行 "
                               "sudo systemctl restart onevpn-recover.service 并执行 sudo onevpn check。")
        if not deployment.recover():
            deployment.clear()
            if candidate.exists() and candidate != LIVE.resolve():
                shutil.rmtree(candidate)
        raise
    if verified is False:
        raise RuntimeError("磁盘配置已提交，运行凭据尚未核实。请检查 /proc 权限并运行 sudo onevpn check，"
                           "在此之前不能确认旧身份已停用。")
    if install:
        if cfg.get("host"):
            renewal.mark_start(DATA, cfg)
        if enable_bbr:
            bbr.enable()


def verify_endpoints(cfg, cred, **options):
    with svc.health_budget(60):
        verified = svc.health(cfg, cred["token"], **options)
        if cred.get("devices"):
            verify_devices(cfg, cred)
        return verified


def verify_devices(cfg, cred):
    import concurrent.futures
    import contextvars
    if not cred.get("devices"):
        return
    with svc.health_budget(45):
        pem = live_pem()
        cert, key = pem["certificate"], pem["key"]
        config, proxies = p.server_and_clients(cfg, cred, cert, key)
        context = ssl.create_default_context()
        total = len(cred["devices"])
        count = 0
        futures = []
        with concurrent.futures.ThreadPoolExecutor(max_workers=min(4, total)) as pool:
            try:
                for _, token, docs in p.device_profiles(cfg, cred, cert, key, config, proxies):
                    svc.remaining(1, "设备订阅生成")
                    futures.append(pool.submit(contextvars.copy_context().run, svc.verify_web, cfg, token, docs,
                                               invalid=False, context=context))
                for future in concurrent.futures.as_completed(futures, timeout=svc.remaining(45, "设备校验")):
                    future.result()
                    count += 1
                if count != total:
                    raise RuntimeError(f"独立设备校验不完整，已核对 {count}/{total}。")
            except (TimeoutError, concurrent.futures.TimeoutError) as exc:
                raise RuntimeError(f"独立设备校验超时，已核对 {count}/{total}。") from exc
            finally:
                for future in futures:
                    future.cancel()


def firewall(cfg, ports):
    # Prepare intent only. Mutations happen under the deployment journal.
    return exposure.plan(cfg, ports, add=True)


def cache_command(args):
    if args.mib is not None and args.operation != "quota":
        raise ValueError("仅 cache quota 接受 MiB 参数。")
    root = downloads.directory()
    quota = downloads.limit()
    content = downloads.inventory(root, external=True)
    print(f"安装包缓存  配额 {quota >> 20} MiB  占用 {content['used']} 字节（含待写 {content['reserved']}，旧读者 {content['detached']}）")
    if content["busy"]:
        print("尚有请求正在处理，占用为最近快照，清理需等传输结束。")
    keep = quota
    if args.mib is not None:
        body = downloads.quota_text(args.mib)
        keep = args.mib << 20
        print(f"目标配额 {args.mib} MiB。")
    elif args.operation == "clean":
        keep = 0
    scan = args.operation == "clean" or args.mib is not None
    proposed = 0
    for row in content["files"]:
        victim = scan and not row["busy"] and content["used"] - proposed > keep
        if victim:
            proposed += row["size"]
        label = "暂不可清" if row["busy"] else "拟清理" if victim else "保留"
        print(label, row["path"].name, row["version"], row["size"], "字节")
    for key, row in sorted(content["usage"].items()):
        print(key, "命中", row["hits"], "回退", row["fallbacks"], "失败", row["failures"],
              "最近异常", downloads.REASONS[row["reason"]])
    totals = content["totals"]
    if totals:
        print("匿名统计（近期请求可能尚未计入）")
        for fields in (
            (("opens", "获取对象"), ("damaged", "缓存校验失败"), ("rejected", "上游正文校验失败")),
            (("head", "HEAD"), ("full", "GET 200"), ("partial", "GET 206"), ("invalid", "416"),
             ("preparing", "准备中"), ("unavailable", "获取失败 503"), ("busy", "连接超限")),
            (("sent", "发往网页服务的字节"), ("complete", "完整响应体"), ("interrupted", "传输中断")),
        ):
            print("  ".join(f"{label} {totals.get(key, 0)}" for key, label in fields))
    if not scan:
        return
    if args.plan:
        print("预览可释放", proposed, "字节。不会更改配置或删除文件。")
        return
    if args.mib is not None:
        # Serialize a quota reduction with the server's space reservation and open readers.
        with downloads.lease(root, exclusive=True) if root.exists() else contextlib.nullcontext():
            if keep != quota:
                deployment.atomic(downloads.QUOTA, body, 0o644, exclusive=not downloads.QUOTA.exists())
            released = downloads.trim(root, keep, external=True)
    else:
        released = downloads.clean(root)
    print(f"已清理 {released} 字节，保留其他应用文件及缓存使用统计。")


def uninstall():
    check_owned()
    _, identity = read_state()
    if identity:
        count = len(identity.get("devices", {}))
        print(f"卸载会停止服务并保留证书、主账号及 {count} 台独立设备的身份。重装可能复用原链接和节点凭据。")
        print("需要永久停用时，请在卸载前用 onevpn device remove 设备名，或用 onevpn rotate-all 轮换全部身份。"
              "请勿用轮换前的备份恢复访问。", flush=True)
    removal.run(MODULES, managed_files)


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


def migration_notice(previous, cfg):
    """Subscription endpoints and embedded node endpoints have different lifetimes."""
    if not previous:
        return "首次安装后请导入主订阅或独立设备订阅。"
    messages = []
    moved = previous["host"] != cfg["host"] or previous["ports"]["web"] != cfg["ports"]["web"]
    how = "主账号用 sudo onevpn url，独立设备用 sudo onevpn device url 设备名。"
    if moved:
        messages.append("订阅地址已变更，请获取新链接并重新导入 clash.yaml。" + how)
    else:
        keys = ("nodes", "ports", "naive_port", "hy2_hop", "egress", *POLICY_KEYS, "allow_domains")
        same = all(previous.get(k) == cfg.get(k) for k in keys)
        messages.append("clash.yaml 地址及设置未变，无需重新导入。" if same else
                        "clash.yaml 地址保持不变，请刷新订阅。")
        messages.append("本版仅提供 clash.yaml。请核对链接末尾的文件名，使用其他旧订阅地址的设备需要重新导入。" + how)
    if cfg.get("health_check") != "off":
        for label, old, new in (("主订阅", previous, cfg),
                                ("独立设备", p.device_settings(previous), p.device_settings(cfg))):
            if not new["nodes"] or not p.selection(old)[1] or p.selection(new)[1]:
                continue
            if label == "独立设备" and old == previous and new == cfg:
                continue
            messages.append(label + "的测速候选已清空，将改为手选。可用 "
                            "sudo onevpn subscription --health-check default --plan 预览恢复默认策略。")
    if cfg.get("hy2_client") == "fixed" and ("hy2" in previous["nodes"]) != ("hy2" in cfg["nodes"]):
        messages.append("已保留 HY2 固定端口偏好，" + ("本次重新生效。" if "hy2" in cfg["nodes"] else "再次启用时生效。"))
    if p.DEVICE_NODES.intersection(previous["nodes"]) and not p.DEVICE_NODES.intersection(cfg["nodes"]):
        messages.append("所选协议不支持独立设备。要保留设备订阅，请选择支持独立身份的协议。")
    for node, filename in (("wg", "wg.conf"), ("ovpn", "client.ovpn")):
        if node in previous["nodes"] and node not in cfg["nodes"]:
            messages.append(filename + " 将停用，请改用其他节点。")
        elif node in cfg["nodes"] and (node not in previous["nodes"] or previous["host"] != cfg["host"]
                or previous["ports"][node] != cfg["ports"][node]
                or previous.get("egress", "dual") != cfg.get("egress", "dual")):
            messages.append("使用原生配置的设备请重新导入 " + filename + "。")
    return "\n".join(messages)


def changes(args, previous, cfg, protected=()):
    before = set(p.protocols(previous)) if previous else set()
    after = set(p.protocols(cfg))
    old_ports = previous_ports(previous)
    new_ports = set(svc.ports_for(cfg))
    if previous:
        print("当前", mode_summary(before), "、".join(p.protocols(previous)))
        print(migration_notice(previous, cfg))
    if not cfg.get("cert"):
        mode = "TLS-ALPN-01，需放行 TCP 443" if cfg.get("challenge") == "tls" else "HTTP-01，需放行 TCP 80"
        changed = previous and (previous.get("cert") or previous.get("challenge") != cfg.get("challenge"))
        print(("证书验证方式将变更为 " if changed else "证书验证 ") + mode + f" 入站。网页端口 TCP {cfg['ports']['web']}。")
    for label, names in (("新增", after-before), ("保留", after & before), ("停用", before-after)):
        print(label + "协议", "、".join(k for k in p.PROTOCOLS if k in names) or "无")
    old_usage = old_ports | {("udp", n) for n in hop_ports(previous)}
    new_usage = new_ports | {("udp", n) for n in hop_ports(cfg)}
    print("新增端口", svc.format_ports(new_ports - old_usage) or "无")
    print("停用端口", svc.format_ports(old_ports - new_usage) or "无")
    transfer = p.handoff(previous, cfg)
    if transfer:
        print("网页与代理核心需要交接端口", svc.format_ports(transfer), "，切换时将短暂中断连接。")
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
        if performance.restore(args.plan) is False:
            raise RuntimeError("UDP 参数归属或状态无法确认，未完成恢复。核对记录后重试 sudo onevpn performance restore。")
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


def certificate_inputs(cfg, limited):
    if not cfg.get("cert"):
        return
    if limited:
        print("未核验自备证书及私钥的存在性和可读性，请使用 sudo 预览。")
        return
    for option in ("cert", "key"):
        path = Path(cfg[option])
        if not path.is_file() or not path.stat().st_mode & 0o444 or not os.access(path, os.R_OK):
            raise ValueError(f"--{option} 应指向存在且可读的普通文件。")
    print("证书和私钥路径可读，实际安装时再校验内容和信任链。")


def install_plan(args, previous, limited=False, credentials=None):
    trial = not limited and kernel.read_state().get("phase") == "trial"
    if trial and not args.plan:
        raise RuntimeError("内核试启动待确认，请先确认或回退，再更新软件。")
    cfg = check_params(args, previous)
    if args.plan:
        certificate_inputs(cfg, limited)
        if not limited:
            release.preview(args.cache, BIN)
    if cfg.get("naive"):
        print("主订阅将包含 NaiveProxy 的 Naive HTTPS 和 Naive QUIC。Windows 和 Android 推荐 OneClash。"
              "FlClash 0.9.7+ 和 Mihomo 1.19.36+ 可用，旧内核可能拒绝整份配置。")
    elif previous and previous.get("naive_port"):
        print("将停用 NaiveProxy，移除专用监听和密码。")
    print("iPhone 和 iPad 推荐 Shadowrocket（小火箭），使用同一份通用订阅。")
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
    history, _ = portal.plan(DATA / "managed.json", LIVE / "web.json",
                             bool(previous and (LIVE / "web.json").is_file() and CLI.is_file()),
                             available=getattr(args, "asset_repairs", None))
    if history:
        cfg["portal_previous"] = history
    else:
        cfg.pop("portal_previous", None)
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
        show_capacity(cfg, credentials, supplied=bool(args.cert))
    return cfg, interactive


def execute_command(args, resources):
    binaries = BIN
    if args.action == "cache":
        return cache_command(args)
    if args.action in ("performance", "diagnose"):
        inspect_performance(args)
        return
    op = args.action
    if op == "uninstall":
        return uninstall()
    if op == "status":
        performance.notice()
        if removal.pending():
            print(removal.remaining(removal.pending()))
    limited = op == "install" and args.plan and (not sys.platform.startswith("linux") or os.geteuid() != 0)
    previous, cred = (None, None) if limited else read_state()
    if op == "kernel":
        kernel.command(args.operation, previous is not None)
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
            show_client_policy(cfg)
            return
        check_egress(args.family)
        cfg = dict(previous, egress=args.family)
        pem = live_pem()
        files = p.render(cfg, cred, pem["certificate"], pem["key"])
        if args.family == previous.get("egress", "dual"):
            unchanged(cfg, cred, files)
            print("代理出口及运行配置未变，无需重启。")
            return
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
        show_client_policy(cfg)
        kernel.status()
        print(svc.port_summary(cfg))
        show_hy2_client(cfg)
        units = {unit: svc.active(unit) for unit in (CORE, WEB, TIMER, svc.DOWNLOAD_SOCKET)}
        for unit, active in units.items():
            print(("运行中  " if active else "未运行  ") + unit)
        issue = renewal.report(DATA, cfg, expiry(live_pem()["certificate"]), RENEW,
                               timer=renewal.timer_status(TIMER))
        if issue:
            print(issue)
        if "ovpn" in cfg["nodes"]:
            state, message = ovpn_status(cred["ovpn"])
            print(message)
            if op != "status" and state in ("fail", "unknown"):
                raise RuntimeError("OpenVPN 独立证书异常，请核对证书和续期任务。")
        if op != "status":
            pem = live_pem()
            if not matches_render(p.render(cfg, cred, pem["certificate"], pem["key"])):
                raise RuntimeError("当前配置、订阅或原生文件与保存的身份不一致，请核对 sudo onevpn doctor。")
            svc.validate(LIVE, readonly=op == "check")
            verify_endpoints(cfg, cred)
            exposure.verify(inspect_live=True)
            missing = [unit for unit, active in units.items() if not active]
            if missing:
                raise RuntimeError("服务或套接字未运行，请检查 " + "、".join(missing))
            if issue:
                raise RuntimeError("当前本机 TLS 和订阅可用，但证书续期检查异常。")
            print("本机检查通过，包含配置、端口归属、TLS 证书、订阅内容与无效令牌。")
    else:
        prior_ovpn = (cred or {}).get("ovpn") if "ovpn" in cfg["nodes"] else None
        if prior_ovpn and op in ("renew", "install"):
            state, message = ovpn_status(prior_ovpn)
            if state != "pass":
                print(message, flush=True)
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
        if prior_ovpn and cred.get("ovpn") != prior_ovpn:
            cred["ovpn"]["rotated"] = int(time.time())
        if op == "rotate-all" and devices:
            cred["devices"] = devices
            p.credentials(cfg["host"], binaries / "sing-box", nodes=p.protocols(cfg), existing=cred)
        files = p.render(cfg, cred, cert, key)
        if op == "install":
            files.update(network_docs)
        if op == "renew" and matches_render(files):
            # Do not report an unchanged subscription without checking the devices.
            verify_endpoints(cfg, cred, seconds=3)
            for unit in (TIMER, svc.DOWNLOAD_SOCKET):
                if not svc.active(unit):
                    raise RuntimeError(f"{unit} 未运行，请执行 sudo onevpn check。")
            print("运行配置、原生文件和订阅已核对，无需重启。")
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
            if previous:
                print(migration_notice(previous, cfg))
        if op != "renew":
            urls(cfg, cred)
        if op == "install" and not args.no_bbr:
            kernel.offer(args.bbr, previous is None and interactive)


def readonly(args):
    return (args.action in ("diagnose", "status", "url", "ports", "check")
            or args.action == "egress" and args.family is None
            or args.action == "device" and args.operation in ("list", "url")
            or args.action == "cache" and (args.plan or args.operation != "clean" and args.mib is None)
            or args.action == "subscription" and (args.plan or not policy_requested(args))
            or args.action == "performance" and (args.plan or args.operation == "status")
            or args.action == "install" and args.plan
            or args.action == "kernel" and args.operation in ("plan", "status"))


def interrupted_removal(action, *, preview):
    deleting = removal.pending()
    if not deleting or action == "uninstall":
        return
    if deleting["step"] == "files" and not CLI.exists() and action == "install":
        if preview:
            print("上次卸载仅剩收尾，实际安装将先完成清理。本次预览不修改文件。")
        else:
            removal.finish(deleting)
    else:
        raise RuntimeError(removal.remaining(deleting))


@contextlib.contextmanager
def query_snapshot(args):
    """Share the writer's lock without creating a lock file or starting recovery."""
    if not sys.platform.startswith("linux") or os.geteuid() != 0:
        if args.action not in ("install", "diagnose", "performance"):
            raise RuntimeError("读取安装状态需要在服务器上使用 sudo。")
        yield
        return
    import fcntl
    path = DATA / "lock"
    if DATA.is_symlink() or path.is_symlink():
        raise RuntimeError("配置目录或锁文件被重定向。")
    with contextlib.ExitStack() as stack:
        if path.is_file():
            lock = stack.enter_context(path.open("rb"))
            try:
                fcntl.flock(lock, fcntl.LOCK_SH | fcntl.LOCK_NB)
            except BlockingIOError:
                raise RuntimeError("另一个事务正在执行，尚无稳定快照，请稍后重试。") from None
            if not os.path.samestat(os.fstat(lock.fileno()), path.stat()):
                raise RuntimeError("锁文件已被替换，请稍后重试。")
        elif LIVE.exists() or LIVE.is_symlink():
            raise RuntimeError("缺少受管锁文件，无法确认配置快照。")
        if deployment.JOURNAL.exists():
            raise RuntimeError("软件更新尚未提交。查询不会恢复，请核对 sudo systemctl status onevpn-recover.service。")
        interrupted_removal(args.action, preview=True)
        yield


def main():
    args = parser().parse_args()
    if args.action == "doctor":
        import doctor
        return doctor.run(args, sys.modules[__name__])
    if args.action is None:
        parser().print_help()
        return
    if readonly(args):
        with query_snapshot(args):
            if (args.action == "install" and sys.platform.startswith("linux") and not os.geteuid()
                    and Path("/run/systemd/system").is_dir()):
                args.asset_repairs = preflight_installation(preview=True)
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
        interrupted_removal(args.action, preview=False)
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
            if args.action in ("install", "renew", "device", "rotate-link", "rotate-node", "rotate-all",
                               "egress", "subscription", "restart"):
                preflight_installation()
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
