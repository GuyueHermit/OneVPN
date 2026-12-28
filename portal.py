"""Private, self-contained client picker. Merely opening it makes no third-party request."""
import base64
import hashlib
import html
import re
from functools import lru_cache
from urllib.parse import quote

import downloads


# Labels, URI schemes, App Store IDs and short app-specific advice. Package
# names live in downloads.py so the UI cannot turn the cache into a proxy.
APPS = {
    "clash": ("Clash", "hako", "6794257189", "1.0.22+ 支持 NaiveProxy"),
    "fl": ("FlClash", "flclash", "", "支持 Naive HTTPS 和 QUIC"),
    "meta": ("Clash Meta", "clashmeta", "", "安卓专用 · Mihomo 内核"),
    "verge": ("Clash Verge Rev", "clash-verge", "", "需 Mihomo 1.19.36+"),
    "mi": ("Clash Mi", "clashmi", "6744321968", "需 Mihomo 1.19.36+"),
    "sr": ("Shadowrocket", "shadowrocket", "932747118", "小火箭 · 使用专用配置"),
    "karing": ("Karing", "karing", "6472431552", "导入节点，使用应用内分流"),
}
# A single selection controls every visible package on the current platform.
# Unsupported combinations are absent rather than silently linking another CPU.
SYSTEMS = {
    "win": ("Windows", (("amd64", "x64 · Intel / AMD"), ("arm64", "ARM64")), {
        "fl": ("windows-fl-amd64", "windows-fl-arm64"),
        "verge": ("windows", "windows-arm64"),
        "karing": ("windows-karing", ""),
    }),
    "android": ("Android", (("arm64", "ARM64"), ("armv7", "ARMv7 · 32 位"),
                            ("amd64", "x86_64"), ("universal", "通用 APK")), {
        "fl": ("android", "android-fl-armv7", "android-fl-amd64", ""),
        "meta": ("android-meta-arm64", "android-meta-armv7", "android-meta-amd64", "android-meta-universal"),
        "karing": ("android-karing-arm64", "android-karing-armv7", "", ""),
    }),
    "ios": ("iOS", (), {"clash": (), "sr": (), "mi": (), "karing": ()}),
    "mac": ("macOS", (("arm64", "Apple 芯片"), ("amd64", "Intel")), {
        "fl": ("macos-fl-arm64", "macos-fl-amd64"),
        "clash": (),  # Native Mac App Store app. Supports both processor families.
        "verge": ("macos-verge-arm64", "macos-verge-amd64"),
        "karing": ("macos-karing", "macos-karing"),
    }),
    "linux": ("Linux", (("amd64", "x64"), ("arm64", "ARM64")), {
        "fl": ("linux-amd64-deb", "linux-arm64-deb"),
    }),
}
LINUX_TYPES = (("deb", "DEB"), ("rpm", "RPM"), ("appimage", "AppImage"))
SOURCES = {"fl": downloads.FL, "verge": downloads.VERGE, "meta": downloads.CMFA, "karing": downloads.KARING}


FAVICON = "data:image/svg+xml," + quote(
    '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24">'
    '<circle cx="12" cy="12" r="8.5" fill="none" stroke="#245ce1" stroke-width="5"/>'
    '<path fill="#41dbbd" d="M13 9 21 2l1 9-5-2-4 4z"/></svg>', safe="")


def icon(name):
    return f'<svg aria-hidden="true" class="icon" viewBox="0 0 24 24"><use href="#i-{name}"/></svg>'


def selector(key, items, label):
    values = "".join(f'<option value="{value}">{text}</option>' for value, text in items)
    return (f'<label class="picker"><select class="{key}" aria-label="{label}">{values}</select>'
            + icon("chevron") + '</label>')


def client(key, platform, packages, naive):
    name, scheme, app_id, note = APPS[key]
    if not naive:
        note = {"clash": "原生客户端 · 使用订阅自带规则", "fl": "轻量跨平台客户端", "verge": "使用 Mihomo 内核",
                "mi": "使用 Mihomo 内核"}.get(key, note)
    if key == "sr" and naive:
        note = "小火箭 · 专用配置不含 Naive"
    if key == "sr":
        deep = "shadowrocket://config/add/[[sr]]"
    else:
        # The native Apple client otherwise substitutes its own DNS and rules.
        rules = "rules=original&amp;" if key == "clash" else ""
        deep = scheme + "://install-config?" + rules + "url=[[clash]]"
    external = 'target="_blank" rel="noopener noreferrer"'
    if not packages:
        assert app_id and platform in ("ios", "mac")
        download = (f'<a class="get" href="https://apps.apple.com/app/id{app_id}" {external}'
                    f' aria-label="在 App Store 查看 {name}">{icon("external")}App Store</a>')
    else:
        package = packages[0]
        label = {"android": "下载 APK", "mac": "下载 DMG"}.get(platform, "下载")
        download = (f'<a class="get" download href="{package}" data-packages="{",".join(packages)}"'
                    f' aria-label="下载 {name}">{icon("download")}{label}</a>')
    tag = '<em>推荐</em>' if key == ("clash" if platform == "ios" else "fl") else ""
    mark = f'<svg class="mark {key}" viewBox="0 0 48 48" aria-hidden="true"><use href="#m-{key}"/></svg>'
    return (f'<article data-app="{key}">{mark}<div class="intro"><h3>{name}{tag}</h3><p>{note}</p></div>'
            f'<div class="actions">{download}<a class="open" href="{deep}" aria-label="一键导入 {name}">'
            f'一键导入{icon("arrow")}</a></div></article>')


def panel(key, naive, shadow):
    name, arch, apps = SYSTEMS[key]
    title = {"ios": "iPhone 与 iPad", "android": "安卓"}.get(key, name)
    choices = selector("arch", arch, title + " 处理器") if arch else ""
    if key == "linux":
        choices = selector("format", LINUX_TYPES, "安装包格式") + choices
    rows = "".join(client(app, key, values, naive) for app, values in apps.items() if app != "sr" or shadow)
    # No scripting required for deep links, default packages or other builds.
    fallback = []
    for app, values in apps.items():
        for i, package in enumerate(values):
            if not package:
                continue
            assert package in downloads.CLIENTS and len(values) == len(arch)
            if i and package != values[0]:
                fallback.append(f'<a download href="{package}">{APPS[app][0]} · {arch[i][1]}</a>')
            if key == "linux":
                for fmt, label in LINUX_TYPES[1:]:
                    fallback.append(f'<a download href="linux-{arch[i][0]}-{fmt}">{arch[i][1]} · {label}</a>')
    other = ""
    if fallback:
        other = (f'<noscript><details><summary>默认 {arch[0][1]} · 其他安装包</summary>'
                 f'<div class="links">{"".join(fallback)}</div></details></noscript>')
    return (f'<section id="{key}" class="panel {key}" aria-labelledby="tab-{key}">'
            f'<div class="section-head"><h2>{title} 客户端</h2><div class="controls">{choices}</div></div>'
            f'{rows}{other}</section>')


@lru_cache(maxsize=32)
def template(naive, shadow, stats, policy, filter_label):
    """Purely public markup. No host name, token, subscription key, or query string."""
    nav = "".join(f'<a id="tab-{k}" href="#{k}">{icon(k)}{v[0]}</a>' for k, v in SYSTEMS.items())
    panels = "".join(panel(k, naive, shadow) for k in SYSTEMS)
    repos = "".join(f'<a data-source="{k}" href="https://github.com/{repo}/releases" '
                    f'target="_blank" rel="noopener noreferrer">{APPS[k][0]}{icon("external")}</a>'
                    for k, repo in SOURCES.items())
    caution = ('<p>此订阅含 NaiveProxy。推荐 FlClash 0.9.7+ 或苹果端 Clash 1.0.22+。Mihomo 需 1.19.36+，'
               '旧内核可能拒绝整份配置。请先升级内核，再导入或刷新。</p>' if naive else "")
    return f"""<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<meta name="referrer" content="no-referrer"><meta name="color-scheme" content="light dark">
<title>OneVPN · 连接你的设备</title><link rel="icon" href="{FAVICON}">
<link rel="stylesheet" href="base.css"><link rel="stylesheet" href="import.css"></head>
<body>{SYMBOLS}<main>
<header><div class="brand">{icon("logo")}OneVPN</div>
<button id="copy" hidden aria-label="一键复制链接">{icon("copy")}<span>复制订阅链接</span></button></header>
<div id="notice" role="status" aria-live="polite"></div>
<input id="manual" hidden readonly aria-label="订阅链接">
<div class="hero">{ART}<h1>连接你的设备</h1>
<p>安装客户端后，回到这里一键导入。</p></div>
<div class="sheet">
<nav aria-label="选择设备">{nav}</nav>
<div class="panels">{panels}</div>
<div class="summary">{icon("nodes")}<span>{stats}</span><i></i><span>{policy}</span><i></i><span>{filter_label}</span></div>
</div>
<noscript>可直接点击客户端按钮，或复制浏览器地址栏中的订阅链接。</noscript>
<div class="tools">
<details><summary>{icon("help")}下载帮助{icon("chevron")}</summary>
<div class="help">{caution}
<p>第一次下载需要服务器获取并校验安装包，请稍候。下载失败可使用下方官方发布页。Mac 请在苹果菜单的「关于本机」中确认芯片。安卓不确定架构时可选择通用 APK。</p>
<div class="links">{repos}</div>
<p>浏览器没有打开应用？请先安装，再允许打开对应客户端。也可以复制订阅链接，在客户端手动导入。苹果端的 Clash 请选择「原始配置」。小火箭请在「配置」中添加并选用。App Store 的版本和上架情况因地区而异。</p>
</div></details>
<button id="speed" hidden>{icon("speed")}连接测速<span>2 MiB</span></button>
<output aria-live="polite"></output></div>
<footer>{icon("lock")}链接含个人凭据，请勿分享<span id="protocol"></span></footer>
</main><script src="copy.js" integrity="{COPY_HASH}" defer></script></body></html>""".replace(">\n<", "><")


def route(settings, token, base, check, common=None):
    naive = bool(settings.get("naive_port"))
    nodes = settings["nodes"]
    stats = f"{len(nodes) + int(naive)} 个协议 · {len(nodes) + 2 * int(naive)} 个节点"
    page = template(naive, any(n != "ovpn" for n in nodes), stats, "中国大陆直连 · " + check,
                    "广告过滤" if settings.get("ads", True) else "过滤已关")
    # Only the public parts enter the shared Caddy variables. Resolve each
    # private URL after splitting, and inline it only on its own exact route.
    values = {"[[clash]]": quote(base + "clash.yaml", safe=""),
              "[[sr]]": html.escape(base + "shadowrocket.yaml", quote=True)}

    def insert(piece):
        if piece in values:
            return values[piece]
        if common is None or len(piece) < 128:
            return piece
        name = common.setdefault(piece, f"ovpage{len(common)}")
        return "{http.vars." + name + "}"

    body = "".join(map(insert, re.split(r"(\[\[(?:clash|sr)\]\])", page)))
    browser = r"(?i)^mozilla/.*(windows nt|android|iphone|ipad|ipod|macintosh|mac os x|linux|x11|cros)"
    return {
        "match": [{"method": ["GET", "HEAD"], "path": [f"/s/{token}/clash.yaml", f"/s/{token}/clash-ads.yaml"],
                   "header_regexp": {"User-Agent": {"pattern": browser},
                                     "Accept": {"pattern": "(?i)text/html"}}}],
        "handle": [{"handler": "static_response", "status_code": 200, "body": body, "headers": {
            "Content-Type": ["text/html; charset=utf-8"], "Cache-Control": ["private, no-store"],
            "Vary": ["User-Agent, Accept"], "Referrer-Policy": ["no-referrer"],
            "Content-Security-Policy": [f"default-src 'none'; script-src '{COPY_HASH}'; style-src 'self'; img-src data:; connect-src 'self'; base-uri 'none'; "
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

    yield asset("copy.js", COPY_JS, "text/javascript")
    yield asset("base.css", IMPORT_CSS, "text/css")
    for platform, name in (("android", "android"), ("iphone|ipad|ipod|macintosh.*mobile/", "ios"),
                           ("macintosh|mac os x", "mac"), ("linux|x11|cros", "linux"), ("", "win")):
        yield asset("import.css", "." + name + "{order:-1;}", "text/css", platform)
    # Match only full private paths and strip the credential and query before
    # delegating to the Unix socket. No URLs or paths from a query parameter.
    paths = [f"/s/{t}/{key}" for t in tokens for key in (*downloads.CLIENTS, "speed")]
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
<g id="i-logo" stroke="none"><path fill="url(#blue)" fill-rule="evenodd" d="M12 1a11 11 0 1 0 11 11A11 11 0 0 0 12 1zm0 5a6 6 0 1 1 0 12 6 6 0 1 1 0-12Z"/><path d="M.7 18.4 8.1 12l3.5 3L4 21.4Z" fill="#428eff"/><path d="M13 8.8 20.3 2l1.6 8.9-4.6-1.4-3.5 3.2Z" fill="#71ecd7"/></g>
<g id="i-win" fill="currentColor" stroke="none"><path d="M2 4.8 10.4 3.6V11H2zm0 7.6h8.4v7.7L2 18.9zM12 3.3 22 1.9V11H12zm0 9.1H22v9.7l-10-1.6z"/></g>
<g id="i-android"><path d="m5.3 4.8 2.1 3.3m11.3-3.3-2.1 3.3"/><path fill="currentColor" stroke="none" fill-rule="evenodd" d="M.7 17.8a11.3 11.3 0 0 1 22.6 0zm5.2-5.1a1.2 1.2 0 1 0 2.4 0 1.2 1.2 0 1 0-2.4 0zm9.8 0a1.2 1.2 0 1 0 2.4 0 1.2 1.2 0 1 0-2.4 0z"/></g>
<g id="i-ios"><rect x="5.3" y="1.5" rx="3.2" width="13.4" height="21"/><path d="M10 4h4m-3.5 15.7h3"/></g>
<g id="i-mac"><rect x="3" y="4" width="18" height="13" rx="2"/><path d="M1.5 20h21M10 14.5h4"/></g>
<g id="i-linux"><rect x="2" y="3" width="20" height="18" rx="4"/><path d="m6 8 4 4-4 4m7 0h4.5"/></g>
<g id="i-copy"><rect x="8.5" y="8.5" width="12" height="13" rx="2.8"/><path d="M15.5 5.2a2.8 2.8 0 0 0-2.8-2.8H6.2a2.8 2.8 0 0 0-2.8 2.8V13A2.8 2.8 0 0 0 6 15.8"/></g>
<g id="i-chevron"><path d="m6.5 9.5 5.5 5.4 5.5-5.4"/></g>
<g id="i-download"><path d="M12 2.5v12m-4.8-4.4 4.8 4.8 4.8-4.8M3.3 15.4V18a2.6 2.6 0 0 0 2.6 2.6h12.2a2.6 2.6 0 0 0 2.6-2.6v-2.6"/></g>
<g id="i-arrow"><path d="M4 12h15m-6.5-6.5L19 12l-6.5 6.5"/></g>
<g id="i-external"><path d="M13.5 3.5h7v7m0-7-10 10M9 5H5.3A2.3 2.3 0 0 0 3 7.3V18a2.5 2.5 0 0 0 2.5 2.5H16a2.5 2.5 0 0 0 2.5-2.5v-3.1"/></g>
<g id="i-nodes"><path d="M12 2.5 20 6v5.1c0 4.9-3.2 8.4-8 10.4-4.8-2-8-5.5-8-10.4V6z"/><path d="m8.5 11.7 2.4 2.4 4.7-5"/></g>
<g id="i-help"><circle cx="12" cy="12" r="9.5"/><path d="M9.2 9a2.8 2.8 0 1 1 4.3 2.3C12 12.2 12 12.6 12 14m0 3v.2"/></g>
<g id="i-lock"><rect x="5" y="10" width="14" height="11.2" rx="2.5"/><path d="M8 10V6.5a4 4 0 0 1 8 0V10m-4 4.3v2.1"/></g>
<g id="i-speed"><path d="M3.3 18a10 10 0 1 1 17.4 0M12 14l5-6M5.5 13h1M8 8.2l.5.7M12 6v1"/><circle cx="12" cy="14" r="1.6"/></g>
<g id="m-fl"><path fill="url(#wing)" d="M4 23 25 3h18L21 25l10 10-9 10Z"/><path fill="url(#blue)" d="m15 32 13-13h16L31 32l-8 4Z"/><path fill="#133999" d="M15 32h16l-8 5Z"/><path fill="#2357d7" d="M15 32h16l8 8H23Z"/></g>
<g id="m-meta"><path fill="url(#blue)" d="M4 33 10 7l14 10L37 7l7 26-20 9z"/><path d="M11 31 19 8l8 13 10 1-8 14-6-12-5 10z" fill="#63dcf7"/><path fill="white" d="m13 27 8 2-3 3zm22 0-8 2 3 3z"/></g>
<g id="m-verge"><path fill="url(#plum)" d="M6 26 9 8q.5-3 3-1l8 6a28 28 0 0 1 8 0l8-6q2.5-2 3 1l3 18c3 13-11 16-18 16S3 39 6 26Z"/><path fill="#ded7ff" d="m11 20 1-9 5 5zm26 0-1-9-5 5z"/><path fill="#fff" d="M12 25q2 10 8 3zm24 0q-2 10-8 3z"/><path stroke="#fff" fill="none" stroke-width="2" stroke-linecap="round" d="m21 33 3 2 3-2"/></g>
<g id="m-karing" fill="url(#fire)"><path d="M8 11a5 5 0 0 1 10 0v26a5 5 0 0 1-10 0z"/><path d="M18 25 33 8a5 5 0 0 1 8 6L30 25l10 10a5 5 0 0 1-7 7Z"/><circle cx="24" cy="9" r="3.5" fill="#ffab4a"/></g>
<g id="m-mi"><path d="M5 38V13a4 4 0 0 1 7-3l12 11L36 10a4 4 0 0 1 7 3v25H33V24l-9 9-9-9v14Z" fill="#0ca698"/><path d="M14 11 24 2l10 9-10 8z" fill="#56cebe"/></g>
<g id="m-clash"><path d="M5 25 9 7q.5-3 3-1l9 6q3-1 6 0l9-6q2.5-2 3 1l4 18q1 16-19 18Q4 41 5 25Z" fill="url(#blue)"/><path d="m31 14-15 11h7l-5 11 15-13h-7z" fill="#fff"/><path d="m9 25 6 2m24-2-6 2" stroke="#a3efff" stroke-linecap="round" stroke-width="2.4"/></g>
<g id="m-sr"><path d="M10 29 7 19l15-2 8 8-2 15-10-4z" fill="#ef8252"/><path d="M14 25C18 16 31 4 43 5c1 13-10 24-21 29z" fill="#3655b2"/><circle cx="32" cy="16" r="4.3" fill="white"/><path d="m12 30 5 5L4 44z" fill="#ffae3b"/></g>
</defs></svg>"""


ART = """<svg class="art" viewBox="0 0 390 164" fill="none" aria-hidden="true">
<defs>
<linearGradient id="fold" x1=".1" y1="0" x2=".94" y2=".7"><stop stop-color="#b9ecff"/><stop offset=".55" stop-color="#69bcff"/><stop offset="1" stop-color="#3275f6"/></linearGradient>
<linearGradient id="plane" x1="1" y1=".2" x2=".15" y2=".9"><stop stop-color="#629ffe"/><stop offset=".63" stop-color="#3069f3"/><stop offset="1" stop-color="#1343d8"/></linearGradient>
<linearGradient id="sky" x1="0" y1="0" x2="1" y2="0"><stop stop-color="#c2e1ff" stop-opacity="0"/><stop offset=".52" stop-color="#c2e1ff" stop-opacity=".5"/><stop offset="1" stop-color="#e3faff" stop-opacity="0"/></linearGradient>
</defs>
<g class="clouds">
<path d="M74 122C131 100 175 133 213 103Q249 66 279 80C326 96 325 48 390 48V118 Q246 172 74 122Z" fill="url(#sky)" opacity=".68"/>
<path d="M211 151C253 122 262 148 292 122Q312 105 331 108C358 112 369 77 390 81V139Q287 162 211 151Z" fill="url(#sky)"/>
<path d="M119 46c3-8 9-11 17-11a16 16 0 0 1 30 3c9-4 18 0 20 8Z" fill="currentColor"/>
<path d="M317 100a13 13 0 0 1 12-8 20 20 0 0 1 38 0 14 14 0 0 1 12 8Z" fill="currentColor"/>
</g>
<path d="M7 115c46 0 81-26 84-47 3-27-39-15-32 15 11 46 109 61 194-1" stroke="#669bf5" stroke-width="2" stroke-linecap="round" stroke-dasharray="4 7"/>
<circle cx="7" cy="115" r="8" fill="#8ebaff" opacity=".27"/><circle cx="7" cy="115" r="4" fill="#629bf5"/>
<path d="M190 76 341 13q4-1 2 4l-62 117q-1.5 3-4 1L234 94 191 80q-5-2-1-4Z" fill="url(#fold)"/>
<path d="M234 94 341 15l-97 101-6 6Z" fill="#1743bc"/>
<path d="m238 122 15-22 18 11z" fill="#73a8ff"/>
<path d="M245 96 343 14 282 134q-2 4-6 1z" fill="url(#plane)"/>
<path d="M193 77 332 17 233 93Z" fill="#fff" fill-opacity=".19"/>
<path d="M245 96 340 17l-93 81z" fill="#eaf7ff"/>
<path d="m202 27 2.6 7.4L212 37l-7.4 2.6L202 47l-2.6-7.4L192 37l7.4-2.6z" fill="#39c8b6"/>
<path d="m356 51 2 5 5 2-5 2-2 5-2-5-5-2 5-2z" fill="#719df8"/>
<circle cx="159" cy="83" r="3" fill="#95bafe"/><circle cx="329" cy="125" r="3.5" fill="#51d0b7"/>
</svg>"""


COPY_JS = r"""(() => {
'use strict';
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
function update(panel) {
  const cpu = panel.querySelector('.arch');
  if (!cpu) return;
  const fmt = panel.querySelector('.format');
  for (const a of panel.querySelectorAll('[data-packages]')) {
    let key = a.dataset.packages.split(',')[cpu.selectedIndex];
    if (fmt && key) key = key.replace(/-deb$/, '-' + fmt.value);
    a.closest('article').hidden = !key;
    if (key) a.setAttribute('href', key);
    else a.removeAttribute('href');
  }
}
for (const panel of panels) {
  panel.setAttribute('role', 'tabpanel');
  const cpu = panel.querySelector('.arch');
  const fmt = panel.querySelector('.format');
  if (cpu && /aarch64|arm64/i.test(system)) cpu.value = 'arm64';
  if (fmt && /fedora|red hat|centos|suse/i.test(system)) fmt.value = 'rpm';
  if (fmt && /arch linux|manjaro/i.test(system)) fmt.value = 'appimage';
  panel.addEventListener('change', () => {
    panel.dataset.changed = 'true';
    update(panel);
  });
  update(panel);
}
if (platform === 'win' && navigator.userAgentData?.getHighEntropyValues) {
  // Windows on ARM can report x64 in the ordinary user agent. Never replace
  // the user's own selection if the optional browser hint arrives late.
  navigator.userAgentData.getHighEntropyValues(['architecture', 'bitness']).then(hints => {
    const win = $('#win');
    if (hints.architecture === 'arm' && hints.bitness === '64' && !win.dataset.changed) {
      win.querySelector('.arch').value = 'arm64';
      update(win);
    }
  }).catch(() => {});
}
function select(id) {
  for (const panel of panels) panel.hidden = panel.id !== id;
  for (const tab of tabs) {
    const active = tab.hash === '#' + id;
    tab.setAttribute('aria-selected', String(active));
    tab.tabIndex = active ? 0 : -1;
  }
}
nav.setAttribute('role', 'tablist');
tabs.forEach((tab, index) => {
  tab.setAttribute('role', 'tab');
  tab.setAttribute('aria-controls', tab.hash.slice(1));
  tab.addEventListener('click', e => {
    e.preventDefault();
    select(tab.hash.slice(1));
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

const notice = $('#notice');
let dismiss;
function message(text, delay) {
  clearTimeout(dismiss);
  notice.textContent = text;
  dismiss = setTimeout(() => { notice.textContent = ''; }, delay);
}
for (const a of all('article a[download]')) {
  a.addEventListener('click', () => message('正在准备安装包。首次下载需要校验，请稍候。', 6500));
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
    if (!response.ok) throw Error();
    const bytes = (await response.arrayBuffer()).byteLength;
    const elapsed = performance.now() - start;
    if (bytes !== 2097152 || elapsed <= 0) throw Error();
    const entry = performance.getEntriesByName(url.href).pop();
    const transport = protocol(entry?.nextHopProtocol);
    output.textContent = (bytes * 8 / elapsed / 1000).toFixed(2) + ' Mbps' +
      (transport ? ' · ' + transport : '') + '（含首包等待）';
  } catch {
    output.textContent = '未完成测速，请稍后再试。';
  } finally {
    clearTimeout(timer);
    speed.disabled = false;
  }
});
})();"""
COPY_HASH = "sha256-" + base64.b64encode(hashlib.sha256(COPY_JS.encode()).digest()).decode()


IMPORT_CSS = """
:root{color-scheme:light;--bg:#f5f8fd;--sky:#e4efff;--paper:#fff;--ink:#122044;--ink2:#304265;
 --muted:#586a89;--line:#e5ebf4;--edge:#d6e1f1;--blue:#245ce1;--action:#215ce9;--hover:#164bcd;
 --wash:#f5f8ff;--soft:#edf4ff;--teal:#04785f;--mint:#e0f7ef;--shadow:0 18px 55px #16335c0b,0 2px 6px #1d3b6b05}
*{box-sizing:border-box}
[hidden]{display:none!important}
.sprites{position:absolute;pointer-events:none;overflow:hidden}
body{margin:0;min-height:100vh;min-height:100svh;padding:0 max(22px,env(safe-area-inset-left)) max(20px,env(safe-area-inset-bottom));
 background:radial-gradient(ellipse 78% 500px at 73% 40px,var(--sky),transparent),var(--bg);
 color:var(--ink);font:15px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI","PingFang SC","Microsoft YaHei",sans-serif;
 -webkit-font-smoothing:antialiased;text-rendering:optimizeLegibility}
a,button,summary,select{color:inherit;cursor:pointer;touch-action:manipulation;-webkit-tap-highlight-color:transparent}
a{text-decoration:none}
button,select{font:inherit;background:transparent;padding:0;border:0}
button:disabled{cursor:wait;opacity:.6}
:focus-visible{outline:3px solid #3d95ff;outline-offset:3px}
h1,h2,h3,p{margin:0}
.icon{display:block;flex:none;width:19px;height:19px;fill:none;stroke:currentColor;stroke-width:1.8;stroke-linejoin:round;stroke-linecap:round}
main{width:min(100%,820px);margin:0 auto}
header,.section-head,.hero,.tools,footer,.brand,button,summary,h3,.controls,.summary,.actions,.actions a,nav a,.links a{display:flex;align-items:center}
header,.tools,.section-head{justify-content:space-between}
header{padding-top:clamp(22px,4vh,48px)}
.brand{font-size:23px;font-weight:750;line-height:1;letter-spacing:-1.05px;gap:9px}
.brand .icon{width:34px;height:34px}
button,summary,.links a{gap:7px;min-height:42px;font-size:14px;font-weight:550}
#copy{padding:0 16px;background:var(--paper);color:var(--blue);border-radius:22px;border:1px solid var(--edge);
 min-height:41px;box-shadow:0 2px 4px #183d7406}
#copy .icon{width:17px;height:17px}
#notice{position:fixed;left:50%;bottom:max(24px,env(safe-area-inset-bottom));transform:translateX(-50%);z-index:3;
 color:var(--paper);background:var(--ink);max-width:calc(100% - 36px);padding:12px 18px;border-radius:14px;
 width:max-content;text-align:center;font-size:14px;pointer-events:none;box-shadow:var(--shadow)}
#notice:empty,output:empty,#protocol:empty{display:none}
#manual{width:100%;margin-top:12px;font-size:16px;border:1px solid var(--edge);border-radius:10px;padding:10px;background:var(--paper);color:var(--ink)}
.hero{isolation:isolate;position:relative;align-items:flex-start;flex-direction:column;justify-content:center;
 min-height:clamp(136px,18vh,174px);padding:16px 0 18px 3px}
h1{font-size:clamp(32px,4.9vw,40px);line-height:1.3;font-weight:750;letter-spacing:-1.2px}
.hero p{font-size:16px;color:var(--muted);margin-top:10px}
.art{position:absolute;z-index:-1;right:0;bottom:-1px;width:46%;max-height:100%;color:#fff;pointer-events:none}
.sheet{background:var(--paper);border-radius:24px;box-shadow:var(--shadow);border:1px solid var(--line);overflow:hidden}
nav{display:grid;grid-template-columns:repeat(5,minmax(0,1fr));gap:6px;padding:12px;border-bottom:1px solid var(--line)}
nav a{min-height:48px;justify-content:center;gap:9px;border-radius:13px;font-size:15px;font-weight:600;color:var(--muted)}
nav .icon{width:21px;height:21px}
nav a[aria-selected=true]{background:var(--soft);color:var(--blue)}
.panels{display:flex;flex-direction:column}
.panel{padding:0 30px 9px;min-width:0;scroll-margin:20px}
.panel+.panel:not([role]){border-top:1px solid var(--line)}
.section-head{min-height:68px;padding-top:8px;gap:10px;flex-wrap:wrap}
h2{font-size:17px;letter-spacing:-.3px;font-weight:650}
.controls{gap:8px}
.picker{position:relative;display:flex;align-items:center;max-width:100%}
.picker .icon{position:absolute;right:8px;width:16px;pointer-events:none;color:var(--muted)}
select{font-size:13px;font-weight:500;appearance:none;-webkit-appearance:none;min-height:35px;border-radius:10px;border:1px solid var(--line);
 color:var(--ink2);padding:0 30px 0 12px;background-color:var(--wash);max-width:100%}
article{min-height:99px;display:grid;grid-template-columns:auto minmax(0,1fr) auto;align-items:center;gap:16px;padding:17px 0}
article+article{border-top:1px solid var(--line)}
.mark{display:block;width:52px;height:52px;padding:8px;border-radius:15px;background:#eaf3ff}
.mark.mi{background:#e0faf3}
.mark.verge{background:#f2edff}
.mark.karing{background:#fff0ea}
.mark.sr{background:#fff3dc}
.mark.meta{background:#e4f6ff}
h3{font-weight:650;font-size:18px;letter-spacing:-.3px;line-height:1.35;gap:8px;flex-wrap:wrap}
em{font-style:normal;font-size:11.5px;letter-spacing:.2px;font-weight:600;border-radius:6px;padding:2px 6px;color:var(--teal);background:var(--mint)}
.intro p{margin-top:4px;color:var(--muted);font-size:13px}
.actions{gap:10px}
.actions a{justify-content:center;gap:7px;min-height:43px;min-width:111px;padding:0 14px;
 font-weight:600;font-size:14px;border-radius:12px;white-space:nowrap}
.actions .icon{width:17px;height:17px;stroke-width:2}
.get{color:var(--ink2);border:1px solid var(--edge)}
.open{background:var(--action);color:white;box-shadow:0 2px 5px #1a52cb16}
.summary{justify-content:center;gap:12px;background:var(--wash);min-height:54px;padding:12px 18px;font-size:13px;color:var(--muted);
 flex-wrap:wrap;border-top:1px solid var(--line)}
.summary .icon{color:var(--teal);margin-right:-6px;width:17px}
.summary i{height:12px;border-left:1px solid var(--edge)}
.tools{padding:5px 10px;position:relative;align-items:flex-start;gap:0 12px;flex-wrap:wrap;margin-top:10px;color:var(--muted)}
.tools button,summary{font-size:13.5px;font-weight:500;min-height:44px}
.tools button span{font-size:12px}
.tools .icon{width:17px}
summary{list-style:none;cursor:pointer;width:fit-content}
summary::-webkit-details-marker{display:none}
summary .icon:last-child{width:14px}
details[open] summary .icon:last-child{transform:rotate(180deg)}
.tools details{max-width:100%}
.tools details[open]{width:100%}
.tools details[open]+button{position:absolute;top:5px;right:10px}
.help{padding:17px 20px;border-radius:16px;background:var(--paper);font-size:14px;color:var(--ink2);line-height:1.8}
.help p+p{margin-top:9px}
.links{display:flex;flex-wrap:wrap;gap:0 16px;padding:5px 0;color:var(--blue)}
.links a{font-size:13px;gap:4px}
.links .icon{width:14px}
output{width:100%;font-size:14px;color:var(--teal);text-align:right;padding:6px 0}
footer{justify-content:center;gap:5px;margin-top:clamp(4px,1.6vh,24px);font-size:12px;color:var(--muted)}
footer .icon{width:14px}
#protocol{padding-left:10px;border-left:1px solid var(--edge);margin-left:5px;line-height:1.15}
@media(hover:hover){
 .open:hover{background:var(--hover)}
 .get:hover,#copy:hover,nav a:hover{background:var(--wash);color:var(--blue);border-color:#afc6f8}
 nav a[aria-selected=true]:hover{background:var(--soft)}
 summary:hover,.tools button:hover{color:var(--blue)}
 .links a:hover{text-decoration:underline}
}
@media(prefers-reduced-motion:no-preference){
 a,button,select{transition:color .15s ease,background-color .15s ease,border-color .15s ease,transform .15s ease}
 .actions a:active,button:active{transform:scale(.975)}
 .panel[role]:not([hidden]){animation:enter .18s ease-out}
 @keyframes enter{from{opacity:.55;transform:translateY(3px)}to{opacity:1;transform:none}}
}
@media(max-width:720px){
 body{padding-left:16px;padding-right:16px}
 .panel{padding:0 20px 7px}
 nav a{flex-direction:column;font-size:13px;gap:3px;min-height:58px}
 .actions a{min-width:96px;padding:0 10px}
 article{gap:12px}
 .hero p{font-size:14px}
 .mark{width:46px;height:46px}
 .hero{min-height:126px}
 .summary{gap:8px;font-size:12px}
}
@media(max-width:590px){
 body{padding:0 14px max(18px,env(safe-area-inset-bottom));background-size:100% 50vh;background-repeat:no-repeat}
 header{padding-top:20px}
 .brand{font-size:20px;gap:6px}
 .brand .icon{width:30px;height:30px}
 #copy{font-size:13px;min-height:38px;padding:0 12px;gap:5px}
 .hero{min-height:112px;padding:18px 0 18px 4px}
 .art{width:50%;right:-10px;bottom:auto;top:12%;max-width:212px}
 h1{font-size:29px}
 .hero p{font-size:13px;margin-top:6px}
 .sheet{border-radius:21px}
 nav{padding:7px;gap:2px}
 nav .icon{width:20px;height:20px}
 nav a{font-size:12px;border-radius:12px}
 .panel{padding:0 18px 2px}
 .section-head{min-height:56px;padding-top:6px}
 h2{font-size:15px}
 select{min-height:34px;padding:0 25px 0 9px;font-size:12px}
 .picker .icon{right:6px}
 article{grid-template-columns:auto 1fr;gap:12px;padding:16px 0}
 .section-head+article{padding-top:8px}
 h3{font-size:17px}
 .intro p{font-size:12.5px;margin-top:2px}
 .mark{width:44px;height:44px;padding:6px;border-radius:13px}
 .actions{grid-column:1/-1;gap:10px}
 .actions a{flex:1;min-width:0;min-height:44px;border-radius:11px;font-size:14px}
 .summary{padding:12px 6px;min-height:46px;gap:6px;font-size:11.5px}
 .summary .icon{display:none}
 .summary i{height:10px}
 .tools{padding:0 4px;margin-top:8px}
 .tools details[open]+button{top:0;right:4px}
 footer{margin-top:5px}
}
@media(max-width:390px){
 .art{width:45%;right:-10px;top:15%}
 .hero{min-height:105px}
 .hero p{font-size:12.5px}
 .summary{gap:4px;font-size:11px}
 .panel{padding:0 14px 1px}
}
@media(max-width:355px){
 body{padding-left:9px;padding-right:9px}
 h1{font-size:26px}
 .hero p{max-width:56%}
 nav a{font-size:10.5px}
 .tools button span,.summary span:last-child,.summary i:last-of-type{display:none}
 .section-head{gap:4px}
 .linux .section-head{padding:10px 0}
}
@media(prefers-color-scheme:dark){
 :root{color-scheme:dark;--bg:#0c1424;--sky:#162d51;--paper:#152238;--ink:#eff5ff;--ink2:#d2def3;
 --muted:#a7bad8;--line:#293b53;--edge:#394f6e;--blue:#97baff;--action:#3065df;--hover:#2455ca;
 --wash:#192a42;--soft:#223d6b;--teal:#6be2c3;--mint:#163f3b;--shadow:0 18px 50px #030a1629}
 .art{color:#526d93}
 .clouds{opacity:.36}
 .mark{background:#233b5e}
 .mark.verge,.mark.sr{background:#302e57}
 .mark.karing{background:#4f3039}
 .mark.mi,.mark.meta{background:#1a394a}
}
"""
