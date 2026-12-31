"""Optional headless smoke test: python3 tests/portal_browser.py chromium webkit firefox.

Uses Playwright with an in-memory HTTPS origin. All app launches, downloads,
speed tests and clipboard operations are intercepted locally.
"""
from pathlib import Path
import sys
from urllib.parse import parse_qs, urlsplit

from playwright.sync_api import sync_playwright

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import downloads
import portal
import profiles

BASE = "https://onevpn.test/s/browser-test/"
SYSTEMS = {
    "win": ("Windows NT 10.0; Win64; x64", 1280),
    "ios": ("iPhone; CPU iPhone OS 18_0 like Mac OS X", 390),
    "ipad": ("Macintosh; Intel Mac OS X 10_15) Mobile/15E148 (Safari", 768),
    "mac": ("Macintosh; Intel Mac OS X 10_15", 950),
    "android": ("Linux; Android 16; Pixel 9", 360),
    "linux": ("X11; Linux x86_64", 640),
}


def check_text(page, active):
    """Verify actual fonts, both color schemes, every gradient stop and 2x text."""
    def luminance(rgb):
        s = [v / 255 for v in rgb]
        return sum(w * (v / 12.92 if v <= .04045 else ((v+.055) / 1.055) ** 2.4)
                   for v, w in zip(s, (.2126, .7152, .0722)))

    def check(fg, bg):
        a, b = sorted([luminance(fg), luminance(bg)])
        assert (b+.05)/(a+.05) >= 4.5, (fg, bg)

    assert page.evaluate("""async () => {
        await document.fonts.ready;
        const name = 'OneVPN Maiyuan';
        const labels = '.brand,h1,h2,h3,.get,.open,.guide,.help,.switch,#notice,#transfer,footer';
        return [...document.fonts].some(f=>f.family.includes(name) && f.status==='loaded') &&
            [...document.querySelectorAll(labels)].every(e=>getComputedStyle(e).fontFamily.includes(name));
    }""")
    more = active.locator(".alternative")
    if more.count():
        more.locator("summary").click()
    for theme in ("light", "dark"):
        page.emulate_media(color_scheme=theme, reduced_motion="reduce")
        for name in ("get", "open"):
            link = active.locator("a." + name)
            link.hover()
            foreground, *colors = link.evaluate(r"""e => {
                const s = getComputedStyle(e);
                const rgb = c=>c.split(',').map(Number);
                return [rgb(s.color.slice(4,-1)),
                        ...[...s.backgroundImage.matchAll(/rgb\(([\d, ]+)\)/g)].map(m => rgb(m[1]))];
            }""")
            assert len(colors) >= 2
            for color in colors:
                check(foreground, color)
                check([min(255, c*1.04) for c in foreground], [min(255, c*1.04) for c in color])
            link.focus()
            page.keyboard.press("Tab")
            page.keyboard.press("Shift+Tab")
            # WebKit may skip links in native tab order. Keep the keyboard
            # modality and set focus on the link under test in every engine.
            link.focus()
            assert link.evaluate("e=>e===document.activeElement && parseFloat(getComputedStyle(e).outlineWidth)>=2")
        for name in (".guide", ".profile b", ".switch", "h3 em", ".method", "h2 b", ".import h2 b", "#copy", ".official"):
            item = active.locator(name).first
            if not item.is_visible():
                continue
            check(*item.evaluate(r"""e => {
                const rgb = c => c.match(/\d+/g).slice(0,3).map(Number);
                const fg = rgb(getComputedStyle(e).color);
                while (getComputedStyle(e).backgroundColor.endsWith(', 0)')) e = e.parentElement;
                return [fg, rgb(getComputedStyle(e).backgroundColor)];
            }"""))
    button = page.locator("#theme")
    for expected in ("light", "dark"):
        button.click()
        assert page.locator("html").get_attribute("data-theme") == expected
        assert page.evaluate("getComputedStyle(document.documentElement).colorScheme") == expected
    page.emulate_media(color_scheme="light")
    assert page.evaluate("getComputedStyle(document.documentElement).colorScheme") == "dark"
    if more.count():
        more.locator("summary").click()
    page.set_viewport_size({"width": 320, "height": 900})
    base = page.evaluate('parseFloat(getComputedStyle(document.documentElement).fontSize)')
    for scale in sorted({16, 32, base, 2 * base}):
        page.evaluate("px=>document.documentElement.style.fontSize=px+'px'", scale)
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth"), scale
        assert page.locator(".device-name").evaluate("""e=>
          e.clientHeight <= parseFloat(getComputedStyle(e).lineHeight) + 1"""), scale
        for name in (".get", ".open", "h2", ".guide", ".alternative", ".app-row", ".switch", "#copy"):
            for box in active.locator(name).all():
                if not box.is_visible():
                    continue
                assert box.evaluate("""e=>{
                    const rect=e.getBoundingClientRect();
                    if (rect.left < -1 || rect.right > innerWidth+1) return false;
                    if (e.tagName === 'H2') {
                        // Decorative loops and underline intentionally extend past the text.
                        const range = document.createRange();
                        return [...e.children].every(child=>{
                            const text = [...child.childNodes].find(n=>n.nodeType===3);
                            if (!text) return false;
                            range.selectNodeContents(text);
                            const r=range.getBoundingClientRect();
                            return r.left>=rect.left-1 && r.right<=rect.right+1 &&
                                r.top>=rect.top-1 && r.bottom<=rect.bottom+1;
                        });
                    }
                    return e.scrollHeight<=e.clientHeight+2 && e.scrollWidth<=e.clientWidth+2;
                }"""), (scale, name)
    # With enlarged text, the platform picker must wrap before it can
    # compress an application name into a vertical stack of letters.
    for width in (280, 360, 420):
        page.set_viewport_size({"width": width, "height": 900})
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
        assert active.locator(".app-row h3").evaluate("""e => {
            const row = e.closest('.app-row');
            const a = e.getBoundingClientRect();
            const b = row.querySelector('.controls-slot').getBoundingClientRect();
            return e.scrollWidth <= e.clientWidth + 2 && e.clientWidth >= row.clientWidth / 2 &&
                (!b.width || a.right <= b.left + 1 || a.bottom <= b.top + 1);
        }"""), width


def test(browser, device, width, *, script=True, fault=None, typography=False):
    cfg = dict(host="onevpn.test", ports=profiles.PORTS, naive=True, naive_port=22343,
               nodes=profiles.RECOMMENDED)
    html = profiles.import_route(cfg, "browser-test")["handle"][0]
    platform = "ios" if device == "ipad" else device
    assets = {"clash.yaml": ("text/html", html["body"]), "import.css": ("text/css", "." + platform + "{order:-1;}")}
    errors, speed = [], []

    def serve(route):
        url = route.request.url
        key = urlsplit(url).path.split("/")[-1]
        if url == "https://onevpn.test/assets/" + key and key in portal.ASSETS:
            assert "referer" not in route.request.headers
            if url.endswith(portal.SCRIPT):
                if fault == "missing":
                    return route.fulfill(status=404, body="")
                if fault == "integrity":
                    return route.fulfill(body="window.corrupt=true", content_type="text/javascript")
            return route.fulfill(body=portal.ASSETS[key], content_type=portal.MIME[key.split(".")[-1]],
                                 headers={"Referrer-Policy": "no-referrer"})
        if url.startswith(BASE) and key == "speed":
            speed.append(url)
            if len(speed) == 3:
                return route.fulfill(status=503, body="")
            return route.fulfill(body=bytes((2 << 20) if len(speed) == 1 else 2048))
        if not url.startswith(BASE) or key not in assets:
            errors.append(url)
            return route.abort()
        mime, content = assets[key]
        headers = {k: v[0] for k, v in html["headers"].items()} if key == "clash.yaml" else {}
        return route.fulfill(body=content, headers=headers, content_type=mime + "; charset=utf-8")

    ctx = browser.new_context(viewport={"width": width, "height": 850}, java_script_enabled=script,
                              user_agent="Mozilla/5.0 (" + SYSTEMS[device][0] + ")",
                              color_scheme="dark" if device == "mac" else "light", accept_downloads=False)
    try:
        ctx.add_init_script("""
          Object.defineProperty(navigator, 'clipboard', {value: {writeText: async value => {
            if (window.deny) throw Error();
            window.copied = value;
          }}});
          document.addEventListener('click', event => {
            const a = event.target.closest('article a');
            if (a) { event.preventDefault(); window.chosen = a.getAttribute('href'); }
          }, true);
        """)
        if fault == "interrupt":
            ctx.add_init_script("Object.defineProperty(performance, 'getEntriesByType', "
                                "{value: () => {throw Error('startup interrupted')}})")
        page = ctx.new_page()
        page.set_default_timeout(5000)
        page.on("pageerror", lambda exc: errors.append(str(exc)))
        page.route("**/*", serve)
        page.goto(BASE + "clash.yaml?ignore=1#anchor")
        assert not errors and not speed
        assert page.locator('link[rel="icon"]').get_attribute("href") == portal.FAVICON
        assert page.locator(".brand span").is_visible()
        if script:
            assert page.evaluate("""async () => {
              const decode = async (src, size) => {
                const img = new Image();
                img.src = src;
                await img.decode();
                return img.naturalWidth === size && img.naturalHeight === size;
              };
              const bg = selector => getComputedStyle(document.querySelector(selector)).backgroundImage;
              const brand = bg('.brand span');
              return brand === bg('.mark.oc') && brand.startsWith('url("https://onevpn.test/assets/')
                && await decode(brand.slice(5, -2), 256)
                && await decode(document.querySelector('link[rel="icon"]').href, 64);
            }""")
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
        ios = page.locator("#ios")
        assert not ios.locator('[data-app="clash"], option[value="clash"], a[href^="hako:"], a[href*="6794257189"]').count()
        first = ios.locator("article").first
        assert first.get_attribute("data-app") == "sr"
        assert first.locator(".get").get_attribute("href") == "https://apps.apple.com/app/id932747118"
        assert first.locator(".open").get_attribute("href") == "shadowrocket://config/add/" + BASE + "clash.yaml"
        if platform == "ios":
            assert first.locator("h3 em").is_visible()
            assert first.locator("h3 em").inner_text() == "推荐"
            assert "全局路由" in first.locator(".guide").inner_text()
            assert "通用订阅" in first.locator(".profile b").inner_text()
        if not script or fault:
            assert page.locator(".enhanced").count() == 0
            assert not page.evaluate("!!window.corrupt")
            assert "clash.yaml" in page.locator("p.basic:visible").inner_text()
            assert page.locator(".panel:visible").count() == len(portal.SYSTEMS)
            assert page.locator("#copy").is_hidden()
            titles = {"win": "Windows", "android": "安卓", "ios": "iPhone 与 iPad",
                      "mac": "macOS", "linux": "Linux"}
            for key, label in titles.items():
                panel = page.locator("#" + key)
                assert panel.locator("h2.basic:visible").inner_text() == label + " 客户端"
                if key != "ios":
                    panel.locator("details.basic summary").click()
                    if key == "linux":
                        assert panel.locator('a[download][href$="-rpm"]:visible').count() > 0
                    if key == "win":
                        assert panel.locator('a[href="windows-oneclash-arm64"]:visible').count()
                    if key == "android":
                        assert panel.locator('a[href="android-oneclash-universal"]:visible').count()
                _, arches, apps = portal.SYSTEMS[key]
                assert panel.locator("a.open").count() == len(apps)
                for app, targets in apps.items():
                    row = panel.locator(f'article[data-app="{app}"]')
                    link = row.locator("a.get").get_attribute("href")
                    assert link == targets[0] if targets else link.startswith("https://apps.apple.com/")
                    assert row.locator("a.open").get_attribute("href").split(":")[0] in (
                        portal.APPS[app][1], "clash")
                    if targets:
                        assert len(targets) == len(arches)
                        assert all(panel.locator(f'a[download][href="{n}"]').count() for n in targets if n)
            return
        assert not page.locator(".basic:visible").count()
        assert page.locator(".panel:visible").get_attribute("id") == platform
        active = page.locator(".panel:visible article:visible")
        assert active.count() == 1
        if typography:
            return check_text(page, active)
        assert active.get_attribute("data-app") == portal.recommended(platform)
        if platform == "ios":
            assert active.get_attribute("data-app") == "sr"
            assert page.locator("#alternates button").all_text_contents() == ["Shadowrocket", "Clash Mi", "Karing"]
            active.locator(".get").click()
            assert page.evaluate("window.chosen") == "https://apps.apple.com/app/id932747118"
            page.click("#copy")
            assert page.evaluate("window.copied") == BASE + "clash.yaml"
        if device in ("win", "android"):
            assert active.get_attribute("data-app") == "oc"
            expected = "windows-oneclash-amd64" if device == "win" else "android-oneclash-universal"
            assert active.locator(".get").get_attribute("href") == expected
            assert active.locator("a.release").is_hidden()
            active.locator(".alternative summary").click()
            assert active.locator("a.release:visible").get_attribute("href") == (
                "https://github.com/GuyueHermit/OneClash/releases/latest")
            active.locator(".alternative summary").click()
            if width > 740:
                first = active.locator(".get").bounding_box()
                second = active.locator(".open").bounding_box()
                assert abs(first["y"] - second["y"]) < 2
        if device == "win":
            page.click("#copy")
            assert page.evaluate("window.copied") == BASE + "clash.yaml"
            page.evaluate("window.deny=true")
            page.click("#copy")
            field = page.locator("#manual")
            assert field.input_value() == BASE + "clash.yaml"
            assert field.evaluate("e=>e.selectionStart === 0 && e.selectionEnd === e.value.length")
            page.keyboard.press("Escape")
            assert not field.input_value() and field.is_hidden()
            page.click(".device")
            assert page.locator("#devices").get_attribute("open") is not None
            page.focus("#tab-win")
            for key, target in (("ArrowLeft", "linux"), ("ArrowRight", "win"), ("End", "linux"), ("Home", "win")):
                page.keyboard.press(key)
                assert page.locator("nav a:focus").get_attribute("id") == "tab-" + target
                assert page.locator(".panel:visible").get_attribute("id") == target
            page.click(".help-link")
            for message in ("Mbps", "暂不可用", "服务繁忙"):
                page.click("#speed")
                page.locator("output").filter(has_text=message).wait_for()
            assert len(speed) == 3 and all("ignore" not in url for url in speed)
        seen = set()
        panel = page.locator("#" + platform)
        _, arches, apps = portal.SYSTEMS[platform]
        expected_apps = [portal.APPS[app][0] for app in apps]

        def check_list():
            # The collapsed chooser must list all apps even when the selected
            # platform has no architecture hint and defaults to a universal APK.
            assert page.locator("#alternates button").all_text_contents() == expected_apps
            assert panel.locator(".apps option").all_text_contents() == expected_apps
            assert not panel.locator(".apps option:disabled").count()
            assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")

        check_list()
        if platform == "android":
            page.click(".device")
            page.locator("#alternates button").filter(has_text="FlClash").click()
            assert active.get_attribute("data-app") == "fl"
            assert active.locator(".get").get_attribute("href") == "android"
            assert active.locator(".arch").input_value() == "arm64"
            assert active.locator(".package-hint").is_visible()
            check_list()
            panel.locator(".apps").select_option("mi")
            assert active.locator(".arch option:checked").inner_text() == "ARM 通用"
            panel.locator(".apps").select_option("oc")
            assert active.locator(".arch").input_value() == "universal"
            active.locator(".arch").select_option("amd64")
            panel.locator(".apps").select_option("karing")
            assert active.locator(".get").get_attribute("aria-disabled") == "true"
            assert active.locator(".get").get_attribute("href") is None
            assert "x86_64" in active.locator(".package-hint").inner_text()
            panel.locator(".apps").select_option("fl")
            assert active.locator(".get").get_attribute("href") == "android-fl-amd64"
        if platform == "linux":
            active.locator(".format").select_option("appimage")
            panel.locator(".apps").select_option("verge")
            assert active.locator(".format").input_value() == "deb"
            panel.locator(".apps").select_option("fl")
            assert active.locator(".format").input_value() == "appimage"
            active.locator(".arch").select_option("arm64")
            panel.locator(".apps").select_option("mi")
            assert active.locator(".get").get_attribute("href") is None
            assert "ARM64" in active.locator(".package-hint").inner_text()
            check_list()
        for app, packages in apps.items():
            panel.locator(".apps").select_option(app)
            assert active.get_attribute("data-app") == app and active.count() == 1
            check_list()
            if packages:
                values = active.locator(".arch option:not(:disabled)").evaluate_all("items => items.map(o=>o.value)")
                assert values == [arch[0] for arch, key in zip(arches, packages) if key]
                for (arch, _), key in zip(arches, packages):
                    if not key:
                        continue
                    panel.locator(".arch").select_option(arch)
                    formats = portal.linux_formats(key) if platform == "linux" else [(None, "", key)]
                    if platform == "linux":
                        assert active.locator(".format option").all_text_contents() == [v[1] for v in formats]
                    for fmt, _, name in formats:
                        if fmt:
                            active.locator(".format").select_option(fmt)
                        active.locator(".get").click()
                        assert page.evaluate("window.chosen") == name
                        if app == "oc":
                            alternate = active.locator(".official")
                            if not alternate.is_visible():
                                active.locator(".alternative summary").click()
                            assert alternate.is_visible()
                            alternate.click()
                            route = page.evaluate("window.chosen")
                            assert downloads.OFFICIAL[route] == name
                            assert alternate.get_attribute("referrerpolicy") == "no-referrer"
                        else:
                            assert active.locator(".official").count() == 0
                        seen.add(name)
                        check_list()
            active.locator(".open").click()
            link = urlsplit(page.evaluate("window.chosen"))
            expected = "clash" if (platform, app) == ("linux", "verge") else portal.APPS[app][1]
            assert link.scheme == expected
            if app == "sr":
                assert link.path == "/add/" + BASE + "clash.yaml"
            else:
                params = parse_qs(link.query)
                assert params["url"] == [BASE + "clash.yaml"]
                if app == "oc":
                    assert link.netloc == "install-config" and params["name"] == ["OneVPN"]
                if app == "clash":
                    assert params["rules"] == ["original"]
        assert not errors
        return seen
    finally:
        ctx.close()


if __name__ == "__main__":
    with sync_playwright() as pw:
        for engine in sys.argv[1:] or ["chromium"]:
            browser = (pw.chromium.launch(channel="chrome") if engine == "chrome"
                       else getattr(pw, engine).launch())
            try:
                keys = set()
                for device, (_, width) in SYSTEMS.items():
                    keys.update(test(browser, device, width))
                assert keys == set(downloads.CLIENTS)
                test(browser, "mac", 800, script=False)
                test(browser, "ios", 320, script=False)
                for device, (_, width) in SYSTEMS.items():
                    test(browser, device, width, typography=True)
                for error in ("missing", "integrity", "interrupt"):
                    test(browser, "win", 375, fault=error)
                print("PASS", engine, len(keys), "packages, all platforms, copy, import and speed")
            finally:
                browser.close()
