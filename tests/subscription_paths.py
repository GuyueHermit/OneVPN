"""Obsolete URLs must neither exist on disk nor resolve under a valid token."""

RETIRED = (
    "shadowrocket.yaml", "shadowrocket-ads.yaml", "clash-ads.yaml",
    "proxies.yaml", "compat.yaml", "mihomo-bdp.yaml", "mihomo-naive.yaml",
    "shadowrocket.txt", "shadowrocket.conf",
)


def check_links():
    """Use the installed CLI and real Caddy in the disposable onevpn.test fixture."""
    import http.client
    import socket
    import subprocess
    from deployment_vm import app, require_lab, svc

    require_lab()
    cfg, cred = app.read_state()
    assert cfg["host"] == "onevpn.test" and socket.gethostbyname(cfg["host"]) == "127.0.0.1"
    assert {path.name for path in svc.LIVE.glob("*.yaml")} == {"clash.yaml"}
    assert not any((svc.LIVE / name).exists() for name in RETIRED)
    devices = cred["devices"]
    assert devices
    tokens = {item["token"].encode() for item in [cred, *devices.values()]}
    assert len(tokens) == len(devices) + 1
    profiles = set()
    agents = ("Mihomo", "Mozilla/5.0 (iPhone) Shadowrocket/2.2", "Mozilla/5.0 (iPhone) Safari/604.1")
    total = 0
    for name, item in [(None, cred), *devices.items()]:
        token = item["token"]
        url = app.p.subscription_base(cfg, token) + "clash.yaml"
        args = ["device", "url", name] if name else ["url"]
        cli = subprocess.check_output([svc.CLI, *args], text=True, timeout=10)
        assert [line for line in cli.splitlines() if "https://" in line] == [url]
        assert "Shadowrocket" in cli and not any(retired in cli for retired in RETIRED)
        main = None
        conn = http.client.HTTPSConnection(cfg["host"], cfg["ports"]["web"], timeout=5)
        try:
            for agent in agents:
                for method in ("GET", "HEAD"):
                    for path in ("clash.yaml", *RETIRED):
                        conn.request(method, f"/s/{token}/{path}", headers={"User-Agent": agent, "Accept": "text/html"})
                        reply = conn.getresponse()
                        body = reply.read()
                        total += 1
                        if method == "HEAD":
                            assert not body
                        if path in RETIRED:
                            assert reply.status == 404, (method, path, reply.status)
                            continue
                        assert reply.status == 200 and "no-store" in reply.getheader("Cache-Control", "")
                        browser = agent == agents[-1]
                        assert reply.getheader("Content-Type", "").startswith("text/html" if browser else "text/yaml")
                        if method == "GET":
                            if browser:
                                assert ("shadowrocket://config/add/" + url).encode() in body
                                assert not any(t in body for t in tokens if t != token.encode())
                                assert not any(filename.encode() in body for filename in RETIRED)
                            elif main is None:
                                assert body and not any(t in body for t in tokens)
                                profiles.add(body)
                                main = body
                            else:
                                assert body == main
        finally:
            conn.close()
    assert len(profiles) == len(tokens)
    print("PASS single subscription, CLI, GET/HEAD, Safari, Shadowrocket and Mihomo", total, "responses")


if __name__ == "__main__":
    check_links()
