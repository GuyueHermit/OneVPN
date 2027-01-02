"""Regression tests for the shared subscription and the native protocol adapters."""
import contextlib
import hashlib
import http.client
import json
from pathlib import Path
import tempfile
import unittest
import zipfile

import core
import profiles
import release


class Transports(unittest.TestCase):
    def setUp(self):
        self.stack = contextlib.ExitStack()
        self.addCleanup(self.stack.close)
        self.root = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        self.cfg = dict(host="onevpn.test", nodes=["hy2", "xhttp"], ports=profiles.PORTS)
        self.cred = profiles.credentials("onevpn.test", None, nodes=self.cfg["nodes"])

    def render(self):
        config, nodes = profiles.server_and_clients(self.cfg, self.cred, "cert", "key")
        plans = core.configs(config, self.root, self.stack)
        return config, plans, nodes

    def test_native_transports_share_policy_and_only_one_authenticated_loopback(self):
        for family in ("ipv4", "ipv6", "dual"):
            self.cfg["egress"] = family
            config, plans, nodes = self.render()
            self.assertEqual(set(plans), core.programs(config))
            sb = plans["sing-box"]
            self.assertEqual(sb["route"], config["route"])
            self.assertEqual(sb["dns"], config["dns"])
            self.assertTrue(any(r.get("ip_is_private") and r["action"] == "reject" for r in sb["route"]["rules"]))
            bridge, = sb["inbounds"]
            self.assertEqual((bridge["type"], bridge["listen"]), ("socks", "127.0.0.1"))
            self.assertNotIn(bridge["listen_port"], profiles.PORTS.values())
            self.assertEqual(plans["hysteria"]["listen"], ":" + str(self.cfg["ports"]["hy2"]))
            hy, = plans["hysteria"]["outbounds"]
            xr, = plans["xray"]["outbounds"]
            self.assertEqual((hy["type"], xr["protocol"]), ("socks5", "socks"))
            self.assertEqual(hy["socks5"]["addr"], "127.0.0.1:" + str(bridge["listen_port"]))
            self.assertEqual(xr["settings"]["address"], "127.0.0.1")
            self.assertEqual(xr["settings"]["port"], bridge["listen_port"])
            password = bridge["users"][0]["password"]
            self.assertEqual(password, xr["settings"]["pass"])
            self.assertEqual(password, hy["socks5"]["password"])
            self.assertNotIn(password, json.dumps([nodes, config]))
            self.assertEqual(plans["hysteria"]["auth"]["password"], nodes["hy2"]["password"])
            self.assertEqual(nodes["hy2"]["type"], "hysteria2")
            node = nodes["xhttp"]
            self.assertEqual((node["type"], node["network"]), ("vless", "xhttp"))
            self.assertTrue(node["tls"] and node["udp"])
            self.assertFalse(node["skip-cert-verify"])
            stream = plans["xray"]["inbounds"][0]["streamSettings"]
            self.assertEqual(node["xhttp-opts"], stream["xhttpSettings"])

    def test_multi_device_passwords_revocation_and_rotation(self):
        self.cred["devices"] = {"phone": profiles.new_device(3)}
        profiles.credentials("onevpn.test", None, nodes=self.cfg["nodes"], existing=self.cred)
        phone = self.cred["devices"]["phone"]
        old_pw, old_id = phone["pw"]["hy2"], phone["uuid"]["xhttp"]
        for rotated in (False, True):
            if rotated:
                phone["pw"].clear()
                phone["uuid"].clear()
                profiles.credentials("onevpn.test", None, nodes=self.cfg["nodes"], existing=self.cred)
            model, _, _ = profiles.documents(self.cfg, self.cred, "cert", "key")
            plans = core.configs(model, self.root, self.stack)
            clients = plans["xray"]["inbounds"][0]["settings"]["clients"]
            self.assertEqual({c["id"] for c in clients}, {c["uuid"]["xhttp"] for c in (self.cred, phone)})
            self.assertEqual({"id": old_id} in clients, not rotated)
            url = plans["hysteria"]["auth"]["http"]["url"]
            host, path = url.removeprefix("http://").split("/", 1)
            self.assertTrue(host.startswith("127.0.0.1:"))
            for password, expected in [(old_pw, not rotated), (phone["pw"]["hy2"], True),
                                       (self.cred["pw"]["hy2"], True), ("", False), ("invalid", False)]:
                with contextlib.closing(http.client.HTTPConnection(host, timeout=3)) as con:
                    con.request("POST", "/" + path, json.dumps({"auth": password}))
                    self.assertEqual(json.loads(con.getresponse().read())["ok"], expected)
            with contextlib.closing(http.client.HTTPConnection(host, timeout=3)) as con:
                con.request("POST", "/bad", json.dumps({"auth": phone["pw"]["hy2"]}))
                self.assertEqual(con.getresponse().status, 403)
        self.cred.pop("devices")
        _, plans, _ = self.render()
        self.assertEqual(plans["hysteria"]["auth"]["type"], "password")
        self.assertNotIn(phone["pw"]["hy2"], json.dumps(plans))

    def test_offline_archives_and_node_selection(self):
        self.assertEqual(release.packages(["reality"]), release.PACKAGES)
        for node, program in core.NATIVE.items():
            self.assertEqual(set(release.packages([node])) - set(release.PACKAGES), {program})
            for arch in ("amd64", "arm64"):
                name, url, digest = release.asset(program, arch)
                self.assertTrue(url.endswith("/" + name))
                self.assertRegex(digest, "^[0-9a-f]{64}$")
            raw = self.root / name
            if program == "xray":
                self.assertEqual(name, "Xray-linux-arm64-v8a.zip")
                with zipfile.ZipFile(raw, "w") as archive:
                    archive.writestr("xray", b"tool")
                    archive.writestr("../unrelated", b"unsafe")
            else:
                self.assertIn("/app/v2.14.2/", url)
                raw.write_bytes(b"tool")
            target = self.root / program
            with self.assertRaisesRegex(RuntimeError, "SHA-256"):
                release.extract(raw, "0"*64, program, target)
            self.assertFalse(target.exists())
            release.extract(raw, hashlib.sha256(raw.read_bytes()).hexdigest(), program, target)
            self.assertEqual(target.read_bytes(), b"tool")
            self.assertFalse((self.root / "unrelated").exists())
