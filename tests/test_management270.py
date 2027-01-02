"""B01, B02, B04–06, B09. Every path and system operation is a local fixture."""
import copy
import json
import subprocess
from pathlib import Path
from unittest.mock import patch

from test_v255 import Local, args
import deployment as d
import exposure as fw
import onevpn as app
import profiles as p
import services as svc


class NetworkTransactions(Local):
    def setUp(self):
        super().setUp()
        self.set(fw, "LIVE", self.live)
        self.key, self.tag = "8443/tcp", "OneVPN-0123456789abcdef"
        self.old = {self.key: self.tag}
        self.hop = dict(tag=self.tag, port=443, range=[23500, 23507])
        self.mock(d, "guard_owned")
        self.mock(d, "sync")
        self.arm = self.mock(d, "arm")
        self.mock(d, "current", return_value=self.live.name)
        self.mock(d, "switch_to")
        self.mock(d, "ctl")
        self.mock(d, "old_health", return_value=True)
        self.close = self.mock(d, "close")
        self.candidate = self.root / "set-newstate"
        self.candidate.mkdir()

    def store(self, folder, name, value):
        (folder / (name + ".json")).write_text(json.dumps(value))

    def stage(self):
        installed = Path("/opt/onevpn/onevpn.py")
        is_file = Path.is_file
        self.set(Path, "is_file", lambda path: path == installed or is_file(path))
        self.tx.rmdir()
        for folder in (self.live, self.candidate):
            self.store(folder, "state", {"settings": self.cfg})
            self.store(folder, "ufw", self.old)
            for name, body in self.files().items():
                (folder / name).write_bytes(body.encode())

    def test_b01_content_only_on_existing_drift_without_ufw_writes(self):
        self.stage()
        mocked = self.mock(fw, "run", side_effect=AssertionError)
        with patch.object(fw, "ufw_state", return_value=["ufw deny 8443/tcp"]):
            log = d.prepare(self.candidate, [], {}, content_only=True)
            self.assertNotIn("network", log)
            self.assertIn("UFW", self.out.getvalue())
            self.assertEqual(log["drift"], fw.drift(fw.load(self.live)))
        with patch.object(fw, "ufw_state", side_effect=RuntimeError("disabled")):
            self.assertIn("unknown", fw.drift(fw.load(self.live)).values())
        mocked.assert_not_called()

    def test_b01_never_expand_content_only_listeners_or_exposure(self):
        self.stage()
        self.mock(fw, "ufw_state", return_value=[])
        for name, value in (("hop", self.hop), ("ufw", {}), ("server", {"inbounds": []}),
                            ("state", {"settings": dict(self.cfg, ports=dict(self.cfg["ports"], web=7777))})):
            path = self.candidate / (name + ".json")
            self.store(self.candidate, name, value)
            with self.assertRaises(RuntimeError):
                d.prepare(self.candidate, [], {}, content_only=True)
            path.unlink()
            if (self.live / path.name).exists():
                path.write_bytes((self.live / path.name).read_bytes())
            if self.tx.exists():
                self.tx.rmdir()
        self.arm.assert_not_called()

    def test_b01_restore_preexisting_missing_rule_and_detect_new_damage(self):
        self.store(self.live, "ufw", self.old)
        after = {"ufw": {self.key: "OneVPN-aaaabbbbccccdddd"}}
        lines = []
        self.mock(fw, "ufw_state", return_value=lines)
        before = fw.current_network(self.live, after)
        self.assertEqual(before, {"ufw": {}})
        lines.append("ufw allow " + self.key + " comment " + after["ufw"][self.key])
        self.mock(fw, "run", side_effect=lambda *cmd: lines.clear())
        self.pending.write_text(json.dumps(dict(old=self.live.name, new="set-newstate", installed=True,
                                                files=[], udp={}, network=[before, after])))
        d.rollback()
        self.assertFalse(lines)
        self.close.assert_called_once()
        with self.assertRaisesRegex(RuntimeError, "UFW"):
            fw.verify_restored({"ufw": self.old}, {})
        with self.assertRaisesRegex(RuntimeError, "UFW"):
            fw.verify()

    def test_b02_early_and_web_only_repair_missing_hop_without_core_restart(self):
        self.store(self.live, "hop", self.hop)
        for extra in ({"challenge": {}}, dict(old=self.live.name, new="set-newstate", files=[],
                                               udp={}, installed=True, web_only=True)):
            self.pending.write_text(json.dumps(extra))
            with patch.object(fw, "nft_present", return_value=False), patch.object(fw, "run") as run, \
                    patch.object(fw, "nft_owned", return_value=True):
                d.rollback()
                run.assert_any_call("nft", "-f", "-", text=fw.nft_body(self.hop))
            for call in d.ctl.call_args_list:
                self.assertNotIn(svc.CORE, call.args)

    def test_b02_collision_retains_journal_and_disabled_is_noop(self):
        self.pending.write_text(json.dumps({"challenge": {}}))
        self.store(self.live, "hop", self.hop)
        self.mock(fw, "nft_present", return_value=True)
        self.mock(fw, "nft_owned", return_value=False)
        write = self.mock(fw, "run")
        with self.assertRaisesRegex(RuntimeError, "同名"):
            d.rollback()
        self.close.assert_not_called()
        (self.live / "hop.json").unlink()
        d.rollback()
        self.close.assert_called_once()
        write.assert_not_called()


class Management(Local):
    def save(self):
        for name, body in self.files().items():
            (self.live / name).write_bytes(body.encode())
        (self.live / "state.json").write_text(json.dumps({"settings": self.cfg, "credentials": self.cred}))

    def test_b04_idempotent_all_egresses_and_unavailable_service(self):
        self.mock(app, "read_state", return_value=(self.cfg, self.cred))
        self.mock(app, "check_egress")
        self.mock(svc, "health")
        self.mock(svc, "verify_web")
        self.mock(svc, "assert_loaded")
        active = self.mock(svc, "active", return_value=True)
        activate = self.mock(app, "activate")
        for family in p.EGRESS:
            self.cfg["egress"] = family
            self.save()
            before = copy.deepcopy(self.cred)
            app.execute(args("egress", family))
            self.assertEqual(before, self.cred)
        activate.assert_not_called()
        active.return_value = False
        with self.assertRaisesRegex(RuntimeError, "未运行"):
            app.execute(args("egress", family))
        active.return_value = True
        (self.live / "server.json").write_text("{}")
        with self.assertRaisesRegex(RuntimeError, "配置"):
            app.execute(args("egress", family))
        activate.assert_not_called()

    def test_b05_move_to_443_only_when_80_free(self):
        old = dict(self.cfg, challenge="tls", ports=dict(self.cfg["ports"], web=17777))
        self.mock(svc, "service_sockets", return_value={"mine"})
        self.mock(svc, "bindable", return_value=True)
        self.mock(svc, "reserved_ports", return_value=set())
        for busy in ((), (443,), (80,), (80, 443)):
            cfg = app.check_params(args("install", "--plan", "--port", "web=443"), old)
            with patch.object(svc, "proc_ports", return_value={("tcp", n): {"other"} for n in busy}):
                if busy:
                    with self.assertRaises(RuntimeError):
                        svc.preflight(cfg, old, {"web"})
                else:
                    svc.preflight(cfg, old, {"web"})
                    self.assertEqual(p.bindings(cfg)["tcp", 443], "web")
                    self.assertEqual(p.bindings(cfg)["tcp", 80], "acme")
                    self.assertEqual(p.bindings(cfg)["udp", 443], "hy2")
                    self.assertNotIn("challenge", cfg)
        cfg = copy.deepcopy(old)
        with patch.object(svc, "proc_ports", return_value={}):
            svc.preflight(cfg, old)
            self.assertEqual(cfg["challenge"], "tls")
            self.assertEqual(cfg["ports"]["web"], 17777)

    def test_b06_process_evidence_and_pid_race(self):
        self.save()
        self.set(svc, "UNITS", self.root)
        self.set(svc, "PROC", self.root / "proc")
        unit = svc.CORE
        (self.root / unit).write_text(svc.service(unit), encoding="utf-8")
        self.set(svc, "PYTHON", self.root / "python3")
        svc.PYTHON.touch()
        for i, name in enumerate(("sing-box", "hysteria"), 20):
            (self.root / name).touch()
            child = svc.PROC / str(i)
            child.mkdir(parents=True)
            (child / "exe").hardlink_to(self.root / name)
        for pid in ("10", "11"):
            proc = svc.PROC / pid
            loaded = proc / "root/run/credentials" / unit / "server.json"
            loaded.parent.mkdir(parents=True)
            (proc / "exe").hardlink_to(svc.PYTHON)
            (proc / "cmdline").write_bytes(f"python3\0-IB\0{svc.APP}/core.py\0run\0".encode())
            (proc / "task" / pid).mkdir(parents=True)
            (proc / "task" / pid / "children").write_text("20 21 ")
            loaded.write_bytes((self.live / "server.json").read_bytes())
        info = f"MainPID=11\nActiveState=active\nFragmentPath={self.root / unit}\nNeedDaemonReload=no\nDropInPaths=\n"
        output = self.mock(subprocess, "check_output", return_value=info)
        def check():
            return svc.runtime_state(unit, self.live, self.root)
        self.assertEqual(check()[0], "ok")
        loaded.write_text("other-private-identity")
        self.assertEqual(check(), ("stale", "credential"))
        self.assertNotIn("private", str(check()))
        loaded.write_bytes((self.live / "server.json").read_bytes())
        output.return_value = info + "DropInPaths=/some/override\n"
        self.assertEqual(check(), ("stale", "unit"))
        output.return_value = info.replace("=active", "=inactive")
        self.assertEqual(check()[0], "stopped")
        output.side_effect = [info, info.replace("=11", "=10")] * 2
        self.assertEqual(check()[0], "unknown")
        output.side_effect = PermissionError()
        self.assertEqual(check()[0], "unknown")
        output.side_effect, output.return_value = None, info
        (proc / "exe").unlink()
        (proc / "exe").touch()
        self.assertEqual(check(), ("stale", "binary"))

    def test_b09_address_format_and_policy_advice_sans_secrets(self):
        for change in ({"host": "new.test"}, {"host": "192.0.2.1"},
                       {"ports": dict(self.cfg["ports"], web=16443)}):
            notice = app.migration_notice(self.cfg, dict(self.cfg, **change))
            self.assertIn("重新导入", notice)
            self.assertIn("device url", notice)
            self.assertNotIn(self.cred["token"], notice)
        self.assertIn("无需", app.migration_notice(self.cfg, self.cfg))
        self.assertIn("刷新", app.migration_notice(self.cfg, dict(self.cfg, ads=False)))
        self.assertIn("刷新订阅", app.migration_notice(self.cfg, dict(self.cfg, naive=True, naive_port=14888)))

    def test_b09_compare_legacy_and_device_formats_and_native_actions(self):
        cfg = dict(self.cfg, nodes=["ss", "wg", "hy2"])
        next_cfg = dict(cfg, nodes=["ss", "wg"])
        msg = app.migration_notice(cfg, next_cfg)
        self.assertIn("本版仅提供 clash.yaml", msg)
        self.assertIn("其他旧订阅地址的设备需要重新导入", msg)
        self.assertIn("onevpn device url", msg)
        self.assertNotIn("重新导入 wg.conf", msg)
        self.assertIn("重新导入 wg.conf", app.migration_notice(cfg, dict(cfg, host="new.example.org")))
        self.assertNotIn("重新导入 wg.conf", app.migration_notice(cfg, dict(cfg, ports=dict(cfg["ports"], web=8081))))
        old = dict(cfg, naive=True, naive_port=14888)
        self.assertIn("请刷新订阅", app.migration_notice(old, cfg))
        self.assertIn("wg.conf 将停用", app.migration_notice(cfg, dict(cfg, nodes=["ovpn"])))
        self.assertIn("无需", app.migration_notice(cfg, dict(cfg, portal_previous=["other"])))

    def test_b09_previews_match_serializer_for_each_transport(self):
        from test_onevpn import example_keys
        cfg = dict(self.cfg, nodes=list(p.NODES))
        with patch.object(p, "keypair", side_effect=example_keys), \
                patch.object(p, "ovpn_identity", return_value={n: "sample" for n in
                             ("ca.crt", "client.crt", "server.crt", "client.key", "server.key", "wrap")}):
            cred = p.credentials(cfg["host"], None, nodes=p.NODES)
        for key in p.NODES:
            with self.subTest(key=key):
                current = dict(cfg, nodes=[key])
                _, web, docs = p.documents(current, cred, "certificate", "key")
                self.assertEqual(set(docs), {"clash.yaml"})
                routes = web["apps"]["http"]["servers"]["subscription"]["routes"]
                base = "/s/" + cred["token"] + "/"
                matches = [m["path"] for r in routes for m in r.get("match", [])
                           if any(path.startswith(base) and path.endswith((".yaml", ".txt", ".conf"))
                                  for path in m.get("path", []))]
                self.assertEqual(matches, [[base + "clash.yaml"]] * 2)
                self.assertEqual(routes[-1]["handle"][0]["status_code"], 404)
