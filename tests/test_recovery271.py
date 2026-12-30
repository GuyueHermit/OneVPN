"""Independent recovery stages, time budgets, uncertain state and network ownership."""
from contextlib import redirect_stderr
import io
import json
import os
from pathlib import Path
import subprocess
import time
from unittest.mock import patch

import deployment as d
import doctor
import exposure as fw
import onevpn as app
import performance
import profiles as p
import renewal
import services as svc
from test_v255 import Local


class Recovery(Local):
    def setUp(self):
        super().setUp()
        self.stack.enter_context(redirect_stderr(io.StringIO()))
        self.mock(d, "current", return_value=self.live.name)
        self.switch = self.mock(d, "switch_to")
        self.ctl = self.mock(d, "ctl")
        self.health = self.mock(d, "old_health", return_value=True)
        self.close = self.mock(d, "close")
        self.base = dict(old=self.live.name, new="set-12345678", files=[], udp={}, installed=True)

    def test_revocation_never_switches_back_even_after_core_failure(self):
        new = self.root / self.base["new"]
        new.mkdir()
        file = new / "state.json"
        file.write_bytes(b"new")
        log = dict(self.base, revocation=d.snapshot(new), baseline=d.snapshot(self.live))
        self.pending.write_text(json.dumps(log))
        def fail_core(*args):
            if args == ("restart", svc.CORE):
                raise subprocess.CalledProcessError(1, [])
        self.ctl.side_effect = fail_core
        with self.assertRaisesRegex(RuntimeError, "停用决定"):
            d.recover()
        self.switch.assert_called_once_with(new)
        self.ctl.assert_any_call("restart", svc.WEB)
        self.close.assert_not_called()
        self.ctl.side_effect = None
        d.current.return_value = new.name
        file.write_bytes(b"external")
        with self.assertRaisesRegex(RuntimeError, "撤销目标"):
            d.recover()
        file.write_bytes(b"new")
        self.assertTrue(d.recover())
        self.close.assert_called_once()
        self.switch.assert_called_once_with(new)

    def test_revocation_gates_old_set_until_switch_then_repairs_hop_only_across_boot(self):
        new = self.root / self.base["new"]
        new.mkdir()
        (new/"state.json").write_bytes(b"desired")
        log = dict(self.base, revocation=d.snapshot(new), baseline=d.snapshot(self.live), boot="before")
        self.set(d, "GUARD", self.root/"onevpn-recover.service")
        self.mock(d, "sync")
        boot = self.mock(performance, "boot_id", return_value="after")
        restore = self.mock(fw, "reconcile_hop", side_effect=RuntimeError("foreign"))
        marker = self.tx / "revoking"
        for name in (svc.WEB, svc.CORE):
            unit = svc.service(name)
            self.assertIn(f"ConditionPathExists=|!{self.root}/.transaction/revoking", unit)
            self.assertIn(f"ConditionPathExists=|!{self.root}/.transaction/pending.json", unit)
            self.assertIn(f"ConditionPathExists=!{self.root}/removal.json", unit)
        steps = []
        original = d.atomic
        def record(path, *args):
            if path == self.pending:
                self.assertEqual(marker.read_text(), new.name)
            original(path, *args)
        self.set(d, "atomic", record)
        d.arm(log)
        def switch(target):
            self.assertEqual(target, new)
            self.assertTrue(marker.exists() and self.pending.exists())
            d.current.return_value = target.name
            steps.append("switch")
        def restart(action, *args):
            if action == "restart" and args[0] in (svc.CORE, svc.WEB):
                self.assertFalse(marker.exists())
                self.assertEqual(d.current(), new.name)
                steps.append(args[0])
        self.switch.side_effect = switch
        self.ctl.side_effect = restart
        with self.assertRaisesRegex(RuntimeError, "HY2"):
            d.recover()
        self.assertEqual(steps, ["switch", svc.CORE, svc.WEB])
        self.close.assert_not_called()
        self.assertTrue(self.pending.exists())
        restore.side_effect = None
        d.recover()
        self.close.assert_called_once()
        self.assertEqual(restore.call_count, 2)
        self.switch.assert_called_once()
        boot.return_value = "before"
        d.restore_hop(log, reboot_only=True)
        self.assertEqual(restore.call_count, 2)

    def test_independent_failure_keeps_core_recoverable_and_journal_private(self):
        prior, next_state = {"ufw": {"9000/tcp": "OneVPN-1234567812345678"}}, {}
        log = dict(self.base, udp={"key": "synthetic"}, network=[prior, next_state])
        self.pending.write_text(json.dumps(log))
        undo = self.mock(performance, "undo", return_value=False)
        transition = self.mock(fw, "transition", side_effect=OSError(28, "private-fault-marker"))
        verify = self.mock(fw, "verify_restored", side_effect=RuntimeError("not restored"))
        with self.assertRaisesRegex(RuntimeError, "UDP 参数、网络规则、网络核验"):
            d.recover()
        self.assertNotIn("private-fault-marker", self.pending.read_text())
        state = json.loads(self.pending.read_text())["recovery"]
        self.assertEqual(state["服务与运行凭据"], "ok")
        self.assertEqual(state["网络规则"], "OSError")
        self.switch.assert_called_once_with(self.live)
        self.health.assert_called_once()
        self.close.assert_not_called()
        undo.return_value = True
        transition.side_effect = verify.side_effect = None
        self.health.side_effect = PermissionError(13, "read only")
        with self.assertRaisesRegex(RuntimeError, "服务与运行凭据"):
            d.recover()
        self.health.side_effect = None
        self.assertTrue(d.recover())
        self.close.assert_called_once()

    def test_file_conflict_stops_before_any_replace_and_still_undoes_tuning(self):
        changed = []
        for key in ("external", "normal"):
            target = self.root / key
            target.write_bytes(b"new")
            changed.append(dict(target=str(target), staged="unused", before=None, after=d.fingerprint(target)))
        self.pending.write_text(json.dumps(dict(self.base, files=changed, udp={"key": "test"})))
        (self.root / "external").write_bytes(b"other")
        undo = self.mock(performance, "undo")
        with self.assertRaisesRegex(RuntimeError, "外部修改"):
            d.recover()
        self.assertEqual((self.root / "normal").read_bytes(), b"new")
        self.assertEqual((self.root / "external").read_bytes(), b"other")
        self.switch.assert_not_called()
        self.ctl.assert_not_called()
        undo.assert_called_once()
        self.close.assert_not_called()

    def test_same_boot_missing_table_and_foreign_table(self):
        self.mock(fw, "load", return_value={"hop": {"port": 1234}})
        boot = self.mock(performance, "boot_id", return_value="old")
        present = self.mock(fw, "nft_present", return_value=False)
        owned = self.mock(fw, "nft_owned", return_value=False)
        reconcile = self.mock(fw, "reconcile_hop")
        for state in ("missing", "conflict", "unknown"):
            present.return_value = state != "missing"
            present.side_effect = PermissionError() if state == "unknown" else None
            d.restore_hop(dict(boot="old", drift={"hop": state}))
            reconcile.assert_not_called()
        present.side_effect = None
        with self.assertRaisesRegex(RuntimeError, "不一致"):
            d.restore_hop(dict(boot="old", drift={"hop": "missing"}))
        owned.return_value = True
        d.restore_hop(dict(boot="old", drift={}))
        reconcile.assert_called_once()
        boot.return_value = "new"
        d.restore_hop(dict(boot="old", drift={"hop": "missing"}))
        self.assertEqual(reconcile.call_count, 2)
        boot.return_value = ""
        with self.assertRaisesRegex(RuntimeError, "无法确认"):
            d.restore_hop(dict(boot="old", drift={"hop": "missing"}))

    def test_start_budget_scoped_to_each_restart_and_its_socket(self):
        self.set(d, "GUARD", self.root/d.GUARD.name)
        socket = self.root/svc.DOWNLOAD_SOCKET
        for present in (False, True):
            if present:
                socket.write_text(svc.service_files()[socket.name])
            self.ctl.reset_mock()
            d.restart_managed(svc.WEB)
            self.assertEqual([c.args for c in self.ctl.call_args_list], [
                ("reset-failed", svc.WEB, *([svc.DOWNLOAD_SOCKET] if present else [])), ("restart", svc.WEB)])
        self.ctl.reset_mock()
        d.restart_managed(svc.CORE)
        self.assertEqual([c.args for c in self.ctl.call_args_list], [
            ("reset-failed", svc.CORE), ("restart", svc.CORE)])
        for bad in ((), (svc.RENEW,), ("foreign.service",), (svc.WEB, "foreign.service")):
            with self.assertRaises(ValueError):
                d.restart_managed(*bad)
        self.ctl.reset_mock()
        self.ctl.side_effect = [subprocess.CalledProcessError(1, []), subprocess.CalledProcessError(2, [])]
        with self.assertRaises(subprocess.CalledProcessError) as error:
            d.restart_managed(svc.WEB)
        self.assertEqual(error.exception.returncode, 2)
        self.assertEqual(self.ctl.call_count, 2)

    def test_absent_transaction_guard_can_have_a_stale_systemd_failure(self):
        import removal
        self.set(removal, "UNITS", self.root)
        base = dict(ActiveState="failed", LoadState="not-found", NeedDaemonReload="no",
                    FragmentPath="", DropInPaths="")
        def inspect(name=d.GUARD.name, code=0, **changed):
            info = "\n".join(k+"="+v for k, v in {**base, **changed}.items())
            with patch.object(removal.subprocess, "run", return_value=subprocess.CompletedProcess(
                    [], code, stdout=info)) as show:
                removal.inspect_units([name])
                self.assertEqual(show.call_count, 1)
                self.assertEqual(show.call_args.args[0][:3], ["systemctl", "show", name])
        inspect()
        for changed in (dict(ActiveState="active"), dict(NeedDaemonReload="yes"), dict(LoadState="masked"),
                        dict(FragmentPath="/etc/other.service"), dict(code=1), dict(name=svc.CORE),
                        dict(DropInPaths="/nonexistent/other.conf")):
            with self.assertRaises(RuntimeError):
                inspect(**changed)
        (self.root/d.GUARD.name).write_text("foreign")
        with self.assertRaises(RuntimeError):
            inspect()
        path = self.root/(d.GUARD.name+".d")
        path.mkdir()
        (self.root/d.GUARD.name).unlink()
        (path/"other.conf").write_text("[Service]\nCPUQuota=12.5%\n")
        with self.assertRaises(RuntimeError):
            inspect()

    def test_reload_filters_resource_limits_only(self):
        directory = self.root / "test.service.d"
        directory.mkdir()
        file = directory / "limits.conf"
        for line, expected in (("MemoryMax=100M", True), ("LimitNOFILE=50000", True),
                               ("CPUQuota=12.5%", True), ("MemoryHigh=infinity", True),
                               ("Environment=foo=bar", False), ("ExecStart=", False),
                               ("MemoryHigh=1M\\\nExecStart=/bin/other", False),
                               ("MemoryHigh=1M\n[Install]\nWantedBy=test.target", False),
                               ("LoadCredential=server.json:/tmp/file", False), ("User=nobody", False)):
            file.write_text("[Service]\n" + line + "\n")
            self.assertEqual(svc.resource_limits(file), expected, line)
        if os.name == "posix":
            file.write_text("[Service]\nMemoryMax=512M\n")
            file.chmod(0o666)
            self.assertFalse(svc.resource_limits(file))

    def test_port_direction_destination_range_and_scoped_ownership(self):
        tag, key = "OneVPN-123456789abcdef0", "8443/tcp"
        unrelated = ["allow out 8443/tcp", "route allow proto tcp to any port 8443",
                     "allow from 10.0.0.0/8 port 8443 to any port 22 proto tcp",
                     "deny in on tun1 to any port 8442:8444 proto udp",
                     "allow 8442,8444:8447/tcp", "deny 22 comment '8443/tcp'"]
        scoped = ["deny in on eth0 from 10.0.0.0/8 to any port 8443 proto tcp",
                  "allow 8442:8444/tcp", "limit in on eth1 to any port 8443", "allow 8443",
                  "allow from 192.0.2.0/24 to any port 8443 proto tcp"]
        lines = ["ufw " + x for x in unrelated + scoped]
        self.assertEqual(fw.matches(lines, key), ["ufw " + x for x in scoped])
        grant = f"ufw allow {key} comment '{tag}'"
        self.assertTrue(fw.owned(lines + [grant], key, tag))
        self.assertFalse(fw.owned(lines + [grant] * 2, key, tag))
        for missing in ({"IPv4"}, {"IPv6"}, {"IPv4", "IPv6"}):
            seen = fw.UfwSnapshot([grant], {x: set() if x in missing else {key} for x in ("IPv4", "IPv6")})
            with self.assertRaisesRegex(RuntimeError, "未加载"):
                fw.require_loaded(seen, key)
            with patch.object(fw, "ufw_state", return_value=seen):
                result = fw.drift({"ufw": {key: tag}})["ufw:" + key]
                self.assertEqual(set(result.removeprefix("unloaded-").split("+")), missing)
        with patch.object(fw, "inspect_ufw", side_effect=PermissionError()):
            self.assertEqual(fw.drift({"ufw": {key: tag}}, readonly=True), {"ufw": "unknown"})


class Evidence(Local):
    def test_unknown_is_partial_but_positive_mismatch_always_raises(self):
        for reason in ("changed", "access"):
            with patch.object(svc, "runtime_state", return_value=("unknown", reason)):
                self.assertFalse(svc.assert_loaded(strict=False))
                with self.assertRaises(RuntimeError):
                    svc.assert_loaded()
        with patch.object(svc, "runtime_state", return_value=("stale", "credential")):
            with self.assertRaises(RuntimeError):
                svc.assert_loaded(strict=False)
        with patch.object(svc, "runtime_state", return_value=("ok", "match")):
            self.assertTrue(svc.assert_loaded(strict=False))

    def test_device_timeout_counts_and_context(self):
        self.mock(app, "live_pem", return_value=self.pem)
        self.mock(app.ssl, "create_default_context")
        self.cred["devices"] = {str(i): p.new_device(i+3) for i in range(8)}
        p.credentials(self.cfg["host"], None, nodes=self.cfg["nodes"], existing=self.cred)
        checks = []

        def slow(cfg, token, docs, *, invalid, context):
            checks.append((token, invalid))
            limit = svc.remaining(2, "fixture")
            if token == self.cred["devices"]["0"]["token"]:
                time.sleep(limit+.01)
                svc.remaining(1, "fixture")

        with svc.health_budget(.4), patch.object(svc, "verify_web", side_effect=slow):
            start = time.monotonic()
            with self.assertRaisesRegex(RuntimeError, "超时，已核对 7/8"):
                app.verify_devices(self.cfg, self.cred)
            self.assertLess(time.monotonic()-start, 1.5)
        self.assertEqual(sorted(checks), sorted((v["token"], False) for v in self.cred["devices"].values()))
        self.assertEqual(svc.remaining(120, "restored"), 120)

    def test_whole_check_budget_rejects_late_success_and_keeps_useful_failure(self):
        self.mock(svc, "web_evidence")
        self.mock(svc, "service_sockets", return_value=set())
        self.mock(svc, "proc_ports", return_value={})
        self.mock(svc, "bindings", return_value={})
        self.mock(svc, "assert_loaded", return_value=True)
        now = self.mock(time, "monotonic", return_value=1000)

        def late(*a, **kw):
            now.return_value += 2

        with patch.object(svc, "https_health", side_effect=late):
            with self.assertRaisesRegex(TimeoutError, "总时限"):
                svc.health({}, "test", seconds=1)
        with patch.object(svc, "https_health", side_effect=RuntimeError("订阅异常")):
            with self.assertRaisesRegex(RuntimeError, "订阅异常"):
                svc.health({}, "test", seconds=.3)

    def test_renewal_windows_and_no_clock_base(self):
        stamp = 1900000000
        clock = self.mock(time, "time", return_value=stamp)
        up = self.mock(renewal, "uptime", return_value=3600)
        self.mock(renewal, "service_result", return_value="ok")
        self.mock(app, "live_pem", return_value=self.pem)
        self.mock(app, "expiry", return_value="expires")
        expiry = self.mock(renewal.ssl, "cert_time_to_seconds", return_value=stamp+49*3600)
        self.assertEqual(doctor.history(app, self.cfg)[0], "unknown")
        self.assertIn("无法确认时效", renewal.report(self.root, self.cfg, "expires", svc.RENEW))
        renewal.mark_start(self.root, self.cfg)
        self.assertEqual(renewal.freshness(self.root, self.cfg, {}), "first")
        for seconds, expected in [(48*3600-1, "warn"), (48*3600, "warn"), (48*3600+1, "pass")]:
            expiry.return_value = stamp + seconds
            self.assertEqual(doctor.history(app, self.cfg)[0], expected)
        for age, expected in ((-61, "clock"), (23400, "first"), (23401, "overdue"),
                              (45000, "overdue"), (45001, "severe")):
            clock.return_value = stamp + age
            self.assertEqual(renewal.freshness(self.root, self.cfg, {}), expected)
        up.return_value = 899
        self.assertEqual(renewal.freshness(self.root, self.cfg, {}), "catchup")
        (self.root / "renewal-start.json").write_text("bad")
        self.assertIn("无法读取", renewal.report(self.root, self.cfg, "expires", svc.RENEW))
        with patch.object(d, "atomic", side_effect=PermissionError()), redirect_stderr(io.StringIO()):
            with self.assertRaisesRegex(RuntimeError, "记录未保存"):
                with renewal.track(self.root, lambda: (self.cfg, self.cred)):
                    pass
        with renewal.track(self.root, lambda: (self.cfg, self.cred)):
            pass
        record = renewal.read(self.root, self.cfg)
        self.assertEqual(renewal.freshness(self.root, self.cfg, record), "fresh")

    def test_any_openvpn_certificate_can_be_first_to_expire(self):
        keys = ("ca.crt", "server.crt", "client.crt")
        stamp = 1900000000
        self.mock(time, "time", return_value=stamp)
        self.mock(app, "expiry", side_effect=lambda t: t)
        identity = {k: k for k in keys}
        identity["rotated"] = stamp - 100
        for chosen in keys:
            for days, expected in ((8, "pass"), (7, "warn"), (1, "warn"), (0, "fail")):
                with patch.object(app.ssl, "cert_time_to_seconds",
                                  side_effect=lambda name: stamp + 86400*(days if name == chosen else 30)):
                    status, msg = app.ovpn_status(identity)
                self.assertEqual(status, expected)
                for word in ("CA", "客户端", "服务端", "最近轮换", "client.ovpn"):
                    self.assertIn(word, msg)
        self.assertEqual(app.ovpn_status({})[0], "unknown")
