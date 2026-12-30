"""Release regressions. All operating-system observations in unit tests use fixtures."""
import contextlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import bbr
import deployment
import kernel
import onevpn
import performance as pf
import profiles
import release
import services


class Limits(unittest.TestCase):
    def setUp(self):
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        self.root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        self.output = stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
        for key, path in (("PROC", "proc"), ("SYS", "sys"), ("STATE", "settings.json"), ("CONF", "sysctl.conf")):
            stack.enter_context(patch.object(pf, key, self.root/path))
        stack.enter_context(patch.object(pf, "custom", return_value=False))
        stack.enter_context(patch.object(subprocess, "run", return_value=SimpleNamespace(returncode=1, stdout=b"none\n")))
        stack.enter_context(patch.object(os, "access", return_value=True))
        stack.enter_context(patch.object(os, "statvfs", return_value=SimpleNamespace(f_flag=0), create=True))
        stack.enter_context(patch.object(os, "ST_RDONLY", 1, create=True))
        stack.enter_context(patch.object(deployment, "atomic", side_effect=lambda file, text, *a: file.write_bytes(text.encode())))
        self.cfg = {"nodes": ["hy2"]}
        self.old = dict(rmem_max=123456, wmem_max=456789)
        for name, path in pf.knobs().items():
            path.parent.mkdir(exist_ok=True, parents=True)
            path.write_text(str(self.old[name]))
        (pf.PROC/"meminfo").write_text("MemTotal: 2048000 kB\n")

    def test_apply_and_restore_twice(self):
        self.assertEqual(pf.plan(self.cfg)[0], self.old)
        self.assertTrue(pf.apply(self.old))
        self.assertEqual(pf.limits(), dict.fromkeys(pf.KEYS, 8 << 20))
        self.assertEqual(pf.saved(), self.old)
        self.assertFalse(pf.apply(pf.plan(self.cfg)[0]))
        pf.restore(preview=True)
        self.assertTrue(pf.CONF.exists())
        pf.restore()
        pf.restore()
        self.assertEqual(pf.limits(), self.old)
        self.assertFalse(pf.CONF.exists() or pf.STATE.exists())

    def test_no_protocol(self):
        self.assertFalse(pf.plan({"nodes": ["ss", "wg"]})[0])
        self.assertTrue(pf.plan({"nodes": ["tuic"]})[0])

    def test_higher_limit_survives(self):
        pf.set_value("rmem_max", 32 << 20)
        self.assertTrue(pf.apply(pf.plan(self.cfg)[0]))
        self.assertEqual(pf.saved(), {"wmem_max": self.old["wmem_max"]})
        pf.restore()
        self.assertEqual(pf.limits()["rmem_max"], 32 << 20)
        pf.set_value("wmem_max", pf.LIMIT)
        self.assertFalse(pf.plan(self.cfg)[0])

    def test_restricted_or_unknown(self):
        for kwargs in (dict(return_value=SimpleNamespace(returncode=0, stdout=b"lxc")),
                       dict(side_effect=FileNotFoundError)):
            with patch.object(subprocess, "run", **kwargs):
                self.assertFalse(pf.plan(self.cfg)[0])
        with patch.object(os, "statvfs", return_value=SimpleNamespace(f_flag=1)):
            self.assertFalse(pf.plan(self.cfg)[0])
        with patch.object(os, "access", return_value=False):
            self.assertFalse(pf.plan(self.cfg)[0])
        self.assertEqual(pf.limits(), self.old)

    def test_memory_limit(self):
        cap = pf.SYS/"fs/cgroup/memory.max"
        cap.parent.mkdir(parents=True)
        cap.write_text(str(256 << 20))
        self.assertFalse(pf.plan(self.cfg)[0])

    def test_missing_parameter(self):
        pf.knobs()["wmem_max"].unlink()
        self.assertFalse(pf.plan(self.cfg)[0])

    def test_admin_settings(self):
        with patch.object(pf, "custom", return_value=True):
            self.assertFalse(pf.plan(self.cfg)[0])
        pf.CONF.write_text("# admin")
        self.assertFalse(pf.plan(self.cfg)[0])
        pf.restore()
        self.assertEqual(pf.CONF.read_text(), "# admin")

    def test_admin_edited_file(self):
        self.assertTrue(pf.apply(self.old))
        pf.CONF.write_text("# custom")
        pf.restore()
        self.assertEqual(pf.CONF.read_text(), "# custom")
        self.assertEqual(pf.limits(), dict.fromkeys(pf.KEYS, pf.LIMIT))

    def test_admin_runtime_value(self):
        self.assertTrue(pf.apply(self.old))
        pf.set_value("rmem_max", 98765)
        self.assertFalse(pf.plan(self.cfg)[0])
        pf.restore()
        self.assertEqual(pf.limits(), dict(self.old, rmem_max=98765))

    def test_unwritable_config(self):
        def write(file, data, *args):
            if file == pf.CONF:
                raise PermissionError()
            file.write_text(data)
        with patch.object(deployment, "atomic", side_effect=write):
            self.assertFalse(pf.apply(self.old))
        self.assertEqual(pf.limits(), self.old)
        self.assertFalse(pf.STATE.exists())

    def test_partial_apply_is_undone(self):
        real = pf.set_value

        def write(key, value):
            if key == "wmem_max" and value == pf.LIMIT:
                raise OSError("read only")
            real(key, value)
        with patch.object(pf, "set_value", side_effect=write):
            self.assertFalse(pf.apply(self.old))
        self.assertEqual(pf.limits(), self.old)
        self.assertFalse(pf.STATE.exists() or pf.CONF.exists())

    def test_external_change_before_apply(self):
        pf.set_value("rmem_max", 98765)
        self.assertFalse(pf.apply(self.old))
        self.assertEqual(pf.limits(), dict(self.old, rmem_max=98765))


class Diagnostics(unittest.TestCase):
    def setUp(self):
        self.stack = contextlib.ExitStack()
        self.addCleanup(self.stack.close)
        folder = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        self.stack.enter_context(patch.object(pf, "PROC", folder))
        self.stack.enter_context(patch.object(pf, "SYS", folder))
        self.stack.enter_context(patch.object(deployment, "JOURNAL", folder / "pending.json"))
        self.out = self.stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
        (folder/"net").mkdir()
        (folder/"net/snmp").write_text("Tcp: unused\nUdp: " + " ".join(pf.FIELDS) + "\nUdp: 1 2 3 4 5 6\n")

    def test_ipv6_absent(self):
        current = pf.counters()
        self.assertEqual(list(current["Udp"].values()), [1, 2, 3, 4, 5, 6])
        self.assertEqual(set(current["Udp6"].values()), {None})

    def test_ipv6_names(self):
        (pf.PROC/"net/snmp6").write_text("Ip6InReceives 6000\nUdp6RcvbufErrors 67\nUdp6NoPorts 7\n")
        self.assertEqual(pf.counters()["Udp6"]["RcvbufErrors"], 67)
        self.assertEqual(pf.counters()["Udp6"]["NoPorts"], 7)

    def test_reset_and_reboot(self):
        a, b = pf.counters(), pf.counters()
        b["Udp"].update(RcvbufErrors=0, SndbufErrors=7)
        change = pf.delta(("boot", a), ("boot", b))
        self.assertIsNone(change["Udp"]["RcvbufErrors"])
        self.assertEqual(change["Udp"]["SndbufErrors"], 2)
        for boot in ("", "new"):
            self.assertIsNone(pf.delta(("boot", a), (boot, b))["Udp"]["SndbufErrors"])

    def test_passive_sample_no_double_count(self):
        a, b = pf.counters(), pf.counters()
        b["Udp"].update(InErrors=4, RcvbufErrors=5)
        with patch.object(pf, "sample", side_effect=[("boot", a), ("boot", b)]), \
             patch.object(pf, "saved", return_value={}), patch.object(pf.time, "sleep"), patch.object(pf, "run") as cmd:
            pf.diagnose({}, 1)
            cmd.assert_not_called()
        self.assertIn("InErrors=1", self.out.getvalue())
        self.assertIn("RcvbufErrors=1", self.out.getvalue())
        self.assertIn("检测到问题", self.out.getvalue())
        self.assertIn("无法确认", self.out.getvalue())
        self.assertNotIn("%", self.out.getvalue())

    def test_missing_tools(self):
        with patch.object(subprocess, "run", side_effect=FileNotFoundError):
            pf.devices()
            pf.sockets(dict(nodes=["tuic"], ports={"tuic": 8443}))
        self.assertIn("未确认", self.out.getvalue())

    def test_multiple_routes_read_only(self):
        def info(*cmd):
            if cmd[0] == "ip":
                return json.dumps([{"dev":"lab0"}, {"nexthops":[{"dev":"lab1"}]}])
            if cmd[0] == "ethtool":
                self.assertEqual(cmd[1], "-k")
                return "tx-udp-segmentation: off [fixed]\ngeneric-receive-offload: on"
            return ""
        with patch.object(pf, "run", side_effect=info):
            pf.devices()
        for term in ("lab0", "lab1", "关闭，固定", "已开", "未确认"):
            self.assertIn(term, self.out.getvalue())

    def test_non_root_read_only_queries(self):
        with patch.object(onevpn, "read_state", side_effect=PermissionError), \
             patch.object(pf, "record", side_effect=PermissionError), \
             patch.object(onevpn, "network_status"), patch.object(pf, "status") as status, \
             patch.object(onevpn, "setup_dirs") as create, patch.object(pf, "apply") as apply, \
             patch.object(sys, "argv", ["onevpn", "performance"]):
            onevpn.main()
            status.assert_called_once_with({}, pf.UNKNOWN)
            create.assert_not_called()
            apply.assert_not_called()

    def test_congestion_evidence(self):
        for algo, raw, expected in [("cubic", "", "未使用"), ("bbr", "1", "1"), ("bbr", "3", "3"), ("bbr", "", "?")]:
            with patch.object(bbr, "current", return_value=algo), patch.object(kernel, "text", return_value=raw), \
                 patch.object(kernel, "run", side_effect=FileNotFoundError), patch("builtins.open", side_effect=PermissionError), \
                 patch.object(pf, "devices"), patch.object(pf, "saved", return_value={}), \
                 contextlib.redirect_stdout(io.StringIO()) as out:
                pf.status({}, "否")
            self.assertIn(f"TCP {algo} BBR 版本 {expected}", out.getvalue())


class Update(unittest.TestCase):
    def test_previews_match_installation(self):
        for original in [profiles.LITE, profiles.NODES, ("hy2", "reality", "trojan", "ss"), ("wg", "ss"),
                         ("hy2", "reality", "snell", "ss"),
                         ("reality", "hy2", "trojan", "anytls", "tuic", "snell", "ss")]:
            old = dict(host="onevpn.test", nodes=list(original), ports=dict(profiles.PORTS, web=7443),
                       egress="ipv6", cert="/local/cert", key="/local/key")
            for flags, want in [([], original), (["--mode", "lite"], profiles.LITE),
                                (["--mode", "full"], profiles.NODES), (["--only", "wg"], ["wg"])]:
                for mode in (["--plan"], []):
                    args = onevpn.parser().parse_args(["install", *mode, *flags])
                    with patch.object(sys.stdin, "isatty", return_value=False):
                        expected = dict(old, nodes=list(want))
                        if "full" in flags:
                            expected["naive"] = True
                        self.assertEqual(onevpn.check_params(args, old), expected)

    def test_limited_preview(self):
        with patch.object(onevpn.fw, "pending", side_effect=AssertionError("private firewall record")), \
             patch.object(os, "geteuid", return_value=1001, create=True), patch.object(sys, "platform", "linux"), \
             patch.object(onevpn, "read_state") as state, patch.object(services, "preflight") as ports, \
             patch.object(release, "install_bins") as install, contextlib.redirect_stdout(io.StringIO()) as out, \
             patch.object(bbr, "current", return_value="cubic"):
            onevpn.execute(onevpn.parser().parse_args(["install","--plan"]))
            state.assert_not_called()
            ports.assert_not_called()
            install.assert_not_called()
            self.assertIn("未读取已有安装", out.getvalue())

    def test_trial_kernel_blocks_upgrade(self):
        with patch.object(onevpn.fw, "pending", return_value=False), \
             patch.object(kernel, "read_state", return_value={"phase":"trial"}), \
             patch.object(onevpn, "read_state", return_value=({}, {})), patch.object(release, "install_bins") as bins:
            with self.assertRaisesRegex(RuntimeError, "试启动"):
                onevpn.execute(onevpn.parser().parse_args(["install", "--no-bbr"]))
            bins.assert_not_called()

    def test_explicit_opt_in(self):
        for flag, want in [([],False), (["--no-udp-tuning"], False), (["--udp-tuning","--no-bbr"], True)]:
            self.assertEqual(onevpn.parser().parse_args(["install", *flag]).udp_tuning, want)

    def test_dual_native_and_shadowrocket(self):
        self.assertEqual(profiles.resolvers("dual"), profiles.PROXY_DNS + profiles.PROXY_DNS6)
        cred = {"wg_client":{"private":"sample"}, "wg_server":{"public":"sample"}, "wg_psk":"sample",
                "ovpn": {k:"sample" for k in ("ca.crt","client.crt","client.key","wrap")}}
        for family in profiles.EGRESS:
            cfg = dict(host="onevpn.test", nodes=["wg","ovpn"], ports=profiles.PORTS, egress=family)
            native = profiles.native_files(cfg, cred)
            self.assertEqual("dhcp-option DNS6 " in native["client.ovpn"], family != "ipv4")
            self.assertEqual("dhcp-option DNS " in native["client.ovpn"], family != "ipv6")
            self.assertEqual("2606:4700:" in native["wg.conf"], family != "ipv4")
            self.assertEqual("1.1.1.1" in native["wg.conf"], family != "ipv6")
            dns = profiles.server_dns(family)
            self.assertEqual({s["tag"] for s in dns["servers"]}, {r["server"] for r in dns["rules"]
                                                                  if r["action"] == "evaluate"})

    def test_never_promote_unverified_archive(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            live = root/"live"
            live.mkdir()
            (live/"sing-box").write_bytes(b"old")
            with patch.object(release.platform, "machine", return_value="x86_64"), \
                 patch.object(release, "digest", return_value="bad"), \
                 contextlib.redirect_stdout(io.StringIO()), self.assertRaisesRegex(RuntimeError, "SHA-256"):
                release.install_bins(root/"candidate", root, reuse=live)
            self.assertEqual((live/"sing-box").read_bytes(), b"old")
