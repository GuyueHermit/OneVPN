"""No live bootloader or network changes. Exercise the kernel policy and first boot states."""
import contextlib
import gzip
import io
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
from email.utils import formatdate

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import kernel

OLD = "6.1.0-cloud-amd64"
NEW = "6.18.1-x64v2-xanmod1"
GRUB = f"""set default="0"
set boot_once=true
save_env next_entry
menuentry 'OS' {{
    linux /boot/vmlinuz-{OLD} root=UUID=abcd console=ttyS0 ro
    initrd /boot/initrd.img-{OLD}
}}
source $prefix/custom.cfg"""


class KernelTests(unittest.TestCase):
    def setUp(self):
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        for key, path in (("GRUB", root), ("CUSTOM", root / "custom.cfg"), ("STATE", root / "kernel.json")):
            stack.enter_context(patch.object(kernel, key, path))
        (root / "grub.cfg").write_text(GRUB)
        stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
        stack.enter_context(patch.object(kernel.os, "sync", create=True))
        stack.enter_context(patch.object(kernel.os, "getuid", return_value=0, create=True))
        stack.enter_context(patch.object(kernel, "atomic", side_effect=lambda p, s: p.write_text(s)))
        self.run = stack.enter_context(patch.object(kernel, "run", return_value="enabled"))
        self.env = stack.enter_context(patch.object(kernel, "grub_env", return_value={}))
        self.boot = stack.enter_context(patch.object(kernel, "boot_id", return_value="previous"))
        self.release = stack.enter_context(patch.object(kernel.platform, "release", return_value=OLD))
        self.login = stack.enter_context(patch.object(kernel, "remote_login", return_value=False))
        self.healthy = stack.enter_context(patch.object(kernel, "healthy"))

    def trial(self):
        self.env.side_effect = [{}, {"next_entry": kernel.ENTRY}]
        kernel.arm(NEW, GRUB)
        self.env.side_effect = None
        self.assertEqual(kernel.read_state()["phase"], "trial")
        self.assertNotIn(kernel.DEFAULT, kernel.CUSTOM.read_text())
        self.run.assert_any_call("grub-reboot", kernel.ENTRY)
        self.release.return_value = NEW
        self.boot.return_value = "trial"

    def test_v3_requires_real_version(self):
        for raw, expected in (("3", "3"), ("1", "1"), ("3.1", "?"), ("", "?")):
            with patch.object(kernel, "text", return_value=raw), patch("builtins.open", side_effect=OSError), \
                 patch.object(kernel, "optional", return_value=""):
                self.assertEqual(kernel.version(), expected)

    def test_default_offer_only_for_new_interactive_installs(self):
        with patch.object(kernel, "status"), patch.object(kernel, "install") as install, \
             patch.object(kernel, "version", return_value="1") as version:
            kernel.offer("system", True)
            kernel.offer("auto", False)
            install.assert_not_called()
            kernel.offer("auto", True)
            install.assert_called_once_with(True)
            kernel.offer("v3", False)
            install.assert_called_with(False)
            install.reset_mock()
            version.return_value = "3"
            kernel.offer("auto", True)
            install.assert_not_called()

    def test_menu_needs_consent(self):
        with patch.object(kernel.sys.stdin, "isatty", return_value=True), \
             patch.object(kernel, "preflight", return_value=("bookworm", GRUB)), \
             patch("builtins.input", side_effect=["2", "", "1", "n"]) as answer, \
             patch.object(kernel, "download") as download:
            kernel.install(True)
            kernel.install(True)
            kernel.install(True)
            self.assertEqual(answer.call_count, 4)
            download.assert_not_called()

    def test_install_without_tty_cannot_arm_or_download(self):
        with patch.object(kernel.sys.stdin, "isatty", return_value=False), \
             patch.object(kernel, "download") as download, patch.object(kernel, "arm") as arm:
            with self.assertRaisesRegex(RuntimeError, "交互确认"):
                kernel.install(False)
            download.assert_not_called()
            arm.assert_not_called()

    def test_preflight_rejects_container_and_arm64(self):
        with patch.object(kernel.sys, "platform", "linux"), patch.object(kernel, "distro", return_value="bookworm"), \
             patch.object(kernel.platform, "machine", return_value="aarch64") as machine, \
             patch.object(kernel, "optional", return_value="lxc"):
            with self.assertRaisesRegex(RuntimeError, "AMD64"):
                kernel.preflight()
            machine.return_value = "x86_64"
            with self.assertRaisesRegex(RuntimeError, "KVM"):
                kernel.preflight()
            self.run.assert_not_called()

    def test_key_or_signature_mismatch_stops_before_packages(self):
        def fake(url, path, limit):
            path.write_text("key\n\nQQ==\n=1234\n")

        with patch.object(kernel, "fetch", side_effect=fake), patch.object(kernel, "packages") as packages:
            with self.assertRaisesRegex(RuntimeError, "公钥"):
                kernel.download(kernel.GRUB, "bookworm")
            self.run.assert_not_called()
            with patch.object(kernel, "KEY_SHA", kernel.sha(kernel.GRUB / "archive.asc")):
                with self.assertRaisesRegex(RuntimeError, "签名"):
                    kernel.download(kernel.GRUB, "bookworm")
            packages.assert_not_called()

    def test_protect_pending_kernel_during_uninstall(self):
        self.trial()
        with self.assertRaisesRegex(RuntimeError, "待确认"):
            kernel.check_uninstall()
        kernel.command("rollback", True)
        kernel.check_uninstall()

    def test_modified_menu_not_deleted(self):
        self.trial()
        kernel.CUSTOM.write_text("other")
        with self.assertRaises(RuntimeError):
            kernel.command("rollback", True)
        self.assertEqual(kernel.CUSTOM.read_text(), "other")

    def test_preserve_root_and_console_refuse_mismatched_entry(self):
        result = kernel.entry(GRUB, OLD, NEW)
        self.assertIn("root=UUID=abcd console=ttyS0 ro panic=20", result)
        self.assertIn(f"/boot/onevpn/{NEW}/initrd.img", result)
        for bad in (GRUB.replace("custom.cfg", "other.cfg"), GRUB.replace(OLD, "unknown"),
                    GRUB.replace("boot_once", "other"), GRUB.replace('default="0"', 'default="1"')):
            with self.assertRaises(RuntimeError):
                kernel.entry(bad, OLD, NEW)

    def test_signed_metadata_wrong_release_and_tamper(self):
        path = kernel.GRUB / "Packages.gz"
        pkg = "linux-image-" + NEW
        path.write_bytes(gzip.compress(("Package: linux-xanmod-x64v2\nArchitecture: amd64\nDepends: "
                                       + pkg + "\n\nPackage: " + pkg + "\nArchitecture: amd64\n").encode()))
        index = (f"Codename: bookworm\nDate: {formatdate(usegmt=True)}\n"
                 f" {kernel.sha(path)} {path.stat().st_size} main/binary-amd64/Packages.gz")
        self.assertEqual(kernel.packages(index, "bookworm", path)[0], NEW)
        with self.assertRaises(RuntimeError):
            kernel.packages(index, "trixie", path)
        path.write_bytes(path.read_bytes() + b"!")
        with self.assertRaises(RuntimeError):
            kernel.packages(index, "bookworm", path)

    def test_boot_not_committed_before_health_and_login(self):
        self.trial()
        with patch.object(kernel, "text", return_value="45.0 22.0"):
            kernel.guard()
            self.healthy.assert_not_called()
            self.login.return_value = True
            self.healthy.side_effect = RuntimeError("unhealthy")
            with self.assertRaisesRegex(RuntimeError, "unhealthy"):
                kernel.guard()
            self.assertNotIn(kernel.DEFAULT, kernel.CUSTOM.read_text())
            self.healthy.side_effect = None
            kernel.guard()
            self.assertEqual(kernel.read_state()["phase"], "active")
            self.assertTrue(kernel.CUSTOM.read_text().endswith(kernel.DEFAULT))
            kernel.guard()
            self.assertEqual(self.healthy.call_count, 2)
            kernel.command("rollback", True)
            self.assertFalse(kernel.CUSTOM.exists())

    def test_restore_after_timeout_only_reboot_once(self):
        self.trial()
        self.run.reset_mock()
        with patch.object(kernel, "text", return_value="600.0 50"):
            kernel.guard()
            kernel.guard()
        self.assertFalse(kernel.CUSTOM.exists())
        self.assertEqual(kernel.read_state()["phase"], "rollback")
        self.assertEqual(sum(call.args[-1] == "reboot" for call in self.run.call_args_list), 1)

    def test_failed_boot_original_kernel_no_reboot_loop(self):
        self.trial()
        self.boot.return_value = "previous"
        self.release.return_value = OLD
        kernel.guard()
        self.assertEqual(kernel.read_state()["phase"], "trial")
        self.boot.return_value = "recovered"
        kernel.guard()
        self.assertEqual(kernel.read_state()["phase"], "rollback")
        self.assertFalse(kernel.CUSTOM.exists())
        self.assertFalse(any(call.args[-1] == "reboot" for call in self.run.call_args_list))

    def test_never_replace_user_config_or_other_pending_boot(self):
        self.env.return_value = {"next_entry": "rescue"}
        with self.assertRaises(RuntimeError):
            kernel.arm(NEW, GRUB)
        self.assertFalse(kernel.STATE.exists())
        kernel.CUSTOM.write_text("admin")
        with self.assertRaises(RuntimeError):
            kernel.arm(NEW, GRUB)
        self.assertEqual(kernel.CUSTOM.read_text(), "admin")

    def test_failed_grub_reboot_restores_default(self):
        with self.assertRaisesRegex(RuntimeError, "GRUB"):
            kernel.arm(NEW, GRUB)
        self.assertEqual(kernel.read_state()["phase"], "rollback")
        self.assertFalse(kernel.CUSTOM.exists())


    def test_manual_and_automatic_boundaries_match(self):
        self.trial()
        trial = kernel.read_state()
        for automatic in (True, False):
            for uptime in (599, 600, 601.1):
                for login in (False, True):
                    kernel.save(trial)
                    kernel.CUSTOM.write_text(trial["menu"])
                    self.login.return_value = login
                    self.run.reset_mock()
                    with self.subTest(automatic=automatic, uptime=uptime, login=login), \
                            patch.object(kernel, "text", return_value=str(uptime) + " 0"), \
                            patch.dict(kernel.os.environ, SUDO_UID=trial["uid"]):
                        if automatic:
                            kernel.guard()
                        elif login and uptime < 600:
                            kernel.command("confirm", True)
                        else:
                            with self.assertRaises(RuntimeError):
                                kernel.command("confirm", True)
                        phase = "rollback" if uptime >= 600 else "active" if login else "trial"
                        self.assertEqual(kernel.read_state()["phase"], phase)
                        if phase != "trial":
                            kernel.guard()
                        self.assertEqual(sum(call.args[-1] == "reboot" for call in self.run.call_args_list),
                                         int(phase == "rollback"))
                        self.assertEqual(kernel.CUSTOM.exists(), phase != "rollback")
                        if kernel.CUSTOM.exists():
                            self.assertEqual(kernel.CUSTOM.read_text().endswith(kernel.DEFAULT), phase == "active")

    def test_loss_of_session_or_time_during_health_never_sets_default(self):
        self.trial()
        self.login.return_value = True
        with patch.object(kernel, "text", return_value="599.0 0"), \
                patch.dict(kernel.os.environ, SUDO_UID="87654321"):
            with self.assertRaisesRegex(RuntimeError, "原管理员"):
                kernel.command("confirm", True)
            self.healthy.assert_not_called()
        self.login.side_effect = [True, False]
        with patch.object(kernel, "text", return_value="599.0 0"):
            with self.assertRaisesRegex(RuntimeError, "会话已结束"):
                kernel.guard()
            self.assertEqual(kernel.read_state()["phase"], "trial")
            self.assertNotIn(kernel.DEFAULT, kernel.CUSTOM.read_text())
        self.login.side_effect = None
        with patch.object(kernel, "text", side_effect=["599.0 0", "599.5 0", "600.1 0"]):
            kernel.guard()
        self.assertEqual(kernel.read_state()["phase"], "rollback")
        self.assertFalse(kernel.CUSTOM.exists())

    def test_package_allocation_grouping_and_exact_reserve(self):
        from types import SimpleNamespace
        listing = ("drwxr-xr-x root/root 0 2026-01-01 00:00 ./\n"
                   "-rw-r--r-- root/root 8192 2026-01-01 00:00 ./boot/vmlinuz-test\n"
                   "-rw-r--r-- root/root 1 2026-01-01 00:00 ./usr/lib/modules/test/a.ko\n")
        costs = kernel.package_costs(listing, 64*kernel.MIB)
        self.assertGreater(costs[0], costs[1])
        self.assertGreater(costs[2], 96*kernel.MIB)
        with self.assertRaisesRegex(RuntimeError, "解压空间"):
            kernel.package_costs("malformed", 0)
        dirs = ["tmp", "boot", "modules"]
        for devices in ((1, 1, 1), (1, 2, 2), (1, 2, 3)):
            with patch.object(Path, "stat", autospec=True,
                              side_effect=lambda path: SimpleNamespace(st_dev=devices[dirs.index(str(path))])), \
                    patch.object(kernel.shutil, "disk_usage") as usage:
                needed = {dev: sum(n for d, n in zip(devices, costs) if d == dev) + kernel.RESERVE for dev in devices}
                usage.side_effect = lambda path: SimpleNamespace(free=needed[devices[dirs.index(path)]] - delta)
                for delta in (0, 1):
                    if not delta:
                        kernel.require_space(zip(dirs, costs), "test")
                    else:
                        with self.assertRaisesRegex(RuntimeError, "空间不足"):
                            kernel.require_space(zip(dirs, costs), "test")
                usage.side_effect = None
                usage.return_value = SimpleNamespace(free=kernel.RESERVE)
                kernel.require_space(zip(dirs, [0]*3), "test")
