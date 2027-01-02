"""Reinstall and read-only plan regressions for the v2.8.1 installer."""
import contextlib
import io
import json
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import onevpn as app
import portal
import renewal


class Reinstall(unittest.TestCase):
    def setUp(self):
        self.stack = contextlib.ExitStack()
        self.addCleanup(self.stack.close)
        self.root = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        self.out = self.stack.enter_context(contextlib.redirect_stdout(io.StringIO()))

    @staticmethod
    def _tree(root):
        if not root.exists():
            return None
        return sorted((str(path.relative_to(root)),
                       path.read_bytes() if path.is_file() else None)
                      for path in root.rglob("*"))

    @contextlib.contextmanager
    def _unreadable(self, directory):
        """Reproduce the EACCES an ordinary account gets on a root-owned 0700 data directory."""
        if os.name == "posix":
            # The fixture belongs to this account, so clear its own bits to get
            # the EACCES another user's 0700 data directory would produce.
            mode = directory.stat().st_mode & 0o7777
            os.chmod(directory, 0o000)
            try:
                yield
            finally:
                os.chmod(directory, mode)
            return
        # Windows ignores POSIX mode bits. Deny stats on the private temporary
        # directory instead, so the real preflight still raises PermissionError.
        real_stat, real_lstat = os.stat, os.lstat
        def denied(call):
            def wrapper(path, *args, **kwargs):
                try:
                    candidate = Path(os.fspath(path))
                except TypeError:
                    candidate = None
                if candidate is not None and (candidate == directory or directory in candidate.parents):
                    raise PermissionError(13, "Permission denied", str(candidate))
                return call(path, *args, **kwargs)
            return wrapper
        with patch.object(os, "stat", denied(real_stat)), \
             patch.object(os, "lstat", denied(real_lstat)):
            yield

    def test_missing_previous_portal_asset_is_retired_not_blocking(self):
        assets = self.root / "assets"
        assets.mkdir(mode=0o755)
        if os.name == "posix":
            os.chmod(assets, 0o755)
        manifest = self.root / "managed.json"
        old = "0" * 64 + ".js"
        old_path = assets / old
        manifest.write_text(json.dumps({
            "_assets": [old],
            "_programs": {str(old_path): [old.split(".")[0], 0o644]},
        }), encoding="utf-8")
        with patch.object(portal, "ROOT", assets):
            history, changes = portal.plan(manifest, self.root / "web.json", True)
        self.assertEqual(history, [old])
        self.assertIn((old_path, None, 0o644), changes)
        current = next(iter(portal.ASSETS))
        self.assertTrue(any(path.name == current and data == portal.ASSETS[current]
                            for path, data, _ in changes))

    def test_preflight_ignores_stale_manifest_after_uninstall(self):
        data = self.root / "data"
        app_dir = self.root / "app"
        assets = self.root / "assets"
        cli = self.root / "bin" / "onevpn"
        data.mkdir()
        app_dir.mkdir()
        manifest = data / "managed.json"
        manifest.write_text(json.dumps({
            "_assets": ["0" * 64 + ".js"],
            "_programs": {},
        }), encoding="utf-8")
        with patch.object(app, "DATA", data), patch.object(app, "APP", app_dir), \
             patch.object(app, "CLI", cli), patch.object(app.portal, "ROOT", assets), \
             patch.object(app.removal, "inspect_units") as units:
            self.assertIsNone(app.preflight_installation(preview=True))
            units.assert_called_once()
            # A reinstall may also find the old program directory partially
            # present while the asset directory was already removed.
            (app_dir / "onevpn.py").write_text("stale", encoding="utf-8")
            cli.parent.mkdir()
            cli.write_text("stale", encoding="utf-8")
            self.assertIsNone(app.preflight_installation(preview=True))

    def test_preflight_still_repairs_a_missing_current_asset(self):
        data = self.root / "data"
        app_dir = self.root / "app"
        assets = self.root / "assets"
        cli = self.root / "bin" / "onevpn"
        data.mkdir()
        app_dir.mkdir()
        assets.mkdir(mode=0o755)
        if os.name == "posix":
            os.chmod(assets, 0o755)
        cli.parent.mkdir()
        cli.write_text("stub", encoding="utf-8")
        (app_dir / "onevpn.py").write_text("stub", encoding="utf-8")
        name = next(iter(portal.ASSETS))
        target = assets / name
        manifest = data / "managed.json"
        manifest.write_text(json.dumps({
            "_assets": [name],
            "_programs": {str(target): [name.split(".")[0], 0o644]},
        }), encoding="utf-8")
        with patch.object(app, "DATA", data), patch.object(app, "APP", app_dir), \
             patch.object(app, "CLI", cli), patch.object(app.portal, "ROOT", assets), \
             patch.object(app.removal, "inspect_units"):
            repairs = app.preflight_installation(preview=True)
        self.assertEqual(repairs, {name: portal.ASSETS[name]})
        self.assertFalse(target.exists())

    def test_root_plan_runs_readonly_installation_checks(self):
        parsed = app.parser().parse_args(["install", "--plan"])
        with patch.object(sys, "platform", "linux"), patch.object(Path, "is_dir", return_value=True), \
             patch.object(app, "check_owned") as owned, patch.object(app, "managed_files") as managed, \
             patch.object(app, "preflight_installation", return_value={"x": b"y"}) as preflight:
            app.prepare_readonly(parsed, privileged=True)
        owned.assert_called_once_with()
        managed.assert_called_once_with()
        preflight.assert_called_once_with(preview=True)
        self.assertEqual(parsed.asset_repairs, {"x": b"y"})

    def test_unprivileged_plan_keeps_the_existing_readonly_preview(self):
        parsed = app.parser().parse_args(["install", "--plan"])
        with patch.object(sys, "platform", "linux"), patch.object(Path, "is_dir", return_value=True), \
             patch.object(app, "check_owned") as owned, patch.object(app, "managed_files") as managed, \
             patch.object(app, "preflight_installation", return_value=None) as preflight:
            app.prepare_readonly(parsed, privileged=False)
        owned.assert_not_called()
        managed.assert_not_called()
        preflight.assert_not_called()

    def test_unprivileged_plan_previews_without_reading_private_installation(self):
        if os.name == "posix" and os.geteuid() == 0:
            self.skipTest("needs an ordinary POSIX account to enforce a private data directory")
        for installed in (False, True):
            with self.subTest(installed=installed):
                case = self.root / ("installed" if installed else "fresh")
                data, app_dir = case / "data", case / "app"
                assets, cli = case / "assets", case / "bin" / "onevpn"
                if installed:
                    data.mkdir(parents=True, mode=0o700)
                    if os.name == "posix":
                        os.chmod(data, 0o700)
                    app_dir.mkdir()
                    assets.mkdir(mode=0o755)
                    if os.name == "posix":
                        os.chmod(assets, 0o755)
                    cli.parent.mkdir()
                    cli.write_text("stub", encoding="utf-8")
                    (app_dir / "onevpn.py").write_text("stub", encoding="utf-8")
                    name = next(iter(portal.ASSETS))
                    missing = assets / name
                    (data / "managed.json").write_text(json.dumps({
                        "_assets": [name],
                        "_programs": {str(missing): [name.split(".")[0], 0o644]},
                    }), encoding="utf-8")
                before = self._tree(case)
                real_is_dir = Path.is_dir
                def systemd_only(path):
                    return str(path).replace("\\", "/") == "/run/systemd/system" or real_is_dir(path)
                output = io.StringIO()
                with contextlib.ExitStack() as stack:
                    stack.enter_context(patch.object(sys, "platform", "linux"))
                    if os.name != "posix":
                        stack.enter_context(patch.object(os, "geteuid", return_value=1000, create=True))
                    stack.enter_context(patch.object(Path, "is_dir", new=systemd_only))
                    units = stack.enter_context(patch.object(app.removal, "inspect_units"))
                    stack.enter_context(patch.object(app, "DATA", data))
                    stack.enter_context(patch.object(app, "APP", app_dir))
                    stack.enter_context(patch.object(app, "CLI", cli))
                    stack.enter_context(patch.object(app.portal, "ROOT", assets))
                    denied = self._unreadable(data) if installed else contextlib.nullcontext()
                    with denied, contextlib.redirect_stdout(output):
                        if installed:
                            with self.assertRaises(PermissionError):
                                (data / "managed.json").is_file()
                        parsed = app.parser().parse_args(["install", "--plan"])
                        app.prepare_readonly(parsed)
                        app.execute(parsed)
                units.assert_not_called()
                self.assertFalse(hasattr(parsed, "asset_repairs"))
                self.assertIn("权限受限，未读取已有安装。按全新安装预览", output.getvalue())
                self.assertNotIn("将从同版资源补齐", output.getvalue())
                if installed:
                    self.assertFalse(missing.exists())
                self.assertEqual(self._tree(case), before)

    def test_reinstall_resets_inherited_renewal_baseline(self):
        data = self.root / "renewal"
        data.mkdir()
        cfg = {"host": "vpn.example", "cert": None}
        now = int(time.time())
        (data / "renewal-start.json").write_text(json.dumps({
            "since": now - 2 * 86400, "host": cfg["host"], "external": False,
        }), encoding="utf-8")
        (data / "renewal.json").write_text(json.dumps({
            "host": cfg["host"], "external": False, "state": "failed",
            "last": now - 3600, "success": now - 3 * 86400, "failures": 1,
        }), encoding="utf-8")
        with patch.object(renewal, "uptime", return_value=None), \
             patch.object(renewal.time, "time", return_value=float(now)), \
             patch.object(renewal.deployment, "atomic",
                          lambda path, body, *a: path.write_text(body, encoding="utf-8")):
            self.assertEqual(renewal.freshness(data, cfg, {}), "severe")
            renewal.reset(data)
            self.assertEqual(renewal.read(data, cfg), {})
            self.assertFalse((data / "renewal-start.json").exists())
            renewal.mark_start(data, cfg)
            self.assertEqual(renewal.freshness(data, cfg, {}), "first")


if __name__ == "__main__":
    unittest.main()
