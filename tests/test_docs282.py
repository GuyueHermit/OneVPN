"""Offline release-document and version consistency checks for the active guides."""
import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import onevpn

GUIDES = ("README.md", "docs/advanced.md", "TESTING.md")
MAIN_INSTALL = "https://raw.githubusercontent.com/GuyueHermit/OneVPN/main/install.sh"
INSTALL_URL = re.compile(r"https?://[^\s`)\"']*/install\.sh")
RELEASE_DOC = re.compile(r"(?:docs/)?v(\d+\.\d+\.\d+)\.md")
RELEASE_TAG = re.compile(r"github\.com/GuyueHermit/OneVPN/releases/tag/(v[^/)\s]+)")
INSTALLER_DOWNLOAD = re.compile(
    r"github\.com/GuyueHermit/OneVPN/releases/download/(v[^/)\s]+)/OneVPN\.sh")


class ReleaseDocs(unittest.TestCase):
    def guide(self, name):
        return (ROOT / name).read_text(encoding="utf-8")

    def test_readme_top_points_at_current_version(self):
        version = onevpn.VERSION
        top = "\n".join(self.guide("README.md").splitlines()[:3])
        self.assertIn(f"[**{version}**](https://github.com/GuyueHermit/OneVPN/releases/tag/{version})", top)
        self.assertIn(f"[更新与回退说明](docs/{version}.md)", top)
        self.assertIn(f"[验收记录](docs/{version}.md#验证范围)", top)

    def test_active_guides_use_current_release_docs(self):
        for name in GUIDES:
            with self.subTest(guide=name):
                for version in RELEASE_DOC.findall(self.guide(name)):
                    self.assertEqual("v" + version, onevpn.VERSION, name)

    def test_install_commands_do_not_pin_an_old_release(self):
        for name in GUIDES:
            with self.subTest(guide=name):
                for url in INSTALL_URL.findall(self.guide(name)):
                    self.assertEqual(MAIN_INSTALL, url, name + " pins " + url)
        for name in ("README.md", "docs/advanced.md"):
            with self.subTest(guide=name):
                self.assertIn("curl -fsSL " + MAIN_INSTALL + " | bash", self.guide(name))

    def test_current_release_tags_and_installer_downloads(self):
        version = onevpn.VERSION
        for name in GUIDES:
            with self.subTest(guide=name):
                body = self.guide(name)
                for tag in RELEASE_TAG.findall(body):
                    self.assertEqual(version, tag, name + " links " + tag)
                for tag in INSTALLER_DOWNLOAD.findall(body):
                    self.assertEqual(version, tag, name + " downloads " + tag + "/OneVPN.sh")
        launcher = (ROOT / "install.sh").read_text(encoding="utf-8")
        self.assertIn(f"https://github.com/GuyueHermit/OneVPN/releases/download/{version}/OneVPN.sh", launcher)
        self.assertIn(f"https://raw.githubusercontent.com/GuyueHermit/OneVPN/{version}/OneVPN.sh", launcher)

    def test_testing_entry_uses_current_version(self):
        self.assertIn(f"## {onevpn.VERSION} 验证入口", self.guide("TESTING.md"))

    def test_current_notes_disclose_verification_scope(self):
        version = onevpn.VERSION
        path = ROOT / "docs" / (version + ".md")
        self.assertTrue(path.is_file(), str(path))
        body = path.read_text(encoding="utf-8")
        self.assertTrue(body.startswith(f"# OneVPN {version}\n"))
        for heading in ("## 升级", "## 回退边界", "## 验证范围"):
            self.assertRegex(body, r"(?m)^" + re.escape(heading) + r"$")
        for word in ("Windows", "离线", "QEMU", "真机", "发布前"):
            self.assertIn(word, body)


if __name__ == "__main__":
    unittest.main()
