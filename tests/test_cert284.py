"""Certificate renewal thresholds and install-time reuse regressions for v2.8.4."""
import contextlib
import io
import shutil
import ssl
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import certs
import deployment
from certfixture284 import CERT, HOST, IP, KEY, NOT_AFTER, NOT_BEFORE, OTHER_KEY, write_pair


class AcmeCalled(Exception):
    """Sentinel: the ordinary ACME path was reached."""


class AcmeArguments(unittest.TestCase):
    def test_ip_short_lived_profile_adds_three_day_threshold(self):
        settings = {"host": IP, "challenge": "http", "email": "owner@example.com"}
        cmd = certs.acme_args(settings, "lego", "tmp")
        index = cmd.index("--profile")
        self.assertEqual(cmd[index:index + 4], ["--profile", "shortlived", "--renew-days", "3"])
        self.assertEqual(cmd[cmd.index("--domains") + 1], IP)
        self.assertNotIn("--ari-disable", cmd)
        self.assertNotIn("--renew-force", cmd)

    def test_domain_certificate_keeps_dynamic_renewal(self):
        settings = {"host": HOST, "challenge": "tls", "email": "owner@example.com"}
        cmd = certs.acme_args(settings, "lego", "tmp")
        self.assertNotIn("--profile", cmd)
        self.assertNotIn("shortlived", cmd)
        self.assertNotIn("--renew-days", cmd)
        self.assertNotIn("--ari-disable", cmd)
        self.assertEqual(cmd[cmd.index("--domains") + 1], HOST)


class ManagedCertificateReuse(unittest.TestCase):
    def setUp(self):
        self.stack = contextlib.ExitStack()
        self.addCleanup(self.stack.close)
        self.root = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        self.acme = self.root / "acme"
        self.now = NOT_AFTER - 96 * 3600
        self.chain = self.stack.enter_context(patch.object(deployment, "verify_chain"))
        self.acquire = self.stack.enter_context(patch.object(certs, "acquire", side_effect=AcmeCalled))
        self.time = self.stack.enter_context(patch.object(certs.time, "time", return_value=self.now))

    def reset(self):
        self.time.return_value = self.now
        self.chain.reset_mock()
        self.chain.side_effect = None
        self.acquire.reset_mock()
        self.acquire.side_effect = AcmeCalled

    def test_install_reuses_valid_managed_certificate_above_threshold(self):
        for host in (HOST, IP):
            with self.subTest(host=host):
                self.reset()
                self.time.return_value = NOT_AFTER - 96 * 3600
                write_pair(self.acme, host)
                output = io.StringIO()
                with contextlib.redirect_stdout(output):
                    result = certs.obtain({"host": host}, "lego", self.acme, reuse=True)
                self.assertEqual(result, (CERT, KEY))
                self.acquire.assert_not_called()
                self.chain.assert_called_once_with(host, CERT)
                self.assertIn("现有证书仍有余量，升级直接复用，不提交新的证书申请", output.getvalue())

    def test_reuse_requires_strictly_more_than_72_hours(self):
        write_pair(self.acme, HOST)
        self.time.return_value = NOT_AFTER - 72 * 3600
        with self.assertRaises(AcmeCalled), contextlib.redirect_stdout(io.StringIO()):
            certs.obtain({"host": HOST}, "lego", self.acme, reuse=True)
        self.acquire.assert_called_once()
        self.chain.assert_not_called()
        self.reset()
        self.time.return_value = NOT_AFTER - (72 * 3600 + 1)
        with contextlib.redirect_stdout(io.StringIO()):
            result = certs.obtain({"host": HOST}, "lego", self.acme, reuse=True)
        self.assertEqual(result, (CERT, KEY))
        self.acquire.assert_not_called()

    def test_installed_certificate_problems_fall_back_to_acme(self):
        cases = (
            ("missing", HOST, None, None, None, False),
            ("corrupt-certificate", HOST, "not a certificate\n", KEY, None, False),
            ("mismatched-key", HOST, CERT, OTHER_KEY, None, False),
            ("host-mismatch", "other.example.com", CERT, KEY, None, False),
            ("expired", HOST, CERT, KEY, NOT_AFTER + 1, False),
            ("at-72-hours", HOST, CERT, KEY, NOT_AFTER - 72 * 3600, False),
            ("below-72-hours", HOST, CERT, KEY, NOT_AFTER - 71 * 3600, False),
            ("not-yet-valid", HOST, CERT, KEY, NOT_BEFORE - 1, False),
            ("chain-rejected", HOST, CERT, KEY, None, True),
        )
        for label, host, certificate, private, when, chain_error in cases:
            with self.subTest(label=label):
                self.reset()
                if self.acme.exists():
                    shutil.rmtree(self.acme)
                if certificate is not None:
                    write_pair(self.acme, host, cert=certificate, key=private)
                if when is not None:
                    self.time.return_value = when
                if chain_error:
                    self.chain.side_effect = RuntimeError("chain rejected")
                with self.assertRaises(AcmeCalled):
                    certs.obtain({"host": host}, "lego", self.acme, reuse=True)
                self.acquire.assert_called_once()
                if chain_error:
                    self.chain.assert_called_once_with(host, CERT)
                else:
                    self.chain.assert_not_called()

    def test_renew_and_explicit_non_reuse_calls_acme(self):
        write_pair(self.acme, HOST)
        for kwargs in ({}, {"reuse": False}):
            with self.subTest(kwargs=kwargs):
                self.acquire.reset_mock()
                with self.assertRaises(AcmeCalled):
                    certs.obtain({"host": HOST}, "lego", self.acme, **kwargs)
                self.acquire.assert_called_once()
        self.chain.assert_not_called()

    def test_custom_certificate_path_is_unchanged(self):
        write_pair(self.acme, HOST)
        custom = self.root / "custom"
        custom.mkdir()
        custom_crt, custom_key = custom / "chain.pem", custom / "key.pem"
        custom_crt.write_text(CERT, encoding="ascii")
        custom_key.write_text(KEY, encoding="ascii")
        settings = {"host": HOST, "cert": str(custom_crt), "key": str(custom_key)}
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            result = certs.obtain(settings, "lego", self.acme, reuse=True)
        self.assertEqual(result, (CERT, KEY))
        self.acquire.assert_not_called()
        self.chain.assert_not_called()
        self.assertIn("正在加载自备 TLS 证书和私钥", output.getvalue())
        broken = custom / "broken.pem"
        broken.write_text("broken\n", encoding="ascii")
        with self.assertRaises(ssl.SSLError), contextlib.redirect_stdout(io.StringIO()):
            certs.obtain({"host": HOST, "cert": str(broken), "key": str(custom_key)},
                         "lego", self.acme, reuse=True)
        self.acquire.assert_not_called()


if __name__ == "__main__":
    unittest.main()
