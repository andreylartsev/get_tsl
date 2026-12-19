import hashlib
import subprocess
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from common.errors import ConfigError, StoreImportError
from update_ca_from_tsl.certmgr import CertMgr, CertMgrConfig


def completed(returncode=0, stdout=b"", stderr=b""):
    return subprocess.CompletedProcess(
        args=[], returncode=returncode, stdout=stdout, stderr=stderr
    )


class CommandTest(unittest.TestCase):
    def test_certificate_command(self):
        mgr = CertMgr(CertMgrConfig(executable="/bin/certmgr"))
        cmd = mgr.command_for(Path("a.cer"), "cert")
        self.assertEqual(
            cmd,
            ["/bin/certmgr", "-inst", "-store", "uCA", "-file", "a.cer"],
        )

    def test_crl_command(self):
        mgr = CertMgr(
            CertMgrConfig(executable="certmgr", cert_store="uCA", crl_store="mCA")
        )
        cmd = mgr.command_for(Path("a.crl"), "crl")
        self.assertEqual(
            cmd,
            ["certmgr", "-inst", "-crl", "-store", "mCA", "-file", "a.crl"],
        )

    def test_extra_args(self):
        mgr = CertMgr(CertMgrConfig(executable="certmgr", extra_args=["-silent"]))
        cmd = mgr.command_for(Path("a.cer"), "cert")
        self.assertEqual(cmd[-1], "-silent")

    def test_list_command(self):
        mgr = CertMgr(CertMgrConfig(executable="/bin/certmgr", extra_args=["-silent"]))
        cmd = mgr.list_command_for_thumbprint("ab" * 20)
        self.assertEqual(
            cmd,
            [
                "/bin/certmgr",
                "-list",
                "-store",
                "uCA",
                "-thumbprint",
                "ab" * 20,
            ],
        )


class CertificateExistsTest(unittest.TestCase):
    def setUp(self):
        self.der = b"cert-der"
        self.thumbprint = hashlib.sha1(  # nosemgrep
            self.der, usedforsecurity=False
        ).hexdigest()
        self.mgr = CertMgr(CertMgrConfig(executable="certmgr"))

    def test_found(self):
        out = f"SHA1 отпечаток      : {self.thumbprint}\n".encode()
        with patch(
            "update_ca_from_tsl.certmgr.run_cmd", return_value=completed(0, stdout=out)
        ) as run:
            self.assertTrue(self.mgr.certificate_exists(self.der))
        run.assert_called_once_with(
            [
                "certmgr",
                "-list",
                "-store",
                "uCA",
                "-thumbprint",
                self.thumbprint,
            ],
            timeout=120,
        )

    def test_found_uppercase_spaced(self):
        spaced = " ".join(
            self.thumbprint.upper()[i : i + 2] for i in range(0, 40, 2)
        )
        out = f"SHA1 Thumbprint : {spaced}\n".encode()
        with patch("update_ca_from_tsl.certmgr.run_cmd", return_value=completed(0, stdout=out)):
            self.assertTrue(self.mgr.certificate_exists(self.der))

    def test_empty_list(self):
        out = b"Empty certificate list\n"
        with patch("update_ca_from_tsl.certmgr.run_cmd", return_value=completed(0, stdout=out)):
            self.assertFalse(self.mgr.certificate_exists(self.der))

    def test_nonzero_exit_is_not_found(self):
        out = self.thumbprint.encode()
        with patch(
            "update_ca_from_tsl.certmgr.run_cmd", return_value=completed(returncode=1, stdout=out)
        ):
            self.assertFalse(self.mgr.certificate_exists(self.der))

    def test_launch_error(self):
        with (
            patch("update_ca_from_tsl.certmgr.run_cmd", side_effect=OSError("boom")),
            self.assertRaises(StoreImportError),
        ):
            self.mgr.certificate_exists(self.der)


class InstallTest(unittest.TestCase):
    def test_success(self):
        mgr = CertMgr(CertMgrConfig(executable="certmgr"))
        with patch("update_ca_from_tsl.certmgr.run_cmd", return_value=completed()) as run:
            mgr.install(Path("a.cer"), "cert")
        run.assert_called_once()

    def test_failure(self):
        mgr = CertMgr(CertMgrConfig(executable="certmgr"))
        with (
            patch("update_ca_from_tsl.certmgr.run_cmd", return_value=completed(returncode=2, stderr=b"denied")),
            self.assertRaises(StoreImportError) as ctx,
        ):
            mgr.install(Path("a.crl"), "crl")
        self.assertIn("2", str(ctx.exception))
        self.assertIn("a.crl", str(ctx.exception))
        self.assertIn("-crl", str(ctx.exception))

    def test_launch_error(self):
        mgr = CertMgr(CertMgrConfig(executable="certmgr"))
        with (
            patch("update_ca_from_tsl.certmgr.run_cmd", side_effect=OSError("boom")),
            self.assertRaises(StoreImportError),
        ):
            mgr.install(Path("a.cer"), "cert")

    def test_check_missing(self):
        mgr = CertMgr(CertMgrConfig(executable="/nonexistent/certmgr"))
        with self.assertRaises(ConfigError):
            mgr.check()


if __name__ == "__main__":
    unittest.main()
