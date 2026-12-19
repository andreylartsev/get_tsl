import hashlib
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from common.errors import ConfigError
from get_tsl import certs

CERT_TEXT = """Certificate:
    Subject Key Identifier:
        AB:CD:EF
    X509v3 CRL Distribution Points:
        URI:http://cdp.example/a.crl
        URI:http://cdp.example/b.crl
"""


def completed(stdout=b"", returncode=0):
    return subprocess.CompletedProcess(args=[], returncode=returncode, stdout=stdout, stderr=b"")


class B64Test(unittest.TestCase):
    def test_decode(self):
        self.assertEqual(certs.b64decode_loose("QUJD"), b"ABC")
        self.assertEqual(certs.b64decode_loose("QU JD"), b"ABC")
        self.assertEqual(certs.b64decode_loose(""), b"")


class TextExtractTest(unittest.TestCase):
    def test_ski(self):
        self.assertEqual(certs.extract_ski_from_text(CERT_TEXT), "abcdef")
        self.assertEqual(certs.extract_ski_from_text("nothing"), "")

    def test_cdp_urls(self):
        urls = certs.extract_cdp_urls_from_text(CERT_TEXT)
        self.assertEqual(
            urls,
            ["http://cdp.example/a.crl", "http://cdp.example/b.crl"],
        )
        self.assertEqual(certs.extract_cdp_urls_from_text("no cdp"), [])


class ParseCertTest(unittest.TestCase):
    def test_parse_with_fingerprint(self):
        with patch(
            "get_tsl.certs.run_cmd",
            side_effect=[
                completed(CERT_TEXT.encode("utf-8")),
                completed(b"SHA1 Fingerprint=AA:BB:CC\n"),
            ],
        ):
            meta = certs.parse_cert_der(b"DER", openssl_bin="openssl")
        self.assertEqual(meta["fingerprint"], "aabbcc")
        self.assertEqual(meta["ski"], "abcdef")
        self.assertIn("http://cdp.example/a.crl", meta["cdp_urls"])

    def test_fingerprint_fallback(self):
        with patch(
            "get_tsl.certs.run_cmd",
            side_effect=[
                completed(CERT_TEXT.encode("utf-8")),
                completed(b"", returncode=1),
            ],
        ):
            meta = certs.parse_cert_der(b"DER", openssl_bin="openssl")
        self.assertEqual(
            meta["fingerprint"],
            hashlib.sha1(b"DER", usedforsecurity=False).hexdigest(),
        )

    def test_parse_error(self):
        with patch("get_tsl.certs.run_cmd", return_value=completed(b"", returncode=1)), self.assertRaises(ConfigError):
            certs.parse_cert_der(b"bad", openssl_bin="openssl")


class PublishCertTest(unittest.TestCase):
    def test_publish_and_dedup(self):
        with tempfile.TemporaryDirectory() as td:
            out = Path(td)
            meta = {"ski": "abc", "fingerprint": "ff", "cdp_urls": "http://a\n"}
            is_new, name, cdp = certs.publish_cert(
                b"DER", meta, out, dry_run=False
            )
            self.assertTrue(is_new)
            self.assertEqual(name, "abc_ff.cer")
            self.assertEqual(cdp, ["http://a"])
            self.assertTrue((out / name).exists())
            is_new2, name2, _ = certs.publish_cert(
                b"DER", meta, out, dry_run=False
            )
            self.assertFalse(is_new2)
            self.assertEqual(name2, name)

    def test_publish_without_ski(self):
        with tempfile.TemporaryDirectory() as td:
            meta = {"ski": "", "fingerprint": "ff", "cdp_urls": ""}
            _is_new, name, _ = certs.publish_cert(
                b"DER", meta, Path(td), dry_run=True
            )
        self.assertEqual(name, "noski_ff.cer")


class PublishCertificatesTest(unittest.TestCase):
    def test_publish_batch(self):
        args = SimpleNamespace(openssl="openssl", dry_run=False, cert_cdp=True)
        with (
            tempfile.TemporaryDirectory() as td,
            patch("get_tsl.certs.parse_cert_der", return_value={"fingerprint": "ff"}),
            patch("get_tsl.certs.publish_cert", return_value=(True, "f.cer", ["http://a"])),
        ):
            stats, groups = certs.publish_certificates(
                [("thumb", "QUJD")], args=args, out_dir=Path(td)
            )
        self.assertEqual((stats.new, stats.errors), (1, 0))
        self.assertEqual(groups, [["http://a"]])

    def test_decode_error(self):
        args = SimpleNamespace(openssl="openssl", dry_run=False, cert_cdp=False)
        with (
            tempfile.TemporaryDirectory() as td,
            patch("get_tsl.certs.b64decode_loose", side_effect=ConfigError("bad")),
        ):
            stats, groups = certs.publish_certificates(
                [("thumb", "x")], args=args, out_dir=Path(td)
            )
        self.assertEqual((stats.errors, stats.new), (1, 0))
        self.assertEqual(groups, [])


class CollectCdpsTest(unittest.TestCase):
    def test_collect(self):
        with tempfile.TemporaryDirectory() as td:
            out = Path(td)
            (out / "a.cer").write_bytes(b"x")
            with patch(
                "get_tsl.certs.run_cmd", return_value=completed(CERT_TEXT.encode("utf-8"))
            ):
                groups = certs.collect_existing_cert_cdps(out, openssl_bin="openssl")
        self.assertEqual(
            groups,
            [["http://cdp.example/a.crl", "http://cdp.example/b.crl"]],
        )

    def test_missing_dir(self):
        self.assertEqual(
            certs.collect_existing_cert_cdps(
                Path("/nonexistent"), openssl_bin="openssl"
            ),
            [],
        )


if __name__ == "__main__":
    unittest.main()
