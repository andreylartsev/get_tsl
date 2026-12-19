import hashlib
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from common.errors import ParseFileError
from update_ca_from_tsl import x509objects


class ParseFileTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def _write(self, name, data=b"DATA"):
        path = self.dir / name
        path.write_bytes(data)
        return path

    def test_certificate_detected(self):
        path = self._write("a.cer")
        with patch.object(x509objects, "_cert_to_der", return_value=b"CERTDER"):
            parsed = x509objects.parse_file(path, openssl_bin="openssl")
        self.assertEqual(parsed.kind, "cert")
        self.assertEqual(parsed.sha256, hashlib.sha256(b"CERTDER").hexdigest())
        self.assertEqual(parsed.identity, f"cert:{parsed.sha256}")

    def test_certificate_in_crl_extension_rejected(self):
        path = self._write("a.crl")
        with (
            patch.object(x509objects, "_cert_to_der", return_value=b"CERTDER"),
            self.assertRaises(ParseFileError),
        ):
            x509objects.parse_file(path, openssl_bin="openssl")

    def test_crl_detected_with_number(self):
        path = self._write("a.crl")
        meta = {"issuer": "CN=CA", "crl_number": "42", "this_update": "20260101T000000Z"}
        with (
            patch.object(x509objects, "_cert_to_der", return_value=None),
            patch.object(x509objects, "parse_crl_bytes", return_value=(b"CRLDER", meta)),
        ):
            parsed = x509objects.parse_file(path, openssl_bin="openssl")
        self.assertEqual(parsed.kind, "crl")
        self.assertEqual(parsed.identity, "crl:CN=CA|42")

    def test_crl_without_number_uses_this_update(self):
        path = self._write("a.crl")
        meta = {"issuer": "CN=CA", "this_update": "20260101T000000Z"}
        with (
            patch.object(x509objects, "_cert_to_der", return_value=None),
            patch.object(x509objects, "parse_crl_bytes", return_value=(b"CRLDER", meta)),
        ):
            parsed = x509objects.parse_file(path, openssl_bin="openssl")
        self.assertEqual(parsed.identity, "crl:CN=CA|20260101T000000Z")

    def test_crl_in_cert_extension_rejected(self):
        path = self._write("a.cer")
        meta = {"issuer": "CN=CA", "crl_number": "1"}
        with (
            patch.object(x509objects, "_cert_to_der", return_value=None),
            patch.object(x509objects, "parse_crl_bytes", return_value=(b"CRLDER", meta)),
            self.assertRaises(ParseFileError),
        ):
            x509objects.parse_file(path, openssl_bin="openssl")

    def test_unknown_content_rejected(self):
        path = self._write("a.cer")
        with (
            patch.object(x509objects, "_cert_to_der", return_value=None),
            patch.object(
                x509objects,
                "parse_crl_bytes",
                side_effect=ParseFileError("bad"),
            ),
            self.assertRaises(ParseFileError),
        ):
            x509objects.parse_file(path, openssl_bin="openssl")

    def test_unsupported_extension(self):
        path = self._write("a.txt")
        with self.assertRaises(ParseFileError):
            x509objects.parse_file(path, openssl_bin="openssl")

    def test_missing_issuer_rejected(self):
        path = self._write("a.crl")
        with (
            patch.object(x509objects, "_cert_to_der", return_value=None),
            patch.object(
                x509objects, "parse_crl_bytes", return_value=(b"DER", {"crl_number": "1"})
            ),
            self.assertRaises(ParseFileError),
        ):
            x509objects.parse_file(path, openssl_bin="openssl")


if __name__ == "__main__":
    unittest.main()
