import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from common import crlparse
from common.errors import ConfigError


class NormalizeTimeTest(unittest.TestCase):
    def test_formats(self):
        self.assertEqual(
            crlparse.normalize_crl_time("2026-12-15T09:05:15Z"), "20261215T090515Z"
        )
        self.assertEqual(
            crlparse.normalize_crl_time("Dec 15 09:05:15 2026 GMT"), "20261215T090515Z"
        )

    def test_invalid(self):
        with self.assertRaises(ConfigError):
            crlparse.normalize_crl_time("")
        with self.assertRaises(ConfigError):
            crlparse.normalize_crl_time("not a date")


class ExtractAkiTest(unittest.TestCase):
    def test_keyid(self):
        text = "X509v3 Authority Key Identifier:\n    keyid:AB:CD:EF\n"
        self.assertEqual(crlparse.extract_aki_from_text(text), "abcdef")

    def test_direct_hex(self):
        text = "Authority Key Identifier:\n    12:34:56\n"
        self.assertEqual(crlparse.extract_aki_from_text(text), "123456")

    def test_dirname_stops(self):
        text = "X509v3 Authority Key Identifier:\n    DirName:/C=RU\n"
        self.assertEqual(crlparse.extract_aki_from_text(text), "")

    def test_missing(self):
        self.assertEqual(crlparse.extract_aki_from_text("no aki"), "")
