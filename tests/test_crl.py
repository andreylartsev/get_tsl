import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import crl
from errors import ConfigError


class NormalizeTimeTest(unittest.TestCase):
    def test_formats(self):
        self.assertEqual(
            crl.normalize_crl_time("2026-12-15T09:05:15Z"), "20261215T090515Z"
        )
        self.assertEqual(
            crl.normalize_crl_time("Dec 15 09:05:15 2026 GMT"), "20261215T090515Z"
        )

    def test_invalid(self):
        with self.assertRaises(ConfigError):
            crl.normalize_crl_time("")
        with self.assertRaises(ConfigError):
            crl.normalize_crl_time("not a date")


class ExtractAkiTest(unittest.TestCase):
    def test_keyid(self):
        text = "X509v3 Authority Key Identifier:\n    keyid:AB:CD:EF\n"
        self.assertEqual(crl.extract_aki_from_text(text), "abcdef")

    def test_direct_hex(self):
        text = "Authority Key Identifier:\n    12:34:56\n"
        self.assertEqual(crl.extract_aki_from_text(text), "123456")

    def test_dirname_stops(self):
        text = "X509v3 Authority Key Identifier:\n    DirName:/C=RU\n"
        self.assertEqual(crl.extract_aki_from_text(text), "")

    def test_missing(self):
        self.assertEqual(crl.extract_aki_from_text("no aki"), "")


class PublishCrlTest(unittest.TestCase):
    def test_missing_this_update(self):
        with tempfile.TemporaryDirectory() as td, self.assertRaises(ConfigError):
            crl.publish_crl(b"DER", {"aki": "aa"}, Path(td), dry_run=False)

    def test_missing_prefix(self):
        with tempfile.TemporaryDirectory() as td, self.assertRaises(ConfigError):
            crl.publish_crl(
                b"DER",
                {"this_update": "20260101T000000Z"},
                Path(td),
                dry_run=False,
            )

    def test_invalid_prefix(self):
        with tempfile.TemporaryDirectory() as td, self.assertRaises(ConfigError):
            crl.publish_crl(
                b"DER",
                {"aki": "ZZ", "this_update": "20260101T000000Z"},
                Path(td),
                dry_run=False,
            )

    def test_dry_run_does_not_write(self):
        with tempfile.TemporaryDirectory() as td:
            out = Path(td)
            meta = {"aki": "abcdef01", "this_update": "20260101T000000Z"}
            is_new, name, removed = crl.publish_crl(
                b"DER", meta, out, dry_run=True
            )
            self.assertTrue(is_new)
            self.assertEqual(removed, 0)
            self.assertFalse((out / name).exists())

    def test_retention(self):
        with tempfile.TemporaryDirectory() as td:
            out = Path(td)
            prefix = "abcdef01"
            for index, (der, this_update) in enumerate(
                [
                    (b"A", "20260101T000000Z"),
                    (b"B", "20260102T000000Z"),
                    (b"C", "20260103T000000Z"),
                ]
            ):
                meta = {"aki": prefix, "this_update": this_update}
                _is_new, _name, removed = crl.publish_crl(
                    der, meta, out, dry_run=False, keep=2
                )
                self.assertEqual(removed, 1 if index == 2 else 0)
            names = sorted(p.name for p in out.glob(f"{prefix}_*.crl"))
        self.assertEqual(
            names,
            [
                f"{prefix}_20260102T000000Z.crl",
                f"{prefix}_20260103T000000Z.crl",
            ],
        )

    def test_issuer_hash_fallback(self):
        with tempfile.TemporaryDirectory() as td:
            meta = {"issuer_hash": "deadbeef", "this_update": "20260101T000000Z"}
            is_new, name, _ = crl.publish_crl(b"DER", meta, Path(td), dry_run=True)
        self.assertTrue(is_new)
        self.assertEqual(name, "deadbeef_20260101T000000Z.crl")


if __name__ == "__main__":
    unittest.main()
