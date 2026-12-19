import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from common.errors import ConfigError
from get_tsl import crl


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
