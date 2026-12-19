import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from common.errors import ConfigError
from get_tsl import xmldsig


def make_tools(td: Path) -> Path:
    for name in ("cpverify", "csptest"):
        path = td / name
        path.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        path.chmod(0o755)
    return td


class VerifySignatureTest(unittest.TestCase):
    def test_missing_tools(self):
        with tempfile.TemporaryDirectory() as td, self.assertRaises(ConfigError):
            xmldsig.verify_signature(b"<a/>", cprocsp_bin=td)

    def test_doctype_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            make_tools(Path(td))
            with self.assertRaises(ConfigError):
                xmldsig.verify_signature(
                    b'<!DOCTYPE a [<!ENTITY x "y">]><a>&x;</a>',
                    cprocsp_bin=td,
                )

    def test_missing_signature_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            make_tools(Path(td))
            with self.assertRaises(ConfigError):
                xmldsig.verify_signature(b"<a/>", cprocsp_bin=td)


if __name__ == "__main__":
    unittest.main()
