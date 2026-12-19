import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from xml.dom import minidom

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from common.errors import ConfigError
from get_tsl import xmldsig


class LxmlCanonicalizationTest(unittest.TestCase):
    def test_missing_lxml_fails_closed(self):
        with patch.object(xmldsig, "_lxml_etree", None), self.assertRaises(
            ConfigError
        ) as ctx:
            xmldsig.canonicalize_exc(b'<a xmlns="urn:x"/>')
        self.assertIn("lxml", str(ctx.exception))

    def test_real_tsl_digest_matches_when_available(self):
        tsl = Path("/workspace/cache/tsl-cache.xml")
        if not tsl.exists():
            self.skipTest("no cached TSL")
        cpverify = shutil.which("cpverify") or "/opt/cprocsp/bin/amd64/cpverify"
        if not Path(cpverify).exists():
            self.skipTest("cpverify not available")
        xml = tsl.read_bytes()
        dom = minidom.parseString(xml)
        digest_b64, _, _ = xmldsig.validate_signature_structure(dom)
        body = xmldsig.canonicalize_exc(xml, exclude_tag=(xmldsig.DS_NS, "Signature"))
        expected = xmldsig._decode_b64(digest_b64, "DigestValue").hex().lower()
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "body.xml"
            p.write_bytes(body)
            r = subprocess.run(  # noqa: S603
                [cpverify, "-mk", "-alg", "GR3411_2012_256", str(p)],
                capture_output=True,
                text=True,
                check=False,
            )
        self.assertEqual(r.returncode, 0, r.stderr or r.stdout)
        actual = (r.stdout or "").strip().lower()
        for token in actual.replace("\r", " ").replace("\n", " ").split():
            if len(token) == 64 and all(c in "0123456789abcdef" for c in token):
                actual = token
                break
        self.assertEqual(actual, expected)


if __name__ == "__main__":
    unittest.main()
