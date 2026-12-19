import hashlib
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from common import storage


class HashAndAtomicWriteTest(unittest.TestCase):
    def test_sha256_file(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "f"
            path.write_bytes(b"abc")
            self.assertEqual(storage.sha256_file(path), hashlib.sha256(b"abc").hexdigest())

    def test_atomic_write_bytes(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "sub" / "f.bin"
            storage.atomic_write_bytes(path, b"data")
            self.assertEqual(path.read_bytes(), b"data")


if __name__ == "__main__":
    unittest.main()
