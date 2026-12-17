import hashlib
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import storage
from errors import ConfigError


class DirsAndHashTest(unittest.TestCase):
    def test_ensure_dirs(self):
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "out"
            cache = Path(td) / "cache"
            storage.ensure_dirs(out, cache, dry_run=False)
            self.assertTrue(out.is_dir())
            self.assertTrue(cache.is_dir())

    def test_ensure_dirs_dry_run(self):
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "out"
            storage.ensure_dirs(out, Path(td) / "cache", dry_run=True)
            self.assertFalse(out.exists())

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


class FileLockTest(unittest.TestCase):
    def test_acquire_release(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "lock"
            lock = storage.FileLock(path)
            lock.acquire()
            self.assertTrue(path.exists())
            lock.release()

    def test_double_acquire_fails(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "lock"
            first = storage.FileLock(path)
            first.acquire()
            second = storage.FileLock(path)
            try:
                with self.assertRaises(ConfigError):
                    second.acquire()
            finally:
                first.release()


class CacheTest(unittest.TestCase):
    def test_roundtrip(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "cache.tsv"
            cache = storage.Cache(path)
            cache.set(
                "http://a",
                etag="e",
                last_modified="lm",
                sha256="sha",
                local_file="f.crl",
            )
            cache.save()
            loaded = storage.Cache(path)
        row = loaded.get("http://a")
        self.assertEqual(row["etag"], "e")
        self.assertEqual(row["local_file"], "f.crl")
        self.assertTrue(row["checked_at"])

    def test_get_missing(self):
        with tempfile.TemporaryDirectory() as td:
            cache = storage.Cache(Path(td) / "cache.tsv")
        self.assertEqual(cache.get("http://missing"), {})


class DeadListTest(unittest.TestCase):
    def test_load_and_append(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "dead.txt"
            path.write_text("# comment\nhttp://a\t404\n\nhttp://b\n", encoding="utf-8")
            dead = storage.load_dead_list(path)
            self.assertEqual(dead, {"http://a": "404", "http://b": ""})
            storage.append_dead(path, "http://c", "500")
            dead = storage.load_dead_list(path)
            self.assertEqual(dead["http://c"], "500")

    def test_load_missing(self):
        self.assertEqual(storage.load_dead_list(Path("/nonexistent/dead.txt")), {})


if __name__ == "__main__":
    unittest.main()
