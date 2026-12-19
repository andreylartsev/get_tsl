import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from common.errors import ConfigError
from get_tsl import fetch, storage


def make_args(**overrides):
    base = {"url": "https://example.org/tsl", "timeout": 1, "insecure": False, "dry_run": False}
    base.update(overrides)
    return SimpleNamespace(**base)


class FetchTslTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.cache_dir = Path(self._tmp.name)
        self.cache_path = self.cache_dir / "http-cache.tsv"
        self.cache = storage.Cache(self.cache_path)
        self.tsl_path = self.cache_dir / "tsl-cache.xml"

    def tearDown(self):
        self._tmp.cleanup()

    def test_download_200(self):
        with patch("get_tsl.fetch.http_fetch", return_value=(200, b"<xml/>", {"etag": "e"})):
            body = fetch.fetch_tsl(make_args(), self.cache, self.tsl_path)
        self.assertEqual(body, b"<xml/>")
        self.assertEqual(self.tsl_path.read_bytes(), b"<xml/>")
        self.assertTrue(self.cache_path.exists())
        self.assertEqual(self.cache.get("https://example.org/tsl")["etag"], "e")

    def test_not_modified_uses_cache(self):
        self.tsl_path.write_bytes(b"CACHED")
        with patch("get_tsl.fetch.http_fetch", return_value=(304, b"", {})):
            body = fetch.fetch_tsl(make_args(), self.cache, self.tsl_path)
        self.assertEqual(body, b"CACHED")
        self.assertTrue(self.cache_path.exists())

    def test_network_error_uses_cache(self):
        self.tsl_path.write_bytes(b"CACHED")
        with patch("get_tsl.fetch.http_fetch", side_effect=OSError("down")):
            body = fetch.fetch_tsl(make_args(), self.cache, self.tsl_path)
        self.assertEqual(body, b"CACHED")

    def test_network_error_without_cache(self):
        with patch("get_tsl.fetch.http_fetch", side_effect=OSError("down")), self.assertRaises(ConfigError):
            fetch.fetch_tsl(make_args(), self.cache, self.tsl_path)

    def test_http_error_uses_cache(self):
        self.tsl_path.write_bytes(b"CACHED")
        with patch("get_tsl.fetch.http_fetch", return_value=(500, b"", {})):
            body = fetch.fetch_tsl(make_args(), self.cache, self.tsl_path)
        self.assertEqual(body, b"CACHED")

    def test_http_error_without_cache(self):
        with patch("get_tsl.fetch.http_fetch", return_value=(500, b"", {})), self.assertRaises(ConfigError):
            fetch.fetch_tsl(make_args(), self.cache, self.tsl_path)

    def test_dry_run_does_not_write(self):
        with patch("get_tsl.fetch.http_fetch", return_value=(200, b"<xml/>", {})):
            body = fetch.fetch_tsl(
                make_args(dry_run=True), self.cache, self.tsl_path
            )
        self.assertEqual(body, b"<xml/>")
        self.assertFalse(self.tsl_path.exists())
        self.assertFalse(self.cache_path.exists())


if __name__ == "__main__":
    unittest.main()
