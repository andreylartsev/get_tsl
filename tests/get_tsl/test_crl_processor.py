import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from common.errors import ConfigError
from get_tsl.crl import CrlProcessor


class FakeCache:
    def __init__(self, rows=None):
        self.rows = dict(rows or {})
        self.set_calls = []
        self.saved = 0

    def get(self, url):
        return self.rows.get(url, {})

    def set(self, url, **kwargs):
        self.set_calls.append((url, kwargs))
        self.rows[url] = dict(kwargs)

    def save(self):
        self.saved += 1


def make_args(**overrides):
    base = {
        "timeout": 1,
        "insecure": False,
        "dry_run": False,
        "ignore_dead_crl_list": True,
        "openssl": "openssl",
        "crl_keep": 2,
        "max_crl_bytes": 50 * 1024 * 1024,
    }
    base.update(overrides)
    return SimpleNamespace(**base)


def ok_parse(data, *, openssl_bin):
    return b"DER", {"aki": "aa", "this_update": "20260101T000000Z"}


def ok_publish(der, meta, out_dir, *, dry_run, keep):
    return True, "file.crl", 0


class CrlProcessorTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.out_dir = Path(self._tmp.name)
        self.dead_path = self.out_dir / "dead.txt"

    def tearDown(self):
        self._tmp.cleanup()

    def make_processor(self, args, *, fetch, parse=ok_parse, publish=ok_publish, cache=None, dead=None):
        return CrlProcessor(
            args,
            self.out_dir,
            cache or FakeCache(),
            dead or {},
            self.dead_path,
            fetch=fetch,
            parse=parse,
            publish=publish,
        )

    def test_success_new(self):
        calls = []

        def fetch(url, *, timeout, insecure, cache_row, conditional, max_bytes):
            calls.append((url, max_bytes))
            return 200, b"CRL", {"etag": "e"}

        cache = FakeCache()
        proc = self.make_processor(make_args(max_crl_bytes=123), fetch=fetch, cache=cache)
        stats = proc.process([["http://a"]])
        self.assertEqual((stats.new, stats.cached, stats.errors), (1, 0, 0))
        self.assertEqual(calls, [("http://a", 123)])
        self.assertEqual(cache.saved, 1)

    def test_alternative_second_succeeds(self):
        calls = []

        def fetch(url, *, timeout, insecure, cache_row, conditional, max_bytes):
            calls.append(url)
            if url.endswith("a"):
                raise OSError("down")
            return 200, b"CRL", {}

        proc = self.make_processor(make_args(), fetch=fetch)
        stats = proc.process([["http://a", "http://b"]])
        self.assertEqual((stats.new, stats.errors), (1, 0))
        self.assertEqual(calls, ["http://a", "http://b"])

    def test_first_success_stops_alternatives(self):
        calls = []

        def fetch(url, *, timeout, insecure, cache_row, conditional, max_bytes):
            calls.append(url)
            return 200, b"CRL", {}

        proc = self.make_processor(make_args(), fetch=fetch)
        proc.process([["http://a", "http://b"]])
        self.assertEqual(calls, ["http://a"])

    def test_not_modified(self):
        (self.out_dir / "old.crl").write_bytes(b"OLD")
        cache = FakeCache(
            {"http://a": {"local_file": "old.crl", "etag": "e", "sha256": "s"}}
        )
        seen = {}

        def fetch(url, *, timeout, insecure, cache_row, conditional, max_bytes):
            seen["conditional"] = conditional
            return 304, b"", {}

        proc = self.make_processor(make_args(), fetch=fetch, cache=cache)
        stats = proc.process([["http://a"]])
        self.assertTrue(seen["conditional"])
        self.assertEqual((stats.cached, stats.new, stats.errors), (1, 0, 0))
        self.assertEqual(cache.saved, 1)

    def test_fetch_error(self):
        def fetch(url, *, timeout, insecure, cache_row, conditional, max_bytes):
            raise OSError("boom")

        proc = self.make_processor(make_args(), fetch=fetch)
        stats = proc.process([["http://a"]])
        self.assertEqual((stats.errors, stats.new), (1, 0))

    def test_format_error(self):
        def fetch(url, *, timeout, insecure, cache_row, conditional, max_bytes):
            return 200, b"bad", {}

        def parse(data, *, openssl_bin):
            raise ConfigError("bad format")

        proc = self.make_processor(make_args(), fetch=fetch, parse=parse)
        stats = proc.process([["http://a"]])
        self.assertEqual((stats.errors, stats.new), (1, 0))

    def test_dead_address_skipped(self):
        calls = []

        def fetch(url, *, timeout, insecure, cache_row, conditional, max_bytes):
            calls.append(url)
            return 200, b"CRL", {}

        proc = self.make_processor(
            make_args(ignore_dead_crl_list=False),
            fetch=fetch,
            dead={"http://a": "404"},
        )
        stats = proc.process([["http://a"]])
        self.assertEqual(calls, [])
        self.assertEqual((stats.skipped_dead, stats.errors), (1, 1))

    def test_dry_run_does_not_write_cache(self):
        cache = FakeCache()

        def fetch(url, *, timeout, insecure, cache_row, conditional, max_bytes):
            return 200, b"CRL", {}

        def publish(der, meta, out_dir, *, dry_run, keep):
            return True, "file.crl", 2

        proc = self.make_processor(
            make_args(dry_run=True), fetch=fetch, publish=publish, cache=cache
        )
        stats = proc.process([["http://a"]])
        self.assertEqual((stats.new, stats.pruned), (1, 2))
        self.assertEqual(cache.set_calls, [])
        self.assertEqual(cache.saved, 0)

    def test_http_error(self):
        def fetch(url, *, timeout, insecure, cache_row, conditional, max_bytes):
            return 500, b"", {}

        proc = self.make_processor(make_args(), fetch=fetch)
        stats = proc.process([["http://a"]])
        self.assertEqual((stats.errors, stats.new), (1, 0))

    def test_newly_dead_address_counted_as_skipped(self):
        calls = []

        def fetch(url, *, timeout, insecure, cache_row, conditional, max_bytes):
            calls.append(url)
            if url == "http://a":
                return 404, b"", {}
            return 200, b"CRL", {}

        proc = self.make_processor(
            make_args(ignore_dead_crl_list=False), fetch=fetch
        )
        with patch("get_tsl.crl.should_mark_dead", return_value=(True, 404)):
            stats = proc.process([["http://a", "http://b"]])
        self.assertEqual(calls, ["http://a", "http://b"])
        self.assertEqual((stats.new, stats.skipped_dead, stats.errors), (1, 1, 0))
        self.assertIn("http://a", self.dead_path.read_text(encoding="utf-8"))

    def test_newly_dead_address_in_failed_group(self):
        def fetch(url, *, timeout, insecure, cache_row, conditional, max_bytes):
            return 404, b"", {}

        proc = self.make_processor(
            make_args(ignore_dead_crl_list=False), fetch=fetch
        )
        with patch("get_tsl.crl.should_mark_dead", return_value=(True, 404)):
            stats = proc.process([["http://a"]])
        self.assertEqual((stats.new, stats.skipped_dead, stats.errors), (0, 1, 1))

    def test_reused_address_counted_cached(self):
        calls = []

        def fetch(url, *, timeout, insecure, cache_row, conditional, max_bytes):
            calls.append(url)
            return 200, b"CRL", {}

        proc = self.make_processor(make_args(), fetch=fetch)
        stats = proc.process([["http://a"], ["http://a"]])
        self.assertEqual((stats.new, stats.cached), (1, 1))
        self.assertEqual(calls, ["http://a"])


if __name__ == "__main__":
    unittest.main()
