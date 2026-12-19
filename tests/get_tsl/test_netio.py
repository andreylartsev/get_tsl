import io
import sys
import unittest
import urllib.error
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from common.errors import ConfigError
from get_tsl import netio


class FakeResponse:
    def __init__(self, body=b"", status=200, headers=None):
        self._body = body
        self._status = status
        self.headers = headers or {}

    def read(self, size):
        chunk = self._body[:size]
        self._body = self._body[size:]
        return chunk

    def getcode(self):
        return self._status

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False


class FakeOpener:
    def __init__(self, response=None, error=None):
        self._response = response
        self._error = error

    def open(self, _req, timeout=None):
        if self._error is not None:
            raise self._error
        return self._response


class ValidateUrlTest(unittest.TestCase):
    def test_allowed(self):
        netio.validate_url("https://example.org/path")
        netio.validate_url("http://example.org")

    def test_rejected(self):
        for url in (
            "ftp://example.org/x",
            "file:///etc/passwd",
            "",
            "http://localhost/x",
            "http:///x",
        ):
            with self.assertRaises(ConfigError, msg=url):
                netio.validate_url(url)

    def test_redirect_rejects_bad_scheme(self):
        handler = netio._SafeRedirectHandler()
        with self.assertRaises(ConfigError):
            handler.redirect_request(None, None, 302, "Found", {}, "ftp://x/y")


class ReadLimitedTest(unittest.TestCase):
    def test_under_limit(self):
        resp = FakeResponse(b"abcdef")
        self.assertEqual(netio._read_limited(resp, 10), b"abcdef")

    def test_over_limit(self):
        resp = FakeResponse(b"abcdef")
        with self.assertRaises(ConfigError):
            netio._read_limited(resp, 3)


class HttpTest(unittest.TestCase):
    def test_fetch_ok(self):
        resp = FakeResponse(b"<xml/>", 200, {"ETag": "e"})
        with patch("get_tsl.netio._build_opener", return_value=FakeOpener(resp)):
            code, body, headers = netio.http_fetch(
                "https://example.org/x", timeout=1, insecure=False
            )
        self.assertEqual((code, body), (200, b"<xml/>"))
        self.assertEqual(headers["etag"], "e")

    def test_fetch_http_error(self):
        err = urllib.error.HTTPError(
            "https://example.org/x", 404, "nf", {"X": "y"}, io.BytesIO(b"err")
        )
        with patch("get_tsl.netio._build_opener", return_value=FakeOpener(error=err)):
            code, body, headers = netio.http_fetch(
                "https://example.org/x", timeout=1, insecure=False
            )
        self.assertEqual(code, 404)
        self.assertEqual(body, b"err")
        self.assertEqual(headers["x"], "y")

    def test_head_ok(self):
        resp = FakeResponse(b"", 200)
        with patch("get_tsl.netio._build_opener", return_value=FakeOpener(resp)):
            self.assertEqual(
                netio.http_head("https://example.org/x", timeout=1, insecure=False),
                200,
            )

    def test_head_error_returns_zero(self):
        with patch(
            "get_tsl.netio._build_opener",
            return_value=FakeOpener(error=OSError("down")),
        ):
            self.assertEqual(
                netio.http_head("https://example.org/x", timeout=1, insecure=False),
                0,
            )

    def test_is_permanent_http_error(self):
        for code in (403, 404, 410):
            self.assertTrue(netio.is_permanent_http_error(code))
        for code in (200, 500, 503):
            self.assertFalse(netio.is_permanent_http_error(code))


if __name__ == "__main__":
    unittest.main()
