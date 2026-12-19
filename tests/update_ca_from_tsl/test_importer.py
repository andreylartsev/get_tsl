import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from common.errors import ParseFileError, StoreImportError
from update_ca_from_tsl import importer
from update_ca_from_tsl.importer import ImportIndex, import_directory
from update_ca_from_tsl.x509objects import ParsedObject


class FakeCertMgr:
    def __init__(self, fail=(), in_store=(), list_error=None):
        self.calls = []
        self.fail = set(fail)
        self.in_store = set(in_store)
        self.list_calls = []
        self.list_error = list_error

    def store_for(self, kind):
        return "uCA"

    def command_for(self, path, kind):
        return ["certmgr", "-inst", kind, str(path)]

    def certificate_exists(self, der):
        self.list_calls.append(der)
        if self.list_error:
            raise StoreImportError(self.list_error)
        return der in self.in_store

    def install(self, path, kind):
        self.calls.append((path.name, kind))
        if path.name in self.fail:
            raise StoreImportError("store denied")


def obj(kind, identity, digest="d", der=b""):
    return ParsedObject(kind=kind, der=der, sha256=digest, identity=identity, meta={})


class ImportDirectoryTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name) / "in"
        self.root.mkdir()
        self.cache = Path(self._tmp.name) / "cache"
        self.index = ImportIndex(self.cache / importer.INDEX_NAME)

    def tearDown(self):
        self._tmp.cleanup()

    def _write(self, name, data=b"x"):
        path = self.root / name
        path.write_bytes(data)
        return path

    def _run(self, certmgr, parse, *, dry_run=False, index=None):
        with (
            patch("update_ca_from_tsl.importer.sha256_file", return_value="filedigest"),
            patch("update_ca_from_tsl.importer.parse_file", side_effect=parse),
        ):
            return import_directory(
                self.root,
                certmgr=certmgr,
                openssl_bin="openssl",
                index=self.index if index is None else index,
                dry_run=dry_run,
            )

    def test_import_cert_and_crl(self):
        self._write("a.cer")
        self._write("b.crl")

        def parse(path, *, openssl_bin):
            if path.suffix == ".cer":
                return obj("cert", "cert:1")
            return obj("crl", "crl:2")

        mgr = FakeCertMgr()
        result = self._run(mgr, parse)
        self.assertEqual(result.stats.found, 2)
        self.assertEqual((result.stats.imported_certs, result.stats.imported_crls), (1, 1))
        self.assertEqual(result.exit_code, 0)
        self.assertEqual(len(mgr.calls), 2)

    def test_duplicate_within_run(self):
        self._write("a.cer")
        self._write("b.cer")
        mgr = FakeCertMgr()
        result = self._run(mgr, lambda path, *, openssl_bin: obj("cert", "cert:1"))
        self.assertEqual(result.stats.imported_certs, 1)
        self.assertEqual(result.stats.duplicates, 1)
        self.assertEqual(len(mgr.calls), 1)

    def test_duplicate_across_runs(self):
        self._write("a.cer")
        parse = lambda path, *, openssl_bin: obj("cert", "cert:1")  # noqa: E731
        self._run(FakeCertMgr(), parse)
        result = self._run(FakeCertMgr(), parse)
        self.assertEqual(result.stats.imported_certs, 0)
        self.assertEqual(result.stats.duplicates, 1)

    def test_cert_already_in_store_is_duplicate(self):
        self._write("a.cer")
        mgr = FakeCertMgr(in_store={b"stored"})
        result = self._run(
            mgr,
            lambda path, *, openssl_bin: obj("cert", "cert:1", der=b"stored"),
        )
        self.assertEqual(result.stats.duplicates, 1)
        self.assertEqual(result.stats.imported_certs, 0)
        self.assertEqual(result.stats.import_errors, 0)
        self.assertEqual(result.exit_code, 0)
        self.assertEqual(mgr.calls, [])
        self.assertIn("cert:1", self.index.path.read_text(encoding="utf-8"))

    def test_store_found_cert_is_cached_in_index(self):
        self._write("a.cer")
        parse = lambda path, *, openssl_bin: obj(  # noqa: E731
            "cert", "cert:1", der=b"stored"
        )
        self._run(FakeCertMgr(in_store={b"stored"}), parse)
        index = ImportIndex(self.cache / importer.INDEX_NAME)
        mgr = FakeCertMgr()
        result = self._run(mgr, parse, index=index)
        self.assertEqual(result.stats.duplicates, 1)
        self.assertEqual(result.stats.imported_certs, 0)
        self.assertEqual(mgr.list_calls, [])
        self.assertEqual(mgr.calls, [])

    def test_store_lookup_error(self):
        self._write("a.cer")
        mgr = FakeCertMgr(list_error="lookup failed")
        result = self._run(
            mgr,
            lambda path, *, openssl_bin: obj("cert", "cert:1"),
        )
        self.assertEqual(result.stats.import_errors, 1)
        self.assertEqual(result.exit_code, 3)
        self.assertEqual(mgr.calls, [])

    def test_crl_does_not_query_cert_store(self):
        self._write("a.crl")
        mgr = FakeCertMgr()
        result = self._run(
            mgr,
            lambda path, *, openssl_bin: obj("crl", "crl:1"),
        )
        self.assertEqual(mgr.list_calls, [])
        self.assertEqual(result.stats.imported_crls, 1)

    def test_dry_run_cert_in_store_is_duplicate(self):
        self._write("a.cer")
        mgr = FakeCertMgr(in_store={b"stored"})
        result = self._run(
            mgr,
            lambda path, *, openssl_bin: obj("cert", "cert:1", der=b"stored"),
            dry_run=True,
        )
        self.assertEqual(result.stats.duplicates, 1)
        self.assertEqual(result.stats.imported_certs, 0)
        self.assertEqual(mgr.calls, [])
        self.assertFalse(self.index.path.exists())

    def test_dry_run_does_not_install(self):
        self._write("a.cer")
        mgr = FakeCertMgr()
        result = self._run(
            mgr,
            lambda path, *, openssl_bin: obj("cert", "cert:1"),
            dry_run=True,
        )
        self.assertEqual(mgr.calls, [])
        self.assertEqual(result.stats.imported_certs, 1)
        self.assertFalse(self.index.path.exists())

    def test_parse_error_continues(self):
        self._write("a.cer")
        self._write("b.cer")

        def parse(path, *, openssl_bin):
            if path.name == "a.cer":
                raise ParseFileError("bad")
            return obj("cert", "cert:2")

        result = self._run(FakeCertMgr(), parse)
        self.assertEqual(result.stats.parse_errors, 1)
        self.assertEqual(result.stats.imported_certs, 1)
        self.assertEqual(result.exit_code, 2)

    def test_import_error(self):
        self._write("a.cer")
        result = self._run(
            FakeCertMgr(fail={"a.cer"}),
            lambda path, *, openssl_bin: obj("cert", "cert:1"),
        )
        self.assertEqual(result.stats.import_errors, 1)
        self.assertEqual(result.exit_code, 3)

    def test_ignores_other_extensions(self):
        self._write("a.txt")
        mgr = FakeCertMgr()
        result = self._run(mgr, lambda path, *, openssl_bin: obj("cert", "cert:1"))
        self.assertEqual(result.stats.found, 0)
        self.assertEqual(mgr.calls, [])

    def test_skips_symlink(self):
        real = self._write("real.cer")
        link = self.root / "link.cer"
        try:
            os.symlink(real, link)
        except (OSError, NotImplementedError):
            self.skipTest("symlinks not supported")
        mgr = FakeCertMgr()
        result = self._run(mgr, lambda path, *, openssl_bin: obj("cert", "cert:1"))
        self.assertEqual(result.stats.found, 1)
        self.assertEqual([name for name, _ in mgr.calls], ["real.cer"])

    def test_subdirectories_not_scanned(self):
        nested = self.root / "sub"
        nested.mkdir()
        (nested / "a.cer").write_bytes(b"x")
        mgr = FakeCertMgr()
        result = self._run(mgr, lambda path, *, openssl_bin: obj("cert", "cert:1"))
        self.assertEqual(result.stats.found, 0)
        self.assertEqual(mgr.calls, [])


if __name__ == "__main__":
    unittest.main()
