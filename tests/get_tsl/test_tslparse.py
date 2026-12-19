import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from common.errors import ConfigError
from get_tsl import tslparse

VALID_XML = (
    "<АккредитованныеУдостоверяющиеЦентры>"
    "<УдостоверяющийЦентр>"
    "<СтатусАккредитации><Статус>Действует</Статус></СтатусАккредитации>"
    "<АдресСИнформациейПоУЦ>https://ca.example/</АдресСИнформациейПоУЦ>"
    "<ДанныеСертификата>"
    "<Отпечаток>AB CD</Отпечаток>"
    "<Данные>AAAA</Данные>"
    "</ДанныеСертификата>"
    "<АдресаСписковОтзыва>"
    "<Адрес>http://cdp2.example/a.crl</Адрес>"
    "<Адрес> http://cdp1.example/a.crl </Адрес>"
    "</АдресаСписковОтзыва>"
    "<АдресаСписковОтзыва>"
    "<Адрес>ftp://bad.example/x.crl</Адрес>"
    "<Адрес>https://cdp.example/b.crl</Адрес>"
    "</АдресаСписковОтзыва>"
    "</УдостоверяющийЦентр>"
    "</АккредитованныеУдостоверяющиеЦентры>"
)


class NameHelpersTest(unittest.TestCase):
    def test_local_name(self):
        self.assertEqual(tslparse.local_name("{urn:x}Tag"), "Tag")
        self.assertEqual(tslparse.local_name("Tag"), "Tag")

    def test_find_text(self):
        elem = ET.fromstring("<a><b>1</b><b>2</b><c> </c></a>")
        self.assertEqual(tslparse.find_first_text(elem, "b"), "1")
        self.assertEqual(tslparse.find_all_text(elem, "b"), ["1", "2"])
        self.assertEqual(tslparse.find_first_text(elem, "c"), "")


class ParseTslTest(unittest.TestCase):
    def test_valid(self):
        root = tslparse.parse_tsl(VALID_XML.encode("utf-8"))
        self.assertEqual(tslparse.local_name(root.tag), "АккредитованныеУдостоверяющиеЦентры")

    def test_wrong_root(self):
        with self.assertRaises(ConfigError):
            tslparse.parse_tsl(b"<other/>")

    def test_invalid_xml(self):
        with self.assertRaises(ConfigError):
            tslparse.parse_tsl(b"<broken>")

    def test_doctype_rejected(self):
        with self.assertRaises(ConfigError):
            tslparse.parse_tsl(b'<!DOCTYPE a><a/>')


class FilterTest(unittest.TestCase):
    def test_normalize_url(self):
        self.assertEqual(tslparse.normalize_url("  http://a  "), "http://a")

    def test_load_ca_filter(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "filter.txt"
            path.write_text("# c\nhttps://a\n\n https://b \n", encoding="utf-8")
            items = tslparse.load_ca_filter(str(path), ["https://c"])
        self.assertEqual(items, ["https://a", "https://b", "https://c"])

    def test_load_ca_filter_missing(self):
        with self.assertRaises(ConfigError):
            tslparse.load_ca_filter("/nonexistent/filter.txt", [])

    def test_iter_ca_nodes(self):
        root = tslparse.parse_tsl(VALID_XML.encode("utf-8"))
        active = list(tslparse.iter_ca_nodes(root, only_active=True, ca_filter=[]))
        self.assertEqual(len(active), 1)
        filtered = list(
            tslparse.iter_ca_nodes(
                root, only_active=True, ca_filter=["https://ca.example/"]
            )
        )
        self.assertEqual(len(filtered), 1)
        none = list(tslparse.iter_ca_nodes(root, only_active=True, ca_filter=["x"]))
        self.assertEqual(none, [])


class GroupTest(unittest.TestCase):
    def test_normalize_group(self):
        group = tslparse._normalize_group(
            [" http://b ", "http://a", "http://a", "ftp://x", ""]
        )
        self.assertEqual(group, ["http://b", "http://a", "ftp://x"])

    def test_unsupported_schemes_warned(self):
        with patch.object(tslparse.LOG, "warning") as warning:
            group = tslparse._normalize_group(
                ["ldap://a", "file:///etc/passwd", "mailto:a@b", "http://ok"]
            )
        self.assertEqual(group, ["http://ok"])
        self.assertEqual(warning.call_count, 3)
        self.assertIn("ldap", warning.call_args_list[0].args[1])
        self.assertIn("file", warning.call_args_list[1].args[1])


class ExtractTest(unittest.TestCase):
    def test_extract_certs_and_crls(self):
        root = tslparse.parse_tsl(VALID_XML.encode("utf-8"))
        result = tslparse.extract_certs_and_crls(
            root, only_active=True, ca_filter=[]
        )
        self.assertEqual(result.certs, [("abcd", "AAAA")])
        self.assertEqual(
            result.crl_groups,
            [
                ["http://cdp2.example/a.crl", "http://cdp1.example/a.crl"],
                ["ftp://bad.example/x.crl", "https://cdp.example/b.crl"],
            ],
        )


if __name__ == "__main__":
    unittest.main()
