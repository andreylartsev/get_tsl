import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from common.errors import ConfigError
from get_tsl import xmldsig


class C14nVectorsTest(unittest.TestCase):
    def test_simple_namespace(self) -> None:
        self.assertEqual(
            xmldsig.canonicalize_exc(b'<a xmlns="urn:x"><b>1</b></a>'),
            b'<a xmlns="urn:x"><b>1</b></a>',
        )

    def test_unused_namespace_not_rendered(self) -> None:
        self.assertEqual(
            xmldsig.canonicalize_exc(
                b'<a xmlns="urn:x" xmlns:u="urn:unused"><b/></a>'
            ),
            b'<a xmlns="urn:x"><b></b></a>',
        )

    def test_inherited_namespace_rendered_on_subset(self) -> None:
        self.assertEqual(
            xmldsig.canonicalize_exc(
                b'<root xmlns:x="urn:x"><x:s><x:c/></x:s></root>',
                subset_tag=("urn:x", "s"),
            ),
            b'<x:s xmlns:x="urn:x"><x:c></x:c></x:s>',
        )

    def test_escaping_text_and_attributes(self) -> None:
        self.assertEqual(
            xmldsig.canonicalize_exc(
                b'<a xmlns="urn:x" t="a&amp;b&#9;c">x&lt;y&amp;z&gt;</a>'
            ),
            b'<a xmlns="urn:x" t="a&amp;b&#x9;c">x&lt;y&amp;z&gt;</a>',
        )

    def test_xml_namespace_attribute(self) -> None:
        self.assertEqual(
            xmldsig.canonicalize_exc(
                b'<a xmlns="urn:x" xml:lang="ru">t</a>'
            ),
            b'<a xmlns="urn:x" xml:lang="ru">t</a>',
        )

    def test_default_namespace_undeclaration(self) -> None:
        self.assertEqual(
            xmldsig.canonicalize_exc(
                b'<a xmlns="urn:x"><b xmlns=""><c/></b></a>'
            ),
            b'<a xmlns="urn:x"><b xmlns=""><c></c></b></a>',
        )

    def test_comments_and_pi_excluded(self) -> None:
        self.assertEqual(
            xmldsig.canonicalize_exc(b'<a xmlns="urn:x">x<!--c--><?pi?></a>'),
            b'<a xmlns="urn:x">x</a>',
        )

    def test_attribute_ordering(self) -> None:
        self.assertEqual(
            xmldsig.canonicalize_exc(b'<a xmlns="urn:x" b="2" a="1"/>'),
            b'<a xmlns="urn:x" a="1" b="2"></a>',
        )

    def test_reject_doctype(self) -> None:
        with self.assertRaises(ConfigError):
            xmldsig.canonicalize_exc(
                b'<!DOCTYPE a [<!ENTITY x "y">]><a xmlns="urn:x">&x;</a>'
            )

    def test_ambiguous_subset_rejected(self) -> None:
        with self.assertRaises(ConfigError):
            xmldsig.canonicalize_exc(
                b'<root xmlns:x="urn:x"><x:s/><x:s/></root>',
                subset_tag=("urn:x", "s"),
            )


if __name__ == "__main__":
    unittest.main()
