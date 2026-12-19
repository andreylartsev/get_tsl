import sys
import unittest
from pathlib import Path
from xml.dom import minidom

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from common.errors import ConfigError
from get_tsl import xmldsig

SIGNATURE = """<ds:Signature>
  <ds:SignedInfo>
    <ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>
    <ds:SignatureMethod Algorithm="urn:ietf:params:xml:ns:cpxmlsec:algorithms:gostr34102012-gostr34112012-256"/>
    <ds:Reference URI="">
      <ds:Transforms>
        <ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/>
        <ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>
      </ds:Transforms>
      <ds:DigestMethod Algorithm="urn:ietf:params:xml:ns:cpxmlsec:algorithms:gostr34112012-256"/>
      <ds:DigestValue>AAAA</ds:DigestValue>
    </ds:Reference>
  </ds:SignedInfo>
  <ds:SignatureValue>BBBB</ds:SignatureValue>
  <ds:KeyInfo><ds:X509Data><ds:X509Certificate>CCCC</ds:X509Certificate></ds:X509Data></ds:KeyInfo>
</ds:Signature>"""


def build(signature: str = SIGNATURE) -> str:
    return (
        '<root xmlns:ds="http://www.w3.org/2000/09/xmldsig#">'
        f"<data>x</data>{signature}</root>"
    )


def validate(xml: str) -> tuple[str, str, str]:
    dom = minidom.parseString(xml.encode("utf-8"))
    return xmldsig.validate_signature_structure(dom)


class SignatureStructureTest(unittest.TestCase):
    def assertRejected(self, xml: str) -> None:
        with self.assertRaises(ConfigError):
            validate(xml)

    def test_valid_structure(self) -> None:
        self.assertEqual(validate(build()), ("AAAA", "BBBB", "CCCC"))

    def test_two_signatures_rejected(self) -> None:
        self.assertRejected(build(SIGNATURE + SIGNATURE))

    def test_two_references_rejected(self) -> None:
        mutated = SIGNATURE.replace(
            '<ds:Reference URI="">',
            '<ds:Reference URI=""><ds:Reference URI=""></ds:Reference>',
            1,
        )
        self.assertRejected(build(mutated))

    def test_external_uri_rejected(self) -> None:
        self.assertRejected(build(SIGNATURE.replace('URI=""', 'URI="http://evil/"')))

    def test_wrong_transform_rejected(self) -> None:
        mutated = SIGNATURE.replace(
            "xmldsig#enveloped-signature", "xmldsig#base64"
        )
        self.assertRejected(build(mutated))

    def test_wrong_signature_method_rejected(self) -> None:
        mutated = SIGNATURE.replace(
            "gostr34102012-gostr34112012-256", "rsa-sha256"
        )
        self.assertRejected(build(mutated))

    def test_wrong_digest_method_rejected(self) -> None:
        mutated = SIGNATURE.replace(
            'Algorithm="urn:ietf:params:xml:ns:cpxmlsec:algorithms:gostr34112012-256"',
            'Algorithm="urn:ietf:params:xml:ns:cpxmlsec:algorithms:sha1"',
        )
        self.assertRejected(build(mutated))

    def test_multiple_certificates_rejected(self) -> None:
        mutated = SIGNATURE.replace(
            "<ds:X509Certificate>CCCC</ds:X509Certificate>",
            "<ds:X509Certificate>CCCC</ds:X509Certificate>"
            "<ds:X509Certificate>DDDD</ds:X509Certificate>",
        )
        self.assertRejected(build(mutated))

    def test_inclusive_namespaces_rejected(self) -> None:
        mutated = SIGNATURE.replace(
            'Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>',
            'Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#">'
            '<ec:InclusiveNamespaces xmlns:ec="http://www.w3.org/2001/10/xml-exc-c14n#" '
            'PrefixList="ds"/></ds:CanonicalizationMethod>',
            1,
        )
        self.assertRejected(build(mutated))

    def test_unexpected_element_rejected(self) -> None:
        mutated = SIGNATURE.replace(
            "</ds:SignedInfo>", "<ds:Object/></ds:SignedInfo>"
        )
        self.assertRejected(build(mutated))

    def test_missing_digest_rejected(self) -> None:
        mutated = SIGNATURE.replace(
            "<ds:DigestValue>AAAA</ds:DigestValue>", ""
        )
        self.assertRejected(build(mutated))


if __name__ == "__main__":
    unittest.main()
