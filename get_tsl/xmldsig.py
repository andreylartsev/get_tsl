from __future__ import annotations

import base64
import logging
import os
import shutil
import subprocess
import tempfile
from pathlib import Path
from xml.dom import Node, minidom
from xml.parsers.expat import ExpatError

from common.errors import ConfigError

_LXML_IMPORT_ERROR = ""
try:
    from lxml import etree as _lxml_etree  # type: ignore[import-not-found]
except ImportError as e:  # pragma: no cover - exercised when dependency missing
    _lxml_etree = None
    _LXML_IMPORT_ERROR = str(e)

LOG = logging.getLogger("get_tsl.xmldsig")

DS_NS = "http://www.w3.org/2000/09/xmldsig#"
XML_NS = "http://www.w3.org/XML/1998/namespace"
XMLNS_NS = "http://www.w3.org/2000/xmlns/"
ALG_EXC_C14N = "http://www.w3.org/2001/10/xml-exc-c14n#"
ALG_ENVELOPED_SIGNATURE = "http://www.w3.org/2000/09/xmldsig#enveloped-signature"
ALG_GOST_SIGNATURE = (
    "urn:ietf:params:xml:ns:cpxmlsec:algorithms:gostr34102012-gostr34112012-256"
)
ALG_GOST_DIGEST = "urn:ietf:params:xml:ns:cpxmlsec:algorithms:gostr34112012-256"


def _reject_unsafe_xml(xml_bytes: bytes) -> None:
    probe = xml_bytes.lower()
    if b"<!doctype" in probe or b"<!entity" in probe:
        raise ConfigError("XML содержит запрещённые декларации (DOCTYPE/ENTITY)")


def _ensure_lxml() -> None:
    if _lxml_etree is None:
        reason = f" (причина импорта: {_LXML_IMPORT_ERROR})" if _LXML_IMPORT_ERROR else ""
        raise ConfigError(
            "для проверки подписи требуется пакет lxml (канонизация Exc-C14N); "
            f"установите его для текущего интерпретатора: python3 -m pip install -r "
            f"requirements.txt{reason}"
        )


def _safe_lxml_parse(xml_bytes: bytes) -> _lxml_etree._ElementTree:
    _ensure_lxml()
    parser = _lxml_etree.XMLParser(
        resolve_entities=False,
        load_dtd=False,
        no_network=True,
        huge_tree=False,
        remove_comments=True,
        remove_pis=True,
    )
    try:
        return _lxml_etree.fromstring(xml_bytes, parser=parser).getroottree()
    except Exception as e:
        raise ConfigError(f"не удалось разобрать XML: {e}") from e


def _reject_subset_nodes(nodes: list[object], local: str) -> None:
    if len(nodes) != 1:
        raise ConfigError(f"элемент {local}: ожидается ровно один, найдено {len(nodes)}")


def canonicalize_exc(
    xml_bytes: bytes,
    *,
    exclude_tag: tuple[str, str] | None = None,
    subset_tag: tuple[str, str] | None = None,
) -> bytes:
    _reject_unsafe_xml(xml_bytes)
    tree = _safe_lxml_parse(xml_bytes)
    subset = None
    if subset_tag:
        ns, local = subset_tag
        nodes = tree.xpath(f"//*[local-name()='{local}' and namespace-uri()='{ns}']")
        _reject_subset_nodes(nodes, local)
        subset = nodes[0]

    exc_kwargs = {"exclusive": True, "with_comments": False}
    if exclude_tag is None:
        return _lxml_etree.tostring(
            subset if subset is not None else tree,
            method="c14n",
            **exc_kwargs,
        )

    ns, local = exclude_tag
    filtered = _safe_lxml_parse(xml_bytes)
    for node in filtered.xpath(f"//*[local-name()='{local}' and namespace-uri()='{ns}']"):
        parent = node.getparent()
        if parent is not None:
            parent.remove(node)
    if subset_tag:
        ns_s, local_s = subset_tag
        nodes = filtered.xpath(
            f"//*[local-name()='{local_s}' and namespace-uri()='{ns_s}']"
        )
        _reject_subset_nodes(nodes, local_s)
        subset = nodes[0]
    return _lxml_etree.tostring(
        subset if subset is not None else filtered,
        method="c14n",
        **exc_kwargs,
    )


def _element_children(node: minidom.Node) -> list[minidom.Element]:
    return [c for c in node.childNodes if c.nodeType == Node.ELEMENT_NODE]


def _require_single(parent: minidom.Node, local: str, where: str) -> minidom.Element:
    found = [
        c
        for c in _element_children(parent)
        if c.namespaceURI == DS_NS and c.localName == local
    ]
    if len(found) != 1:
        raise ConfigError(
            f"{where}: ожидается ровно один ds:{local}, найдено {len(found)}"
        )
    return found[0]


def _reject_unexpected(parent: minidom.Node, allowed: set[str], where: str) -> None:
    for child in _element_children(parent):
        if child.namespaceURI != DS_NS or child.localName not in allowed:
            raise ConfigError(f"{where}: неожиданный элемент {child.tagName}")


def _require_no_elements(node: minidom.Node, where: str) -> None:
    if _element_children(node):
        raise ConfigError(f"{where}: неожиданный вложенный элемент")


def _require_algorithm(node: minidom.Element, expected: str, where: str) -> None:
    actual = node.getAttribute("Algorithm")
    if actual != expected:
        raise ConfigError(f"{where}: неподдерживаемый алгоритм {actual!r}")


def _node_text(node: minidom.Node, where: str) -> str:
    parts: list[str] = []
    for child in node.childNodes:
        if child.nodeType in (Node.TEXT_NODE, Node.CDATA_SECTION_NODE):
            parts.append(child.data)
    value = "".join("".join(parts).split())
    if not value:
        raise ConfigError(f"{where}: пустое значение")
    return value


def validate_signature_structure(dom: minidom.Document) -> tuple[str, str, str]:
    expected = {
        "Signature": 1,
        "SignedInfo": 1,
        "SignatureValue": 1,
        "Reference": 1,
        "CanonicalizationMethod": 1,
        "SignatureMethod": 1,
        "Transforms": 1,
        "Transform": 2,
        "DigestMethod": 1,
        "DigestValue": 1,
        "KeyInfo": 1,
        "X509Data": 1,
        "X509Certificate": 1,
    }
    for local, count in expected.items():
        actual = len(dom.getElementsByTagNameNS(DS_NS, local))
        if actual != count:
            raise ConfigError(
                f"неоднозначная структура подписи: ds:{local} найдено {actual}, "
                f"ожидается {count}"
            )

    signature = dom.getElementsByTagNameNS(DS_NS, "Signature")[0]
    _reject_unexpected(
        signature, {"SignedInfo", "SignatureValue", "KeyInfo"}, "Signature"
    )

    signed_info = _require_single(signature, "SignedInfo", "Signature")
    _reject_unexpected(
        signed_info,
        {"CanonicalizationMethod", "SignatureMethod", "Reference"},
        "SignedInfo",
    )
    c14n_method = _require_single(signed_info, "CanonicalizationMethod", "SignedInfo")
    _require_algorithm(c14n_method, ALG_EXC_C14N, "CanonicalizationMethod")
    _require_no_elements(c14n_method, "CanonicalizationMethod")
    sig_method = _require_single(signed_info, "SignatureMethod", "SignedInfo")
    _require_algorithm(sig_method, ALG_GOST_SIGNATURE, "SignatureMethod")
    _require_no_elements(sig_method, "SignatureMethod")

    reference = _require_single(signed_info, "Reference", "SignedInfo")
    if reference.getAttribute("URI") != "":
        raise ConfigError(
            "Reference URI должен указывать на весь документ (пустой URI)"
        )
    _reject_unexpected(
        reference, {"Transforms", "DigestMethod", "DigestValue"}, "Reference"
    )

    transforms = _require_single(reference, "Transforms", "Reference")
    _reject_unexpected(transforms, {"Transform"}, "Transforms")
    transform_nodes = _element_children(transforms)
    _require_algorithm(transform_nodes[0], ALG_ENVELOPED_SIGNATURE, "Transform[1]")
    _require_algorithm(transform_nodes[1], ALG_EXC_C14N, "Transform[2]")
    _require_no_elements(transform_nodes[0], "Transform enveloped")
    _require_no_elements(transform_nodes[1], "Transform exc-c14n")

    digest_method = _require_single(reference, "DigestMethod", "Reference")
    _require_algorithm(digest_method, ALG_GOST_DIGEST, "DigestMethod")
    _require_no_elements(digest_method, "DigestMethod")
    digest_value = _require_single(reference, "DigestValue", "Reference")
    _require_no_elements(digest_value, "DigestValue")
    digest_b64 = _node_text(digest_value, "DigestValue")

    signature_value = _require_single(signature, "SignatureValue", "Signature")
    _require_no_elements(signature_value, "SignatureValue")
    sig_b64 = _node_text(signature_value, "SignatureValue")

    key_info = _require_single(signature, "KeyInfo", "Signature")
    _reject_unexpected(key_info, {"X509Data"}, "KeyInfo")
    x509_data = _require_single(key_info, "X509Data", "KeyInfo")
    _reject_unexpected(x509_data, {"X509Certificate"}, "X509Data")
    cert_node = _require_single(x509_data, "X509Certificate", "X509Data")
    _require_no_elements(cert_node, "X509Certificate")
    cert_b64 = _node_text(cert_node, "X509Certificate")

    return digest_b64, sig_b64, cert_b64


def _decode_b64(value: str, where: str) -> bytes:
    compact = "".join(value.split())
    compact += "=" * ((-len(compact)) % 4)
    try:
        return base64.b64decode(compact, validate=False)
    except ValueError as e:
        raise ConfigError(f"{where}: ошибка декодирования Base64: {e}") from e


def _check_tool(path: str, name: str) -> None:
    p = Path(path)
    if p.is_absolute():
        if not p.exists() or not os.access(p, os.X_OK):
            raise ConfigError(f"не найден исполняемый файл {name}: {path}")
        return
    if shutil.which(path) is None:
        raise ConfigError(f"не найден исполняемый файл {name}: {path}")


def _run_cmd(args: list[str], *, timeout: int = 120) -> subprocess.CompletedProcess:
    # запускаются фиксированные утилиты (cpverify/csptest), без shell
    return subprocess.run(  # noqa: S603
        args, capture_output=True, timeout=timeout, check=False
    )


def verify_signature(xml_bytes: bytes, *, cprocsp_bin: str) -> None:
    cpverify = str(Path(cprocsp_bin) / "cpverify")
    csptest = str(Path(cprocsp_bin) / "csptest")
    _check_tool(cpverify, "cpverify")
    _check_tool(csptest, "csptest")

    _reject_unsafe_xml(xml_bytes)
    try:
        dom = minidom.parseString(xml_bytes)  # noqa: S318
    except (ExpatError, ValueError, TypeError) as e:
        raise ConfigError(f"не удалось разобрать XML для проверки подписи: {e}") from e

    digest_b64, sig_b64, cert_b64 = validate_signature_structure(dom)

    body_c14n = canonicalize_exc(xml_bytes, exclude_tag=(DS_NS, "Signature"))
    si_c14n = canonicalize_exc(xml_bytes, subset_tag=(DS_NS, "SignedInfo"))

    with tempfile.TemporaryDirectory(prefix="tsl_sig_") as td:
        td_path = Path(td)
        body_path = td_path / "body.xml"
        si_path = td_path / "signedinfo.xml"
        sig_path = td_path / "sig.bin"
        cert_path = td_path / "signer.cer"
        body_path.write_bytes(body_c14n)
        si_path.write_bytes(si_c14n)
        cert_path.write_bytes(_decode_b64(cert_b64, "X509Certificate"))

        expected_digest = _decode_b64(digest_b64, "DigestValue").hex().lower()
        result = _run_cmd([cpverify, "-mk", "-alg", "GR3411_2012_256", str(body_path)])
        if result.returncode != 0:
            err = (result.stderr or result.stdout).decode(
                "utf-8", errors="replace"
            ).strip()
            raise ConfigError(f"не удалось вычислить хэш тела XML (cpverify): {err}")
        actual_digest = (
            (result.stdout or b"").decode("utf-8", errors="replace").strip().lower()
        )
        for token in actual_digest.replace("\r", " ").replace("\n", " ").split():
            if len(token) == 64 and all(c in "0123456789abcdef" for c in token):
                actual_digest = token
                break
        if actual_digest != expected_digest:
            raise ConfigError("хэш XML-документа не совпадает с DigestValue подписи")

        sig_raw = _decode_b64(sig_b64, "SignatureValue")
        if len(sig_raw) != 64:
            raise ConfigError(f"неожиданная длина SignatureValue: {len(sig_raw)}")
        sig_path.write_bytes(sig_raw[::-1])

        result = _run_cmd(
            [
                csptest,
                "-keyset",
                "-verify",
                "GOST12_256",
                "-in",
                str(si_path),
                "-signature",
                str(sig_path),
                "-cert",
                str(cert_path),
            ]
        )
        if result.returncode != 0:
            out = (result.stdout or b"").decode("utf-8", errors="replace")
            err = (result.stderr or b"").decode("utf-8", errors="replace")
            msg = "\n".join((out + "\n" + err).strip().splitlines()[:20])
            raise ConfigError(f"проверка подписи XMLDSig не пройдена: {msg}")

    LOG.info("XMLDSig-подпись перечня подтверждена")
