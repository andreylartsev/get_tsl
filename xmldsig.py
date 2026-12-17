from __future__ import annotations

import base64
import logging
import os
import shutil
import subprocess
import tempfile
from pathlib import Path
from xml.dom import Node, minidom
from xml.parsers import expat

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


class XmlDsigError(Exception):
    pass


def _reject_unsafe_xml(xml_bytes: bytes) -> None:
    probe = xml_bytes.lower()
    if b"<!doctype" in probe or b"<!entity" in probe:
        raise XmlDsigError("XML содержит запрещённые декларации (DOCTYPE/ENTITY)")


def _esc_text(s: str) -> str:
    return (
        s.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace("\r", "&#xD;")
    )


def _esc_attr(s: str) -> str:
    return (
        _esc_text(s)
        .replace('"', "&quot;")
        .replace("\t", "&#x9;")
        .replace("\n", "&#xA;")
    )


def _attr_prefix(a: minidom.Attr) -> str:
    if a.prefix:
        return a.prefix
    if ":" in a.name:
        return a.name.split(":", 1)[0]
    return ""


def _elem_prefix(node: minidom.Element) -> str:
    if node.prefix:
        return node.prefix
    if ":" in node.tagName:
        return node.tagName.split(":", 1)[0]
    return ""


def _collect_visibly_utilized(node: minidom.Element) -> list[tuple[str, str | None]]:
    used: list[tuple[str, str | None]] = []
    uri = node.namespaceURI
    pfx = _elem_prefix(node)
    if uri is not None:
        used.append((pfx, uri))
    for i in range(node.attributes.length):
        a = node.attributes.item(i)
        if a.name == "xmlns" or a.name.startswith("xmlns:") or a.namespaceURI == XMLNS_NS:
            continue
        a_uri = a.namespaceURI
        if a_uri is None:
            continue
        used.append((_attr_prefix(a), a_uri))
    return used


def _is_excluded(
    node: minidom.Node, exclude_ns: str | None, exclude_local: str | None
) -> bool:
    return (
        exclude_ns
        and node.nodeType == Node.ELEMENT_NODE
        and node.namespaceURI == exclude_ns
        and node.localName == exclude_local
    )


def _c14n_element(
    node: minidom.Element,
    ns_stack: list[dict[str, str]],
    out: list[str],
    exclude_ns: str | None,
    exclude_local: str | None,
) -> None:
    current = dict(ns_stack[-1]) if ns_stack else {}

    decls_to_render: list[tuple[str, str]] = []
    for pfx, uri in _collect_visibly_utilized(node):
        if uri is None:
            continue
        if pfx == "xml" and uri == XML_NS:
            continue
        if current.get(pfx) == uri:
            continue
        decls_to_render.append((pfx, uri))
        current[pfx] = uri

    if (
        _elem_prefix(node) == ""
        and node.namespaceURI is None
        and current.get("") not in (None, "")
    ):
        decls_to_render.append(("", ""))
        current[""] = ""

    decls_to_render.sort(key=lambda x: (0, "") if x[0] == "" else (1, x[0]))

    qname = node.tagName
    out.append("<")
    out.append(qname)
    for pfx, uri in decls_to_render:
        if pfx == "":
            out.append(f' xmlns="{_esc_attr(uri)}"')
        else:
            out.append(f' xmlns:{pfx}="{_esc_attr(uri)}"')

    attrs: list[tuple[str, str, minidom.Attr]] = []
    for i in range(node.attributes.length):
        a = node.attributes.item(i)
        if a.name == "xmlns" or a.name.startswith("xmlns:") or a.namespaceURI == XMLNS_NS:
            continue
        ns_uri = a.namespaceURI or ""
        local = a.localName or a.name
        attrs.append((ns_uri, local, a))
    attrs.sort(key=lambda x: (x[0], x[1]))
    for _ns_uri, _local, a in attrs:
        out.append(f' {a.name}="{_esc_attr(a.value)}"')

    out.append(">")

    ns_stack.append(current)
    for child in node.childNodes:
        if child.nodeType == Node.ELEMENT_NODE:
            if _is_excluded(child, exclude_ns, exclude_local):
                continue
            _c14n_element(child, ns_stack, out, exclude_ns, exclude_local)
        elif child.nodeType in (Node.TEXT_NODE, Node.CDATA_SECTION_NODE):
            out.append(_esc_text(child.data))
    ns_stack.pop()
    out.append(f"</{qname}>")


def canonicalize_exc(
    xml_bytes: bytes,
    *,
    exclude_tag: tuple[str, str] | None = None,
    subset_tag: tuple[str, str] | None = None,
) -> bytes:
    _reject_unsafe_xml(xml_bytes)
    try:
        dom = minidom.parseString(xml_bytes)  # noqa: S318
    except (expat.ExpatError, ValueError, TypeError) as e:
        raise XmlDsigError(f"не удалось разобрать XML: {e}") from e
    if subset_tag:
        ns, local = subset_tag
        nodes = dom.getElementsByTagNameNS(ns, local)
        if len(nodes) != 1:
            raise XmlDsigError(
                f"элемент {local}: ожидается ровно один, найдено {len(nodes)}"
            )
        node = nodes[0]
    else:
        node = dom.documentElement

    exclude_ns, exclude_local = exclude_tag if exclude_tag else (None, None)
    out: list[str] = []
    ns_stack: list[dict[str, str]] = [{}]
    _c14n_element(node, ns_stack, out, exclude_ns, exclude_local)
    return "".join(out).encode("utf-8")


def _element_children(node: minidom.Node) -> list[minidom.Element]:
    return [c for c in node.childNodes if c.nodeType == Node.ELEMENT_NODE]


def _require_single(parent: minidom.Node, local: str, where: str) -> minidom.Element:
    found = [
        c
        for c in _element_children(parent)
        if c.namespaceURI == DS_NS and c.localName == local
    ]
    if len(found) != 1:
        raise XmlDsigError(
            f"{where}: ожидается ровно один ds:{local}, найдено {len(found)}"
        )
    return found[0]


def _reject_unexpected(parent: minidom.Node, allowed: set[str], where: str) -> None:
    for child in _element_children(parent):
        if child.namespaceURI != DS_NS or child.localName not in allowed:
            raise XmlDsigError(f"{where}: неожиданный элемент {child.tagName}")


def _require_no_elements(node: minidom.Node, where: str) -> None:
    if _element_children(node):
        raise XmlDsigError(f"{where}: неожиданный вложенный элемент")


def _require_algorithm(node: minidom.Element, expected: str, where: str) -> None:
    actual = node.getAttribute("Algorithm")
    if actual != expected:
        raise XmlDsigError(f"{where}: неподдерживаемый алгоритм {actual!r}")


def _node_text(node: minidom.Node, where: str) -> str:
    parts: list[str] = []
    for child in node.childNodes:
        if child.nodeType in (Node.TEXT_NODE, Node.CDATA_SECTION_NODE):
            parts.append(child.data)
    value = "".join("".join(parts).split())
    if not value:
        raise XmlDsigError(f"{where}: пустое значение")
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
            raise XmlDsigError(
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
        raise XmlDsigError(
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
        raise XmlDsigError(f"{where}: ошибка декодирования Base64: {e}") from e


def _check_tool(path: str, name: str) -> None:
    p = Path(path)
    if p.is_absolute():
        if not p.exists() or not os.access(p, os.X_OK):
            raise XmlDsigError(f"не найден исполняемый файл {name}: {path}")
        return
    if shutil.which(path) is None:
        raise XmlDsigError(f"не найден исполняемый файл {name}: {path}")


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
    except (expat.ExpatError, ValueError, TypeError) as e:
        raise XmlDsigError(f"не удалось разобрать XML для проверки подписи: {e}") from e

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
            raise XmlDsigError(f"не удалось вычислить хэш тела XML (cpverify): {err}")
        actual_digest = (
            (result.stdout or b"").decode("utf-8", errors="replace").strip().lower()
        )
        for token in actual_digest.replace("\r", " ").replace("\n", " ").split():
            if len(token) == 64 and all(c in "0123456789abcdef" for c in token):
                actual_digest = token
                break
        if actual_digest != expected_digest:
            raise XmlDsigError("хэш XML-документа не совпадает с DigestValue подписи")

        sig_raw = _decode_b64(sig_b64, "SignatureValue")
        if len(sig_raw) != 64:
            raise XmlDsigError(f"неожиданная длина SignatureValue: {len(sig_raw)}")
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
            raise XmlDsigError(f"проверка подписи XMLDSig не пройдена: {msg}")

    LOG.info("XMLDSig-подпись перечня подтверждена")
