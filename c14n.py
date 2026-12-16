
from __future__ import annotations

from xml.dom import minidom, Node
from typing import Dict, List, Optional, Tuple

DS_NS = "http://www.w3.org/2000/09/xmldsig#"
XML_NS = "http://www.w3.org/XML/1998/namespace"

def _esc_text(s: str) -> str:
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("\r", "&#xD;")

def _esc_attr(s: str) -> str:
    return (_esc_text(s).replace('"', "&quot;").replace("\t", "&#x9;").replace("\n", "&#xA;"))

def _ns_decls(node: minidom.Element) -> List[Tuple[str, str]]:
    decls = []
    for i in range(node.attributes.length):
        a = node.attributes.item(i)
        if a.namespaceURI == "http://www.w3.org/2000/xmlns/":
            if a.localName == "xmlns":
                decls.append(("", a.value))
            else:
                decls.append((a.localName, a.value))
        elif a.name == "xmlns":
            decls.append(("", a.value))
        elif a.name.startswith("xmlns:"):
            decls.append((a.name.split(":", 1)[1], a.value))
    return decls

def _attr_ns(a: minidom.Attr) -> Optional[str]:
    if a.namespaceURI in (None, "http://www.w3.org/2000/xmlns/"):
        if a.name == "xmlns" or a.name.startswith("xmlns:"):
            return None
        return None
    return a.namespaceURI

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

def _elem_uri(node: minidom.Element) -> Optional[str]:
    return node.namespaceURI

def _collect_visibly_utilized(node: minidom.Element) -> List[Tuple[str, Optional[str]]]:
    used: List[Tuple[str, Optional[str]]] = []
    uri = _elem_uri(node)
    pfx = _elem_prefix(node)
    if uri is not None:
        used.append((pfx, uri))
    attrs = []
    for i in range(node.attributes.length):
        a = node.attributes.item(i)
        if a.name == "xmlns" or a.name.startswith("xmlns:"):
            continue
        if a.namespaceURI == "http://www.w3.org/2000/xmlns/":
            continue
        a_uri = a.namespaceURI
        if a_uri is None:
            continue
        apfx = _attr_prefix(a)
        used.append((apfx, a_uri))
    return used

def _is_excluded(node: minidom.Node, exclude_ns: Optional[str], exclude_local: Optional[str]) -> bool:
    return (exclude_ns and node.nodeType == Node.ELEMENT_NODE and
            node.namespaceURI == exclude_ns and node.localName == exclude_local)

def _c14n_element(node: minidom.Element, ns_stack: List[Dict[str, str]], out: List[str],
                  exclude_ns: Optional[str], exclude_local: Optional[str]) -> None:
    current = dict(ns_stack[-1]) if ns_stack else {}

    utilized = _collect_visibly_utilized(node)

    decls_to_render: List[Tuple[str, str]] = []
    for pfx, uri in utilized:
        if uri is None:
            continue
        if pfx == "xml" and uri == XML_NS:
            continue
        if current.get(pfx) == uri:
            continue
        decls_to_render.append((pfx, uri))
        current[pfx] = uri

    decls_to_render.sort(key=lambda x: (0, "") if x[0] == "" else (1, x[0]))

    qname = node.tagName
    out.append("<")
    out.append(qname)
    for pfx, uri in decls_to_render:
        if pfx == "":
            out.append(f' xmlns="{_esc_attr(uri)}"')
        else:
            out.append(f' xmlns:{pfx}="{_esc_attr(uri)}"')

    attrs: List[Tuple[str, str, str]] = []
    for i in range(node.attributes.length):
        a = node.attributes.item(i)
        if a.name == "xmlns" or a.name.startswith("xmlns:"):
            continue
        if a.namespaceURI == "http://www.w3.org/2000/xmlns/":
            continue
        ns_uri = a.namespaceURI or ""
        local = a.localName or a.name
        attrs.append((ns_uri, local, a))
    attrs.sort(key=lambda x: (x[0], x[1]))
    for ns_uri, local, a in attrs:
        out.append(f' {a.name}="{_esc_attr(a.value)}"')

    out.append(">")

    ns_stack.append(current)
    for child in node.childNodes:
        if child.nodeType == Node.ELEMENT_NODE:
            if _is_excluded(child, exclude_ns, exclude_local):
                continue
            _c14n_element(child, ns_stack, out, exclude_ns, exclude_local)
        elif child.nodeType == Node.TEXT_NODE:
            out.append(_esc_text(child.data))
        elif child.nodeType == Node.CDATA_SECTION_NODE:
            out.append(_esc_text(child.data))
        elif child.nodeType in (Node.COMMENT_NODE, Node.PROCESSING_INSTRUCTION_NODE, Node.DOCUMENT_TYPE_NODE):
            pass
    ns_stack.pop()
    out.append(f"</{qname}>")

def canonicalize_exc(xml_bytes: bytes, *, exclude_tag: Optional[Tuple[str, str]] = None,
                     subset_tag: Optional[Tuple[str, str]] = None) -> bytes:
    dom = minidom.parseString(xml_bytes)
    if subset_tag:
        ns, local = subset_tag
        nodes = dom.getElementsByTagNameNS(ns, local)
        if not nodes:
            raise ValueError(f"элемент {local} не найден")
        node = nodes[0]
    else:
        node = dom.documentElement

    exclude_ns, exclude_local = (exclude_tag if exclude_tag else (None, None))
    out: List[str] = []
    ns_stack: List[Dict[str, str]] = []
    ns_stack.append({})

    _c14n_element(node, ns_stack, out, exclude_ns, exclude_local)
    return "".join(out).encode("utf-8")
