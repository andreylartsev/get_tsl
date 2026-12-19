from __future__ import annotations

import logging
import xml.etree.ElementTree as ET
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlparse

from common.errors import ConfigError

LOG = logging.getLogger(__name__)

SUPPORTED_SCHEMES = frozenset({"http", "https", "ftp"})


def local_name(tag: str) -> str:
    return tag.rsplit("}", 1)[-1] if "}" in tag else tag


def find_first_text(elem: ET.Element, name: str) -> str:
    for node in elem.iter():
        if local_name(node.tag) == name and node.text and node.text.strip():
            return node.text.strip()
    return ""


def find_all_text(elem: ET.Element, name: str) -> list[str]:
    out: list[str] = []
    for node in elem.iter():
        if local_name(node.tag) == name and node.text and node.text.strip():
            out.append(node.text.strip())
    return out


def _reject_unsafe_xml(xml_bytes: bytes) -> None:
    probe = xml_bytes.lower()
    if b"<!doctype" in probe or b"<!entity" in probe:
        raise ConfigError("XML содержит запрещённые декларации (DOCTYPE/ENTITY)")


def parse_tsl(xml_bytes: bytes) -> ET.Element:
    _reject_unsafe_xml(xml_bytes)
    try:
        # DOCTYPE/ENTITY отклоняются _reject_unsafe_xml выше
        root = ET.fromstring(xml_bytes)  # noqa: S314
    except ET.ParseError as e:
        raise ConfigError(f"не удалось разобрать XML-перечень: {e}") from e
    if local_name(root.tag) != "АккредитованныеУдостоверяющиеЦентры":
        raise ConfigError(f"неожиданный корневой элемент: {local_name(root.tag)}")
    return root


def normalize_url(url: str) -> str:
    return url.strip()


def load_ca_filter(file_path: str, extra_urls: list[str]) -> list[str]:
    items: list[str] = []
    if file_path:
        p = Path(file_path)
        if not p.is_file():
            raise ConfigError(
                f"файл фильтра удостоверяющих центров не найден: {file_path}"
            )
        for raw in p.read_text(encoding="utf-8", errors="replace").splitlines():
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            items.append(line)
    for u in extra_urls:
        u = (u or "").strip()
        if u:
            items.append(u)
    seen = set()
    out = []
    for u in items:
        if u not in seen:
            seen.add(u)
            out.append(u)
    return out


def iter_ca_nodes(
    root: ET.Element, *, only_active: bool, ca_filter: list[str]
) -> Iterable[ET.Element]:
    ca_filter_set = set(ca_filter)
    for node in root.iter():
        if local_name(node.tag) != "УдостоверяющийЦентр":
            continue
        status = ""
        for st in node.iter():
            if local_name(st.tag) == "СтатусАккредитации":
                status = find_first_text(st, "Статус")
                break
        if only_active and status != "Действует":
            continue
        ca_url = find_first_text(node, "АдресСИнформациейПоУЦ")
        if ca_filter_set and ca_url not in ca_filter_set:
            continue
        yield node


def _normalize_group(urls: Iterable[str]) -> list[str]:
    group: list[str] = []
    seen: set[str] = set()
    for raw in urls:
        u = normalize_url(raw)
        if not u or u in seen:
            continue
        scheme = urlparse(u).scheme.lower()
        if scheme not in SUPPORTED_SCHEMES:
            LOG.warning(
                "пропуск адреса CRL с неподдерживаемой схемой %s: %s",
                scheme or "<без схемы>",
                u,
            )
            continue
        seen.add(u)
        group.append(u)
    return group


@dataclass(frozen=True)
class TslExtractionResult:
    certs: list[tuple[str, str]]
    crl_groups: list[list[str]]


def extract_certs_and_crls(
    root: ET.Element, *, only_active: bool, ca_filter: list[str]
) -> TslExtractionResult:
    certs: list[tuple[str, str]] = []
    crl_groups: list[list[str]] = []
    seen_certs = set()
    seen_groups = set()
    for ca in iter_ca_nodes(root, only_active=only_active, ca_filter=ca_filter):
        for cert_node in ca.iter():
            if local_name(cert_node.tag) != "ДанныеСертификата":
                continue
            thumb = find_first_text(cert_node, "Отпечаток").lower().replace(" ", "")
            data = "".join(find_all_text(cert_node, "Данные"))
            data = "".join(data.split())
            if not data:
                continue
            key = (thumb, data)
            if key in seen_certs:
                continue
            seen_certs.add(key)
            certs.append((thumb, data))
        for addr_node in ca.iter():
            if local_name(addr_node.tag) != "АдресаСписковОтзыва":
                continue
            group = _normalize_group(find_all_text(addr_node, "Адрес"))
            if not group:
                continue
            key_group = tuple(group)
            if key_group in seen_groups:
                continue
            seen_groups.add(key_group)
            crl_groups.append(group)
    return TslExtractionResult(certs=certs, crl_groups=crl_groups)
