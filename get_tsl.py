#!/usr/bin/env python3

from __future__ import annotations

import argparse
import base64
import contextlib
import datetime as dt
import fcntl
import hashlib
import http.client
import logging
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
from collections.abc import Iterable
from pathlib import Path
from xml.dom import minidom
from xml.parsers import expat

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))
from c14n import canonicalize_exc

DEFAULT_URL = "https://e-trust.gosuslugi.ru/app/scc/portal/api/v1/portal/ca/getxml"
DEFAULT_TIMEOUT = 60
DEFAULT_OUT_DIR = "./out"
DEFAULT_CACHE_DIR = "./cache"
DEFAULT_CPROCSP_BIN = "/opt/cprocsp/bin/amd64"
DEFAULT_OPENSSL = "openssl"
DS_NS = "http://www.w3.org/2000/09/xmldsig#"
USER_AGENT = "get-tsl/1.0"
MAX_TSL_BYTES = 50 * 1024 * 1024
MAX_CRL_BYTES = 20 * 1024 * 1024
DEFAULT_CRL_KEEP = 2
CRL_VERSION_RE = re.compile(r"_(\d{8}T\d{6}Z)\.crl$")
ISSUER_PREFIX_RE = re.compile(r"^[0-9a-f]+$")

EXIT_OK = 0
EXIT_PARTIAL = 2
EXIT_ERROR = 1

LOG = logging.getLogger("get_tsl")


class ConfigError(Exception):
    pass


def load_dotenv(path: Path) -> dict[str, str]:
    data: dict[str, str] = {}
    if not path.is_file():
        return data
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip()
        if not key:
            continue
        if len(value) >= 2 and (
            (value[0] == value[-1] == '"') or (value[0] == value[-1] == "'")
        ):
            value = value[1:-1]
        data[key] = value
    return data


def env_get(env: dict[str, str], key: str, default: str = "") -> str:
    return env.get(key, default)


def env_int(env: dict[str, str], key: str, default: int) -> int:
    raw = env_get(env, key, "").strip()
    if not raw:
        return default
    try:
        return int(raw)
    except ValueError as e:
        raise ConfigError(f"некорректное значение {key}: {raw!r}") from e


def as_bool(value: str | None, default: bool = False) -> bool:
    if value is None:
        return default
    v = value.strip().lower()
    if v in {"1", "true", "yes", "on", "да"}:
        return True
    if v in {"0", "false", "no", "off", "нет"}:
        return False
    return default


def setup_logging() -> None:
    handler = logging.StreamHandler(sys.stderr)
    fmt = logging.Formatter(
        "%(asctime)s %(levelname)s: %(message)s", "%Y-%m-%dT%H:%M:%SZ"
    )
    handler.setFormatter(fmt)
    LOG.addHandler(handler)
    LOG.setLevel(logging.INFO)


def parse_args(argv: list[str], env: dict[str, str]) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description="Загрузка перечня аккредитованных удостоверяющих центров (TSL) Минцифры России."
    )
    p.add_argument("--url", default=env_get(env, "TSL_URL", DEFAULT_URL))
    p.add_argument("--out-dir", default=env_get(env, "OUT_DIR", DEFAULT_OUT_DIR))
    p.add_argument("--cache-dir", default=env_get(env, "CACHE_DIR", DEFAULT_CACHE_DIR))
    p.add_argument(
        "--timeout",
        type=int,
        default=int(env_get(env, "TIMEOUT", str(DEFAULT_TIMEOUT))),
    )
    p.add_argument("--ca-urls-file", default=env_get(env, "CA_URLS_FILE", ""))
    p.add_argument("--ca-url", action="append", default=[])
    p.add_argument(
        "--cert-cdp",
        dest="cert_cdp",
        action="store_true",
        default=as_bool(env_get(env, "CERT_CDP"), True),
    )
    p.add_argument("--no-cert-cdp", dest="cert_cdp", action="store_false")
    p.add_argument(
        "--ignore-dead-crl-list",
        action="store_true",
        default=as_bool(env_get(env, "IGNORE_DEAD_CRL_LIST"), False),
    )
    p.add_argument(
        "--dry-run",
        action="store_true",
        default=as_bool(env_get(env, "DRY_RUN"), False),
    )
    p.add_argument(
        "--insecure",
        action="store_true",
        default=as_bool(env_get(env, "INSECURE_TLS"), False),
    )

    active_default = as_bool(env_get(env, "ONLY_ACTIVE"), True)
    g = p.add_mutually_exclusive_group()
    g.add_argument(
        "--only-active", dest="only_active", action="store_true", default=active_default
    )
    g.add_argument("--all-statuses", dest="only_active", action="store_false")

    verify_default = as_bool(env_get(env, "VERIFY_SIGNATURE"), True)
    vg = p.add_mutually_exclusive_group()
    vg.add_argument(
        "--verify-signature",
        dest="verify_signature",
        action="store_true",
        default=verify_default,
    )
    vg.add_argument(
        "--no-verify-signature", dest="verify_signature", action="store_false"
    )

    p.add_argument(
        "--cprocsp-bin", default=env_get(env, "CPROCSP_BIN", DEFAULT_CPROCSP_BIN)
    )
    p.add_argument("--openssl", default=env_get(env, "OPENSSL_BIN", DEFAULT_OPENSSL))
    p.add_argument(
        "--crl-keep",
        type=int,
        default=env_int(env, "CRL_KEEP", DEFAULT_CRL_KEEP),
        help="число хранимых версий CRL на издателя (по умолчанию %(default)s)",
    )
    return p.parse_args(argv)


def ensure_dirs(out_dir: Path, cache_dir: Path, dry_run: bool) -> None:
    if dry_run:
        return
    out_dir.mkdir(parents=True, exist_ok=True)
    cache_dir.mkdir(parents=True, exist_ok=True)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def atomic_write_bytes(target: Path, data: bytes) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".tmp.", dir=str(target.parent))
    tmp = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, target)
    finally:
        if tmp.exists():
            with contextlib.suppress(OSError):
                tmp.unlink()


class FileLock:
    def __init__(self, path: Path):
        self.path = path
        self.fd: int | None = None

    def acquire(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.fd = os.open(str(self.path), os.O_RDWR | os.O_CREAT, 0o644)
        try:
            fcntl.flock(self.fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as e:
            os.close(self.fd)
            self.fd = None
            raise ConfigError(f"не удалось получить блокировку {self.path}: {e}") from e
        os.ftruncate(self.fd, 0)
        os.write(self.fd, str(os.getpid()).encode("utf-8"))

    def release(self) -> None:
        if self.fd is not None:
            try:
                fcntl.flock(self.fd, fcntl.LOCK_UN)
            finally:
                os.close(self.fd)
                self.fd = None


class Cache:
    def __init__(self, path: Path):
        self.path = path
        self.rows: dict[str, dict[str, str]] = {}
        self._load()

    def _load(self) -> None:
        if not self.path.is_file():
            return
        for line in self.path.read_text(
            encoding="utf-8", errors="replace"
        ).splitlines():
            if not line.strip():
                continue
            parts = line.split("\t")
            url = parts[0]
            row = {
                "url": url,
                "etag": parts[1] if len(parts) > 1 else "",
                "last_modified": parts[2] if len(parts) > 2 else "",
                "sha256": parts[3] if len(parts) > 3 else "",
                "local_file": parts[4] if len(parts) > 4 else "",
                "checked_at": parts[5] if len(parts) > 5 else "",
            }
            self.rows[url] = row

    def get(self, url: str) -> dict[str, str]:
        return dict(self.rows.get(url, {}))

    def set(
        self,
        url: str,
        *,
        etag: str = "",
        last_modified: str = "",
        sha256: str = "",
        local_file: str = "",
    ) -> None:
        self.rows[url] = {
            "url": url,
            "etag": etag,
            "last_modified": last_modified,
            "sha256": sha256,
            "local_file": local_file,
            "checked_at": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        }

    def save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(prefix=".tmp.", dir=str(self.path.parent))
        tmp = Path(tmp_name)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                for url in sorted(self.rows):
                    r = self.rows[url]
                    f.write(
                        "\t".join(
                            [
                                r.get("url", ""),
                                r.get("etag", ""),
                                r.get("last_modified", ""),
                                r.get("sha256", ""),
                                r.get("local_file", ""),
                                r.get("checked_at", ""),
                            ]
                        )
                        + "\n"
                    )
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, self.path)
        finally:
            if tmp.exists():
                with contextlib.suppress(OSError):
                    tmp.unlink()


def load_dead_list(path: Path) -> dict[str, str]:
    dead: dict[str, str] = {}
    if not path.is_file():
        return dead
    for raw_line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        item = raw_line.strip()
        if not item or item.startswith("#"):
            continue
        parts = item.split("\t")
        url = parts[0].strip()
        code = parts[1].strip() if len(parts) > 1 else ""
        if url:
            dead[url] = code
    return dead


def append_dead(path: Path, url: str, code: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as f:
        f.write(f"{url}\t{code}\n")


def validate_url(url: str) -> None:
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in ("https", "http") or not parsed.netloc:
        raise ConfigError(f"недопустимый URL: {url}")
    host = (parsed.hostname or "").lower()
    if host in {"localhost", ""}:
        raise ConfigError(f"недопустимый адрес узла: {url}")


class _SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        validate_url(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _read_limited(resp, max_bytes: int) -> bytes:
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = resp.read(1024 * 1024)
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            raise ConfigError(f"превышен допустимый размер ответа ({max_bytes} байт)")
        chunks.append(chunk)
    return b"".join(chunks)


def _build_opener(*, insecure: bool) -> urllib.request.OpenerDirector:
    handlers: list[urllib.request.BaseHandler] = [_SafeRedirectHandler()]
    if insecure:
        import ssl

        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        handlers.append(urllib.request.HTTPSHandler(context=ctx))
    return urllib.request.build_opener(*handlers)


def http_fetch(
    url: str,
    *,
    timeout: int,
    insecure: bool,
    cache_row: dict[str, str] | None = None,
    conditional: bool = False,
    max_bytes: int = MAX_CRL_BYTES,
) -> tuple[int, bytes, dict[str, str]]:
    headers = {"User-Agent": USER_AGENT}
    if conditional and cache_row:
        etag = cache_row.get("etag")
        lm = cache_row.get("last_modified")
        if etag:
            headers["If-None-Match"] = etag
        if lm:
            headers["If-Modified-Since"] = lm
    validate_url(url)
    # nosemgrep: python.lang.security.audit.dynamic-urllib-use-detected.dynamic-urllib-use-detected
    # схема проверена validate_url (только http/https)
    req = urllib.request.Request(  # noqa: S310
        url, headers=headers, method="GET"
    )
    opener = _build_opener(insecure=insecure)
    try:
        with opener.open(req, timeout=timeout) as resp:
            body = _read_limited(resp, max_bytes)
            info = {k.lower(): v for k, v in resp.headers.items()}
            return resp.getcode() or 200, body, info
    except urllib.error.HTTPError as e:
        body = b""
        try:
            body = _read_limited(e, min(max_bytes, 1024 * 1024))
        except (OSError, http.client.HTTPException, ConfigError) as ex:
            LOG.debug("не удалось прочитать тело HTTP-ошибки: %s", ex)
        info = {k.lower(): v for k, v in (e.headers.items() if e.headers else [])}
        return e.code, body, info


def http_head(url: str, *, timeout: int, insecure: bool) -> int:
    validate_url(url)
    # nosemgrep: python.lang.security.audit.dynamic-urllib-use-detected.dynamic-urllib-use-detected
    # схема проверена validate_url (только http/https)
    req = urllib.request.Request(  # noqa: S310
        url, headers={"User-Agent": USER_AGENT}, method="HEAD"
    )
    opener = _build_opener(insecure=insecure)
    try:
        with opener.open(req, timeout=timeout) as resp:
            return resp.getcode() or 200
    except urllib.error.HTTPError as e:
        return e.code
    except (OSError, http.client.HTTPException) as e:
        LOG.debug("HEAD %s: %s", url, e)
        return 0


def is_permanent_http_error(code: int) -> bool:
    return code in {403, 404, 410}


def should_mark_dead(
    code: int, url: str, *, timeout: int, insecure: bool
) -> tuple[bool, int]:
    if not is_permanent_http_error(code):
        return False, 0
    head_code = http_head(url, timeout=timeout, insecure=insecure)
    if (
        head_code in {0, 401, 405, 408, 425, 429}
        or 200 <= head_code <= 399
        or 500 <= head_code <= 599
    ):
        return False, head_code
    if head_code == code and is_permanent_http_error(head_code):
        return True, head_code
    return False, head_code


def run_cmd(
    args: list[str], *, input_bytes: bytes | None = None, timeout: int = 120
) -> subprocess.CompletedProcess:
    # запускаются фиксированные утилиты (openssl/cpverify/csptest), без shell
    return subprocess.run(  # noqa: S603
        args, input=input_bytes, capture_output=True, timeout=timeout, check=False
    )


def check_tool(path: str, name: str) -> None:
    p = Path(path)
    if p.is_absolute():
        if not p.exists() or not os.access(p, os.X_OK):
            raise ConfigError(f"не найден исполняемый файл {name}: {path}")
        return
    if shutil.which(path) is None:
        raise ConfigError(f"не найден исполняемый файл {name}: {path}")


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
        if not u.lower().startswith(("http://", "https://", "ftp://")):
            continue
        seen.add(u)
        group.append(u)
    return group


def extract_certs_and_crls(
    root: ET.Element, *, only_active: bool, ca_filter: list[str]
) -> tuple[list[tuple[str, str]], list[list[str]]]:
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
    return certs, crl_groups


def b64decode_loose(s: str) -> bytes:
    compact = "".join(s.split())
    pad = (-len(compact)) % 4
    compact += "=" * pad
    try:
        return base64.b64decode(compact, validate=False)
    except ValueError as e:
        raise ConfigError(f"ошибка декодирования Base64: {e}") from e


def _exc_c14n_escape_text(text: str) -> str:
    return (
        text.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace("\r", "&#xD;")
    )


def _exc_c14n_escape_attr(text: str) -> str:
    return (
        _exc_c14n_escape_text(text)
        .replace('"', "&quot;")
        .replace("\t", "&#x9;")
        .replace("\n", "&#xA;")
    )


def _qname(tag: str) -> tuple[str | None, str]:
    if tag.startswith("{"):
        uri, local = tag[1:].split("}", 1)
        return uri, local
    return None, tag


def _render_exc_c14n(
    node: ET.Element, declared: dict[str | None, str], prefixes: dict[str, str]
) -> str:
    out: list[str] = []
    uri, local = _qname(node.tag)

    my_decl: list[tuple[str, str]] = []

    def ensure_ns(ns_uri: str | None, attr: bool = False) -> str:
        if ns_uri is None:
            return ""
        if attr and ns_uri == "http://www.w3.org/XML/1998/namespace":
            return "xml"
        pfx = prefixes.get(ns_uri)
        if pfx is None:
            pfx = declared.get(ns_uri)
        if pfx is None:
            pfx = "ns" + str(len(prefixes))
            prefixes[ns_uri] = pfx
        if declared.get(ns_uri) != pfx:
            my_decl.append((pfx, ns_uri))
            declared[ns_uri] = pfx
        return pfx

    elem_pfx = ensure_ns(uri, attr=False) if uri is not None else ""
    attr_parts: list[tuple[str, str, str, str]] = []
    for k, v in node.attrib.items():
        a_uri, a_local = _qname(k)
        if a_uri is None:
            attr_parts.append(("", a_local, v, ""))
        else:
            apfx = ensure_ns(a_uri, attr=True)
            attr_parts.append((a_uri, a_local, v, apfx))

    qn = f"{elem_pfx}:{local}" if elem_pfx else local
    out.append("<")
    out.append(qn)

    ns_decls = []
    for pfx, ns_uri in my_decl:
        ns_decls.append((pfx, ns_uri))
    ns_decls.sort(key=lambda x: (0, "") if x[0] == "" else (1, x[0]))
    for pfx, ns_uri in ns_decls:
        if pfx == "":
            out.append(f' xmlns="{_exc_c14n_escape_attr(ns_uri)}"')
        else:
            out.append(f' xmlns:{pfx}="{_exc_c14n_escape_attr(ns_uri)}"')

    def attr_sort_key(x):
        ns_uri, a_local, _v, _p = x
        return (ns_uri, a_local)

    attr_parts.sort(key=attr_sort_key)
    for ns_uri, a_local, v, pfx in attr_parts:
        aqn = f"{pfx}:{a_local}" if pfx else a_local
        out.append(f' {aqn}="{_exc_c14n_escape_attr(v)}"')

    out.append(">")

    if node.text:
        out.append(_exc_c14n_escape_text(node.text))
    for child in node:
        child_declared = dict(declared)
        child_prefixes = dict(prefixes)
        out.append(_render_exc_c14n(child, child_declared, child_prefixes))
        if child.tail:
            out.append(_exc_c14n_escape_text(child.tail))
    out.append(f"</{qn}>")
    return "".join(out)


def verify_xmldsig(xml_bytes: bytes, *, cprocsp_bin: str) -> None:
    cpverify = str(Path(cprocsp_bin) / "cpverify")
    csptest = str(Path(cprocsp_bin) / "csptest")
    check_tool(cpverify, "cpverify")
    check_tool(csptest, "csptest")

    _reject_unsafe_xml(xml_bytes)
    try:
        # DOCTYPE/ENTITY отклоняются _reject_unsafe_xml выше
        dom = minidom.parseString(xml_bytes)  # noqa: S318
    except (expat.ExpatError, ValueError, TypeError) as e:
        raise ConfigError(f"не удалось разобрать XML для проверки подписи: {e}") from e
    sigs = dom.getElementsByTagNameNS(DS_NS, "Signature")
    if not sigs:
        raise ConfigError("в XML отсутствует элемент XMLDSig Signature")
    signed_info_nodes = dom.getElementsByTagNameNS(DS_NS, "SignedInfo")
    if not signed_info_nodes:
        raise ConfigError("в XML отсутствует элемент SignedInfo")
    digest_nodes = dom.getElementsByTagNameNS(DS_NS, "DigestValue")
    sigval_nodes = dom.getElementsByTagNameNS(DS_NS, "SignatureValue")
    cert_nodes = dom.getElementsByTagNameNS(DS_NS, "X509Certificate")
    if not digest_nodes or not sigval_nodes or not cert_nodes:
        raise ConfigError(
            "в XML отсутствуют элементы подписи (DigestValue/SignatureValue/X509Certificate)"
        )

    digest_b64 = "".join(
        (digest_nodes[0].firstChild.data if digest_nodes[0].firstChild else "").split()
    )
    sig_b64 = "".join(
        (sigval_nodes[0].firstChild.data if sigval_nodes[0].firstChild else "").split()
    )
    cert_b64 = "".join(
        (cert_nodes[0].firstChild.data if cert_nodes[0].firstChild else "").split()
    )
    if not digest_b64 or not sig_b64 or not cert_b64:
        raise ConfigError("пустые значения DigestValue/SignatureValue/X509Certificate")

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
        cert_path.write_bytes(b64decode_loose(cert_b64))

        expected_digest = b64decode_loose(digest_b64).hex().lower()
        r = run_cmd([cpverify, "-mk", "-alg", "GR3411_2012_256", str(body_path)])
        if r.returncode != 0:
            err = (r.stderr or r.stdout).decode("utf-8", errors="replace").strip()
            raise ConfigError(f"не удалось вычислить хэш тела XML (cpverify): {err}")
        actual_digest = (
            (r.stdout or b"").decode("utf-8", errors="replace").strip().lower()
        )
        for token in actual_digest.replace("\r", " ").replace("\n", " ").split():
            if len(token) == 64 and all(c in "0123456789abcdef" for c in token):
                actual_digest = token
                break
        if actual_digest != expected_digest:
            raise ConfigError("хэш XML-документа не совпадает с DigestValue подписи")

        sig_raw = b64decode_loose(sig_b64)
        if len(sig_raw) != 64:
            raise ConfigError(f"неожиданная длина SignatureValue: {len(sig_raw)}")
        sig_le = sig_raw[::-1]
        sig_path.write_bytes(sig_le)

        r = run_cmd(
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
        if r.returncode != 0:
            out = (r.stdout or b"").decode("utf-8", errors="replace")
            err = (r.stderr or b"").decode("utf-8", errors="replace")
            msg = (out + "\n" + err).strip()
            msg = "\n".join(msg.splitlines()[:20])
            raise ConfigError(f"проверка подписи XMLDSig не пройдена: {msg}")

    LOG.info("XMLDSig-подпись перечня подтверждена")


def openssl(
    *args: str,
    openssl_bin: str = DEFAULT_OPENSSL,
    input_bytes: bytes | None = None,
    ok_codes=(0,),
) -> subprocess.CompletedProcess:
    r = run_cmd([openssl_bin, *args], input_bytes=input_bytes)
    if r.returncode not in ok_codes:
        err = (r.stderr or r.stdout).decode("utf-8", errors="replace").strip()
        raise ConfigError(f"ошибка openssl {' '.join(args[:2])}: {err}")
    return r


def parse_cert_der(cert_der: bytes, *, openssl_bin: str) -> dict[str, str]:
    with tempfile.TemporaryDirectory(prefix="cert_") as td:
        p = Path(td) / "cert.der"
        p.write_bytes(cert_der)
        r = run_cmd(
            [openssl_bin, "x509", "-inform", "DER", "-in", str(p), "-noout", "-text"]
        )
        if r.returncode != 0:
            raise ConfigError("сертификат не распознан как X.509 (DER)")
        text = (r.stdout or b"").decode("utf-8", errors="replace")
        r2 = run_cmd(
            [
                openssl_bin,
                "x509",
                "-inform",
                "DER",
                "-in",
                str(p),
                "-noout",
                "-fingerprint",
                "-sha1",
            ]
        )
        fp = ""
        if r2.returncode == 0:
            s = (r2.stdout or b"").decode("utf-8", errors="replace").strip()
            if "=" in s:
                fp = s.split("=", 1)[1].replace(":", "").strip().lower()
        if not fp:
            # nosemgrep: python.lang.security.insecure-hash-algorithms.insecure-hash-algorithm-sha1
            fp = hashlib.sha1(cert_der, usedforsecurity=False).hexdigest()
        ski = extract_ski_from_text(text)
        cdp_urls = extract_cdp_urls_from_text(text)
    return {"fingerprint": fp, "ski": ski, "cdp_urls": "\n".join(cdp_urls)}


def extract_ski_from_text(text: str) -> str:
    lines = text.splitlines()
    for i, line in enumerate(lines):
        if "Subject Key Identifier" in line:
            for j in range(i + 1, min(i + 4, len(lines))):
                cand = lines[j].strip()
                if cand.lower().startswith("keyid:"):
                    cand = cand.split(":", 1)[1].strip()
                hexv = "".join(ch for ch in cand if ch in "0123456789abcdefABCDEF")
                if hexv:
                    return hexv.lower()
    return ""


def extract_cdp_urls_from_text(text: str) -> list[str]:
    urls: list[str] = []
    in_cdp = False
    for line in text.splitlines():
        if "X509v3 CRL Distribution Points" in line:
            in_cdp = True
            continue
        if not in_cdp:
            continue
        if line and not line.startswith((" ", "\t")) and "URI:" not in line:
            in_cdp = False
            continue
        m = line.strip()
        if m.startswith("URI:"):
            url = m[4:].strip()
            if url.lower().startswith(("http://", "https://", "ftp://")):
                urls.append(url)
    seen = set()
    out = []
    for u in urls:
        if u not in seen:
            seen.add(u)
            out.append(u)
    return out


def parse_crl_bytes(data: bytes, *, openssl_bin: str) -> tuple[bytes, dict[str, str]]:
    with tempfile.TemporaryDirectory(prefix="crl_") as td:
        p = Path(td) / "crl.bin"
        p.write_bytes(data)
        r = run_cmd(
            [openssl_bin, "crl", "-inform", "DER", "-in", str(p), "-noout", "-text"]
        )
        inform = "DER"
        if r.returncode != 0:
            r2 = run_cmd(
                [openssl_bin, "crl", "-inform", "PEM", "-in", str(p), "-noout", "-text"]
            )
            if r2.returncode != 0:
                raise ConfigError("файл CRL не распознан")
            inform = "PEM"
            r = r2
        text = (r.stdout or b"").decode("utf-8", errors="replace")
        if inform == "PEM":
            conv = run_cmd(
                [openssl_bin, "crl", "-inform", "PEM", "-in", str(p), "-outform", "DER"]
            )
            if conv.returncode != 0:
                raise ConfigError("не удалось преобразовать CRL в DER")
            der = conv.stdout
            p.write_bytes(der)
        else:
            der = data
        aki = extract_aki_from_text(text)
        r_last = run_cmd(
            [
                openssl_bin,
                "crl",
                "-inform",
                "DER",
                "-in",
                str(p),
                "-noout",
                "-lastupdate",
            ]
        )
        last_raw = ""
        if r_last.returncode == 0:
            s = (r_last.stdout or b"").decode("utf-8", errors="replace").strip()
            last_raw = s.split("=", 1)[1].strip() if "=" in s else s
        this_update = normalize_crl_time(last_raw)
        issuer_hash = ""
        if not aki:
            r_issuer = run_cmd(
                [
                    openssl_bin,
                    "crl",
                    "-inform",
                    "DER",
                    "-in",
                    str(p),
                    "-noout",
                    "-hash",
                ]
            )
            if r_issuer.returncode == 0:
                issuer_hash = (
                    (r_issuer.stdout or b"")
                    .decode("utf-8", errors="replace")
                    .strip()
                    .lower()
                )
        return der, {"aki": aki, "this_update": this_update, "issuer_hash": issuer_hash}


def extract_aki_from_text(text: str) -> str:
    lines = text.splitlines()
    for i, line in enumerate(lines):
        if (
            "Authority Key Identifier" in line
            or "X509v3 Authority Key Identifier" in line
        ):
            for j in range(i + 1, min(i + 5, len(lines))):
                cand = lines[j].strip()
                if cand.lower().startswith("keyid:"):
                    cand = cand.split(":", 1)[1].strip()
                hexv = "".join(ch for ch in cand if ch in "0123456789abcdefABCDEF")
                if hexv:
                    return hexv.lower()
                if cand.startswith(("DirName", "serial")):
                    break
    return ""


def normalize_crl_time(value: str) -> str:
    v = value.strip()
    if not v:
        raise ConfigError("не удалось определить дату thisUpdate CRL")
    for fmt in ("%b %d %H:%M:%S %Y %Z", "%b %d %H:%M:%S %Y GMT", "%Y-%m-%dT%H:%M:%SZ"):
        try:
            dtv = dt.datetime.strptime(v, fmt)
            return dtv.replace(tzinfo=dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        except ValueError:
            continue
    # OpenSSL "Dec 15 09:05:15 2026 GMT" / locale-dependent; normalize spaces and optional TZ
    cleaned = " ".join(v.replace("GMT", "UTC").replace("Z", "UTC").split())
    for fmt in ("%b %d %H:%M:%S %Y %Z", "%b %d %H:%M:%S %Y"):
        try:
            dtv = dt.datetime.strptime(cleaned.replace(" UTC", ""), "%b %d %H:%M:%S %Y")
            return dtv.replace(tzinfo=dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        except ValueError:
            continue
    m = re.match(r"([A-Za-z]{3})\s+(\d{1,2})\s+(\d{2}:\d{2}:\d{2})\s+(\d{4})", cleaned)
    if m:
        try:
            dtv = dt.datetime.strptime(" ".join(m.groups()), "%b %d %H:%M:%S %Y")
            return dtv.replace(tzinfo=dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        except ValueError:
            pass
    raise ConfigError(f"не удалось разобрать дату CRL: {value}")


def publish_cert(
    der: bytes, meta: dict[str, str], out_dir: Path, *, dry_run: bool
) -> tuple[bool, str, list[str]]:
    ski = meta.get("ski") or ""
    # nosemgrep: python.lang.security.insecure-hash-algorithms.insecure-hash-algorithm-sha1
    fp = meta.get("fingerprint") or hashlib.sha1(der, usedforsecurity=False).hexdigest()
    prefix = ski if ski else "noski"
    name = f"{prefix}_{fp}.cer"
    cdp_urls = [u for u in (meta.get("cdp_urls") or "").splitlines() if u.strip()]

    if not dry_run:
        for pat in (f"*_{fp}.cer", f"{fp}.cer"):
            found = list(out_dir.glob(pat))
            if found:
                return False, found[0].name, cdp_urls
        target = out_dir / name
        atomic_write_bytes(target, der)
    return True, name, cdp_urls


def _crl_version_sort_key(path: Path) -> tuple[str, float, str]:
    match = CRL_VERSION_RE.search(path.name)
    version = match.group(1) if match else ""
    try:
        mtime = path.stat().st_mtime
    except OSError:
        mtime = 0.0
    return (version, mtime, path.name)


def prune_crl_versions(
    out_dir: Path, prefix: str, keep: int, *, protect: Path, dry_run: bool
) -> int:
    if dry_run or keep < 1 or not ISSUER_PREFIX_RE.match(prefix):
        return 0
    if not out_dir.is_dir():
        return 0
    candidates: list[Path] = []
    for path in out_dir.glob(f"{prefix}_*.crl"):
        if path.name == protect.name:
            continue
        try:
            if path.is_symlink() or not path.is_file():
                continue
        except OSError:
            continue
        candidates.append(path)
    candidates.sort(key=_crl_version_sort_key, reverse=True)
    removed = 0
    for path in candidates[keep - 1 :]:
        try:
            path.unlink()
            LOG.info("удалена устаревшая версия CRL: %s", path.name)
            removed += 1
        except OSError as e:
            LOG.warning(
                "не удалось удалить устаревшую версию CRL %s: %s", path.name, e
            )
    return removed


def publish_crl(
    der: bytes,
    meta: dict[str, str],
    out_dir: Path,
    *,
    dry_run: bool,
    keep: int = DEFAULT_CRL_KEEP,
) -> tuple[bool, str, int]:
    aki = meta.get("aki") or ""
    issuer_hash = meta.get("issuer_hash") or ""
    this_update = meta.get("this_update")
    if not this_update:
        raise ConfigError("у CRL отсутствует thisUpdate")
    prefix = aki or issuer_hash
    if not prefix:
        raise ConfigError("не удалось определить идентификатор издателя CRL")
    if not ISSUER_PREFIX_RE.match(prefix):
        raise ConfigError(f"недопустимый идентификатор издателя CRL: {prefix!r}")
    name = f"{prefix}_{this_update}.crl"
    if dry_run:
        return True, name, 0
    target = out_dir / name
    is_new = True
    if target.exists():
        try:
            if target.read_bytes() == der:
                is_new = False
        except OSError as e:
            LOG.debug("не удалось прочитать существующий CRL %s: %s", target, e)
    else:
        digest = hashlib.sha256(der).hexdigest()
        for existing in out_dir.glob(f"{prefix}_*.crl"):
            try:
                if existing.is_symlink() or not existing.is_file():
                    continue
                if hashlib.sha256(existing.read_bytes()).hexdigest() == digest:
                    is_new = False
                    name = existing.name
                    target = existing
                    break
            except OSError:
                continue
    if is_new:
        atomic_write_bytes(target, der)
    removed = prune_crl_versions(
        out_dir, prefix, keep, protect=target, dry_run=dry_run
    )
    return is_new, name, removed


def collect_existing_cert_cdps(
    out_dir: Path, *, openssl_bin: str
) -> list[list[str]]:
    groups: list[list[str]] = []
    if not out_dir.is_dir():
        return groups
    for p in out_dir.glob("*.cer"):
        try:
            r = run_cmd(
                [
                    openssl_bin,
                    "x509",
                    "-inform",
                    "DER",
                    "-in",
                    str(p),
                    "-noout",
                    "-text",
                ]
            )
            if r.returncode != 0:
                continue
            text = (r.stdout or b"").decode("utf-8", errors="replace")
            group = _normalize_group(extract_cdp_urls_from_text(text))
            if group:
                groups.append(group)
        except (OSError, subprocess.SubprocessError) as e:
            LOG.debug("пропуск сертификата %s при поиске CDP: %s", p, e)
            continue
    return groups


def main(argv: list[str]) -> int:
    setup_logging()
    script_dir = Path(__file__).resolve().parent
    env = load_dotenv(script_dir / ".env")
    try:
        args = parse_args(argv, env)
    except ConfigError as e:
        LOG.error("%s", e)
        return EXIT_ERROR

    out_dir = Path(args.out_dir)
    cache_dir = Path(args.cache_dir)
    if args.timeout <= 0:
        LOG.error("недопустимое значение таймаута")
        return EXIT_ERROR
    if args.crl_keep < 1:
        LOG.error("недопустимое значение --crl-keep: должно быть не меньше 1")
        return EXIT_ERROR

    try:
        ensure_dirs(out_dir, cache_dir, args.dry_run)
    except OSError as e:
        LOG.error("не удалось подготовить каталоги: %s", e)
        return EXIT_ERROR

    lock = FileLock(cache_dir / "lock")
    if not args.dry_run:
        try:
            lock.acquire()
        except ConfigError as e:
            LOG.error("%s", e)
            return EXIT_ERROR

    def _on_signal(_signum, _frame):
        raise SystemExit(EXIT_ERROR)

    old_int = signal.signal(signal.SIGINT, _on_signal)
    old_term = signal.signal(signal.SIGTERM, _on_signal)
    try:
        return run(args, out_dir, cache_dir)
    except ConfigError as e:
        LOG.error("%s", e)
        return EXIT_ERROR
    except SystemExit as e:
        if e.code in (EXIT_OK, EXIT_PARTIAL, EXIT_ERROR):
            return int(e.code)
        return EXIT_ERROR
    except Exception as e:  # noqa: BLE001  # pylint: disable=broad-exception-caught
        # верхнеуровневая защита CLI: ошибка журналируется без трассировки
        LOG.error("неожиданная ошибка: %s", e)
        return EXIT_ERROR
    finally:
        signal.signal(signal.SIGINT, old_int)
        signal.signal(signal.SIGTERM, old_term)
        if not args.dry_run:
            lock.release()


def run(args: argparse.Namespace, out_dir: Path, cache_dir: Path) -> int:
    check_tool(args.openssl, "openssl")

    if args.verify_signature:
        LOG.info("проверка XMLDSig-подписи включена")
    else:
        LOG.warning(
            "проверка XMLDSig-подписи отключена параметром; подлинность перечня не проверяется"
        )

    if args.insecure:
        LOG.warning("Проверка TLS-сертификата отключена (--insecure/INSECURE_TLS)")
    cache = Cache(cache_dir / "http-cache.tsv")
    dead_path = cache_dir / "dead-crl-list.txt"
    dead = {} if args.ignore_dead_crl_list else load_dead_list(dead_path)
    if dead:
        LOG.info("перечень недоступных CRL: %s записей", len(dead))

    ca_filter = load_ca_filter(args.ca_urls_file, args.ca_url or [])
    if ca_filter:
        LOG.info("фильтр удостоверяющих центров: %s значений", len(ca_filter))

    LOG.info("загрузка перечня: %s", args.url)
    tsl_cache_path = cache_dir / "tsl-cache.xml"
    cache_row = cache.get(args.url)
    conditional = tsl_cache_path.exists()
    try:
        code, body, headers = http_fetch(
            args.url,
            timeout=args.timeout,
            insecure=args.insecure,
            cache_row=cache_row,
            conditional=conditional,
            max_bytes=MAX_TSL_BYTES,
        )
    except (OSError, http.client.HTTPException) as e:
        if tsl_cache_path.exists():
            LOG.warning("не удалось загрузить перечень (%s), используется кэш", e)
            body = tsl_cache_path.read_bytes()
            code = 200
            headers = {}
        else:
            raise ConfigError(f"не удалось загрузить перечень: {e}") from e

    if code == 304 and tsl_cache_path.exists():
        LOG.info("перечень не изменился (HTTP 304), используется кэш")
        xml_bytes = tsl_cache_path.read_bytes()
        cache.set(
            args.url,
            etag=cache_row.get("etag", ""),
            last_modified=cache_row.get("last_modified", ""),
            sha256=cache_row.get("sha256", sha256_file(tsl_cache_path)),
            local_file=tsl_cache_path.name,
        )
        if not args.dry_run:
            cache.save()
    elif code == 200:
        xml_bytes = body
        new_sha = hashlib.sha256(xml_bytes).hexdigest()
        if not args.dry_run:
            atomic_write_bytes(tsl_cache_path, xml_bytes)
        cache.set(
            args.url,
            etag=headers.get("etag", cache_row.get("etag", "")),
            last_modified=headers.get(
                "last-modified", cache_row.get("last_modified", "")
            ),
            sha256=new_sha,
            local_file=tsl_cache_path.name,
        )
        if not args.dry_run:
            cache.save()
        LOG.info("перечень загружен (%s байт)", len(xml_bytes))
    else:
        if tsl_cache_path.exists():
            LOG.warning("перечень вернул HTTP %s, используется кэш", code)
            xml_bytes = tsl_cache_path.read_bytes()
        else:
            raise ConfigError(f"не удалось загрузить перечень: HTTP {code}")

    root = parse_tsl(xml_bytes)
    if args.verify_signature:
        try:
            verify_xmldsig(xml_bytes, cprocsp_bin=args.cprocsp_bin)
        except ConfigError:
            raise
        except (OSError, subprocess.SubprocessError) as e:
            raise ConfigError(f"ошибка проверки подписи: {e}") from e

    certs, crl_groups = extract_certs_and_crls(
        root, only_active=args.only_active, ca_filter=ca_filter
    )
    total_uc = sum(1 for n in root.iter() if local_name(n.tag) == "УдостоверяющийЦентр")
    LOG.info(
        "удостоверяющих центров в перечне: %s; выбрано сертификатов: %s; адресов CRL: %s",
        total_uc,
        len(certs),
        sum(len(g) for g in crl_groups),
    )

    cert_new = 0
    cert_skipped = 0
    cert_errors = 0
    cdp_groups: list[list[str]] = []
    for thumb, data_b64 in certs:
        try:
            der = b64decode_loose(data_b64)
        except ConfigError as e:
            LOG.warning(
                "не удалось декодировать сертификат %s: %s",
                thumb or "<без отпечатка>",
                e,
            )
            cert_errors += 1
            continue
        try:
            meta = parse_cert_der(der, openssl_bin=args.openssl)
        except (ConfigError, OSError, subprocess.SubprocessError) as e:
            LOG.warning("пропуск сертификата %s: %s", thumb or "<без отпечатка>", e)
            cert_errors += 1
            continue
        if (
            thumb
            and meta.get("fingerprint")
            and thumb.lower() != meta["fingerprint"].lower()
        ):
            LOG.warning(
                "отпечаток сертификата не совпал: перечень=%s вычислено=%s",
                thumb,
                meta["fingerprint"],
            )
        try:
            is_new, name, cdp_urls = publish_cert(
                der, meta, out_dir, dry_run=args.dry_run
            )
            if args.cert_cdp:
                group = _normalize_group(cdp_urls)
                if group:
                    cdp_groups.append(group)
            if is_new:
                cert_new += 1
            else:
                cert_skipped += 1
        except (ConfigError, OSError) as e:
            LOG.warning(
                "не удалось опубликовать сертификат %s: %s",
                meta.get("fingerprint", ""),
                e,
            )
            cert_errors += 1

    if args.cert_cdp and not args.dry_run:
        cdp_groups.extend(
            collect_existing_cert_cdps(out_dir, openssl_bin=args.openssl)
        )

    if args.cert_cdp:
        crl_groups = list(crl_groups) + cdp_groups
    LOG.info(
        "групп CRL для загрузки: %s; адресов (с альтернативами): %s",
        len(crl_groups),
        sum(len(g) for g in crl_groups),
    )

    crl_new = 0
    crl_cached = 0
    crl_skipped_dead = 0
    crl_errors = 0
    crl_pruned = 0
    processed: dict[str, str] = {}

    for group in crl_groups:
        group_ok = False
        success_url = ""
        success_index = -1
        for index, url in enumerate(group):
            prev = processed.get(url)
            if prev == "ok":
                LOG.info("CRL уже получен по альтернативному адресу: %s", url)
                crl_cached += 1
                group_ok = True
                success_url = url
                success_index = index
                break
            if prev == "fail":
                continue
            if not args.ignore_dead_crl_list and url in dead:
                LOG.info(
                    "CRL пропущен (в перечне недоступных, код %s): %s",
                    dead.get(url, "?"),
                    url,
                )
                crl_skipped_dead += 1
                processed[url] = "fail"
                continue

            row = cache.get(url)
            local_name_cached = row.get("local_file", "")
            bad_name = (
                "/" in local_name_cached
                or "\\" in local_name_cached
                or local_name_cached in {".", ".."}
            )
            if local_name_cached and bad_name:
                LOG.warning(
                    "недопустимое имя файла в кэше для %s: %s",
                    url,
                    local_name_cached,
                )
                local_name_cached = ""
            conditional = False
            if (
                local_name_cached
                and not args.dry_run
                and (out_dir / local_name_cached).exists()
                and (out_dir / local_name_cached).is_file()
                and not (out_dir / local_name_cached).is_symlink()
            ):
                conditional = True
            try:
                code, body, headers = http_fetch(
                    url,
                    timeout=args.timeout,
                    insecure=args.insecure,
                    cache_row=row,
                    conditional=conditional,
                )
            except (OSError, http.client.HTTPException, ConfigError) as e:
                LOG.warning("ошибка загрузки CRL %s: %s", url, e)
                processed[url] = "fail"
                continue

            if code == 304 and conditional:
                LOG.info("CRL не изменился (304): %s", url)
                cache.set(
                    url,
                    etag=row.get("etag", ""),
                    last_modified=row.get("last_modified", ""),
                    sha256=row.get("sha256", ""),
                    local_file=local_name_cached,
                )
                if not args.dry_run:
                    cache.save()
                crl_cached += 1
                processed[url] = "ok"
                group_ok = True
                success_url = url
                success_index = index
                break

            if code != 200:
                LOG.warning("не удалось загрузить CRL (HTTP %s): %s", code, url)
                mark, head_code = (False, 0)
                if not args.ignore_dead_crl_list and not args.dry_run:
                    mark, head_code = should_mark_dead(
                        code, url, timeout=args.timeout, insecure=args.insecure
                    )
                if mark:
                    append_dead(dead_path, url, str(code))
                    dead[url] = str(code)
                    LOG.warning(
                        "адрес CRL внесён в перечень недоступных (HTTP %s, подтверждение HEAD %s): %s",
                        code,
                        head_code,
                        url,
                    )
                elif is_permanent_http_error(code):
                    LOG.warning(
                        "постоянная ошибка HTTP %s не подтверждена повторной проверкой (HEAD %s), адрес не внесён: %s",
                        code,
                        head_code,
                        url,
                    )
                processed[url] = "fail"
                continue

            try:
                der, meta = parse_crl_bytes(body, openssl_bin=args.openssl)
            except (ConfigError, OSError, subprocess.SubprocessError) as e:
                LOG.warning("пропуск CRL (ошибка формата) %s: %s", url, e)
                processed[url] = "fail"
                continue

            try:
                is_new, name, removed = publish_crl(
                    der, meta, out_dir, dry_run=args.dry_run, keep=args.crl_keep
                )
                crl_pruned += removed
                if not args.dry_run:
                    cache.set(
                        url,
                        etag=headers.get("etag", ""),
                        last_modified=headers.get("last-modified", ""),
                        sha256=hashlib.sha256(der).hexdigest(),
                        local_file=name,
                    )
                    cache.save()
                if args.dry_run:
                    LOG.info("CRL (пробный запуск): %s <- %s", name, url)
                    crl_new += 1
                elif is_new:
                    LOG.info("CRL опубликован: %s <- %s", name, url)
                    crl_new += 1
                else:
                    LOG.info("CRL без изменений: %s", name)
                    crl_cached += 1
                processed[url] = "ok"
                group_ok = True
                success_url = url
                success_index = index
                break
            except (ConfigError, OSError) as e:
                LOG.warning("не удалось опубликовать CRL %s: %s", url, e)
                processed[url] = "fail"
                continue

        if not group_ok:
            crl_errors += 1
        elif success_index >= 0 and success_index < len(group) - 1:
            LOG.info(
                "альтернативные адреса группы пропущены: успех по %s (адресов в группе: %s)",
                success_url,
                len(group),
            )

    LOG.info(
        "итог: сертификаты (новых: %s, без изменений: %s, ошибок: %s), "
        "CRL (новых: %s, без изменений: %s, недоступны: %s, "
        "удалено старых версий: %s, ошибок: %s)",
        cert_new,
        cert_skipped,
        cert_errors,
        crl_new,
        crl_cached,
        crl_skipped_dead,
        crl_pruned,
        crl_errors,
    )

    if crl_errors > 0 or cert_errors > 0:
        if crl_errors > 0:
            return EXIT_PARTIAL
        return EXIT_PARTIAL
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
