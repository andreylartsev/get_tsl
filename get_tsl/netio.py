from __future__ import annotations

import http.client
import logging
import ssl
import urllib.error
import urllib.parse
import urllib.request

from common.errors import ConfigError

LOG = logging.getLogger(__name__)

USER_AGENT = "get-tsl/1.0"
MAX_TSL_BYTES = 50 * 1024 * 1024
MAX_CRL_BYTES = 20 * 1024 * 1024


def validate_url(url: str) -> None:
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in ("https", "http") or not parsed.netloc:
        raise ConfigError(f"недопустимый URL: {url}")
    host = (parsed.hostname or "").lower()
    if host in {"localhost", ""}:
        raise ConfigError(f"недопустимый адрес узла: {url}")


class _SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(  # pylint: disable=too-many-positional-arguments
        self, req, fp, code, msg, headers, newurl
    ):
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
