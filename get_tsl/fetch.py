from __future__ import annotations

import argparse
import hashlib
import http.client
import logging
from pathlib import Path

from common.errors import ConfigError
from common.storage import atomic_write_bytes, sha256_file
from get_tsl.netio import MAX_TSL_BYTES, http_fetch
from get_tsl.storage import Cache

LOG = logging.getLogger(__name__)


def fetch_tsl(args: argparse.Namespace, cache: Cache, tsl_cache_path: Path) -> bytes:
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
            return tsl_cache_path.read_bytes()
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
        return xml_bytes

    if code != 200:
        if tsl_cache_path.exists():
            LOG.warning("перечень вернул HTTP %s, используется кэш", code)
            return tsl_cache_path.read_bytes()
        raise ConfigError(f"не удалось загрузить перечень: HTTP {code}")

    if not args.dry_run:
        atomic_write_bytes(tsl_cache_path, body)
    cache.set(
        args.url,
        etag=headers.get("etag", cache_row.get("etag", "")),
        last_modified=headers.get("last-modified", cache_row.get("last_modified", "")),
        sha256=hashlib.sha256(body).hexdigest(),
        local_file=tsl_cache_path.name,
    )
    if not args.dry_run:
        cache.save()
    LOG.info("перечень загружен (%s байт)", len(body))
    return body
