from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import http.client
import logging
import re
import subprocess
import tempfile
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from config import DEFAULT_CRL_KEEP
from errors import ConfigError
from netio import http_fetch, is_permanent_http_error, should_mark_dead
from procs import run_cmd
from storage import Cache, append_dead, atomic_write_bytes

LOG = logging.getLogger(__name__)

CRL_VERSION_RE = re.compile(r"_(\d{8}T\d{6}Z)\.crl$")
ISSUER_PREFIX_RE = re.compile(r"^[0-9a-f]+$")


def _openssl_crl_field(openssl_bin: str, path: Path, flag: str) -> str:
    r = run_cmd(
        [openssl_bin, "crl", "-inform", "DER", "-in", str(path), "-noout", flag]
    )
    if r.returncode != 0:
        return ""
    value = (r.stdout or b"").decode("utf-8", errors="replace").strip()
    if "=" in value:
        value = value.split("=", 1)[1].strip()
    return value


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
        issuer = _openssl_crl_field(openssl_bin, p, "-issuer")
        crl_number = _openssl_crl_field(openssl_bin, p, "-crlnumber")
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
        return der, {
            "aki": aki,
            "this_update": this_update,
            "issuer": issuer,
            "crl_number": crl_number,
            "issuer_hash": issuer_hash,
        }


def extract_aki_from_text(text: str) -> str:
    lines = text.splitlines()
    for i, line in enumerate(lines):
        if (
            "Authority Key Identifier" in line
            or "X509v3 Authority Key Identifier" in line
        ):
            for j in range(i + 1, min(i + 5, len(lines))):
                cand = lines[j].strip()
                if cand.startswith(("DirName", "serial")):
                    break
                if cand.lower().startswith("keyid:"):
                    cand = cand.split(":", 1)[1].strip()
                hexv = "".join(ch for ch in cand if ch in "0123456789abcdefABCDEF")
                if hexv:
                    return hexv.lower()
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


@dataclass
class CrlStats:
    new: int = 0
    cached: int = 0
    skipped_dead: int = 0
    errors: int = 0
    pruned: int = 0


class CrlProcessor:  # pylint: disable=too-few-public-methods
    def __init__(
        self,
        args: argparse.Namespace,
        out_dir: Path,
        cache: Cache,
        dead: dict[str, str],
        dead_path: Path,
        *,
        fetch: Callable[..., tuple[int, bytes, dict[str, str]]] = http_fetch,
        parse: Callable[..., tuple[bytes, dict[str, str]]] = parse_crl_bytes,
        publish: Callable[..., tuple[bool, str, int]] = publish_crl,
    ) -> None:
        self._args = args
        self._out_dir = out_dir
        self._cache = cache
        self._dead = dead
        self._dead_path = dead_path
        self._fetch = fetch
        self._parse = parse
        self._publish = publish
        self._processed: dict[str, bool] = {}
        self.stats = CrlStats()

    def process(self, groups: list[list[str]]) -> CrlStats:
        for group in groups:
            self._process_group(group)
        return self.stats

    def _process_group(self, group: list[str]) -> None:
        success_index = -1
        success_url = ""
        for index, url in enumerate(group):
            outcome = self._process_url(url)
            if outcome is None:
                continue
            if outcome == "new":
                self.stats.new += 1
            else:
                self.stats.cached += 1
            success_index = index
            success_url = url
            break
        if success_index == -1:
            self.stats.errors += 1
        elif success_index < len(group) - 1:
            LOG.info(
                "альтернативные адреса группы пропущены: успех по %s (адресов в группе: %s)",
                success_url,
                len(group),
            )

    def _process_url(self, url: str) -> str | None:
        known = self._processed.get(url)
        if known is True:
            LOG.info("CRL уже получен по альтернативному адресу: %s", url)
            return "cached"
        if known is False:
            return None

        if not self._args.ignore_dead_crl_list and url in self._dead:
            LOG.info(
                "CRL пропущен (в перечне недоступных, код %s): %s",
                self._dead.get(url, "?"),
                url,
            )
            self.stats.skipped_dead += 1
            self._processed[url] = False
            return None

        row = self._cache.get(url)
        local_name = self._safe_local_name(url, row)
        conditional = self._is_conditional(local_name)
        try:
            code, body, headers = self._fetch(
                url,
                timeout=self._args.timeout,
                insecure=self._args.insecure,
                cache_row=row,
                conditional=conditional,
            )
        except (OSError, http.client.HTTPException, ConfigError) as e:
            LOG.warning("ошибка загрузки CRL %s: %s", url, e)
            self._processed[url] = False
            return None

        if code == 304 and conditional:
            return self._handle_not_modified(url, row, local_name)
        if code != 200:
            self._handle_error_status(code, url)
            self._processed[url] = False
            return None
        return self._handle_download(url, body, headers)

    def _safe_local_name(self, url: str, row: dict[str, str]) -> str:
        local_name = row.get("local_file", "")
        bad_name = (
            "/" in local_name or "\\" in local_name or local_name in {".", ".."}
        )
        if local_name and bad_name:
            LOG.warning(
                "недопустимое имя файла в кэше для %s: %s", url, local_name
            )
            return ""
        return local_name

    def _is_conditional(self, local_name: str) -> bool:
        if not local_name or self._args.dry_run:
            return False
        path = self._out_dir / local_name
        return path.exists() and path.is_file() and not path.is_symlink()

    def _handle_not_modified(
        self, url: str, row: dict[str, str], local_name: str
    ) -> str:
        LOG.info("CRL не изменился (304): %s", url)
        self._cache.set(
            url,
            etag=row.get("etag", ""),
            last_modified=row.get("last_modified", ""),
            sha256=row.get("sha256", ""),
            local_file=local_name,
        )
        if not self._args.dry_run:
            self._cache.save()
        self._processed[url] = True
        return "cached"

    def _handle_error_status(self, code: int, url: str) -> None:
        LOG.warning("не удалось загрузить CRL (HTTP %s): %s", code, url)
        mark, head_code = False, 0
        if not self._args.ignore_dead_crl_list and not self._args.dry_run:
            mark, head_code = should_mark_dead(
                code, url, timeout=self._args.timeout, insecure=self._args.insecure
            )
        if mark:
            append_dead(self._dead_path, url, str(code))
            self._dead[url] = str(code)
            self.stats.skipped_dead += 1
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

    def _handle_download(
        self, url: str, body: bytes, headers: dict[str, str]
    ) -> str | None:
        try:
            der, meta = self._parse(body, openssl_bin=self._args.openssl)
        except (ConfigError, OSError, subprocess.SubprocessError) as e:
            LOG.warning("пропуск CRL (ошибка формата) %s: %s", url, e)
            self._processed[url] = False
            return None
        try:
            is_new, name, removed = self._publish(
                der,
                meta,
                self._out_dir,
                dry_run=self._args.dry_run,
                keep=self._args.crl_keep,
            )
        except (ConfigError, OSError) as e:
            LOG.warning("не удалось опубликовать CRL %s: %s", url, e)
            self._processed[url] = False
            return None
        self.stats.pruned += removed
        if not self._args.dry_run:
            self._cache.set(
                url,
                etag=headers.get("etag", ""),
                last_modified=headers.get("last-modified", ""),
                sha256=hashlib.sha256(der).hexdigest(),
                local_file=name,
            )
            self._cache.save()
        if self._args.dry_run:
            LOG.info("CRL (пробный запуск): %s <- %s", name, url)
            outcome = "new"
        elif is_new:
            LOG.info("CRL опубликован: %s <- %s", name, url)
            outcome = "new"
        else:
            LOG.info("CRL без изменений: %s", name)
            outcome = "cached"
        self._processed[url] = True
        return outcome
