from __future__ import annotations

import logging
from dataclasses import dataclass, field
from pathlib import Path

from common.errors import ConfigError, ParseFileError, StoreImportError
from common.storage import atomic_write_bytes, sha256_file
from update_ca_from_tsl.certmgr import CertMgr
from update_ca_from_tsl.x509objects import KIND_CERT, expected_kind, parse_file

LOG = logging.getLogger(__name__)

INDEX_NAME = "import-index.tsv"


@dataclass
class ImportStats:
    found: int = 0
    imported_certs: int = 0
    imported_crls: int = 0
    duplicates: int = 0
    parse_errors: int = 0
    import_errors: int = 0


@dataclass
class ImportResult:
    stats: ImportStats = field(default_factory=ImportStats)

    @property
    def exit_code(self) -> int:
        if self.stats.import_errors:
            return 3
        if self.stats.parse_errors:
            return 2
        return 0


class ImportIndex:
    def __init__(self, path: Path):
        self.path = path
        self.rows: dict[str, str] = {}
        self.dirty = False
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
            if len(parts) < 2:
                continue
            self.rows[parts[0]] = parts[1]

    def contains(self, identity: str) -> bool:
        return identity in self.rows

    def add(self, identity: str, filename: str) -> None:
        if self.rows.get(identity) != filename:
            self.rows[identity] = filename
            self.dirty = True

    def save(self) -> None:
        payload = "".join(
            f"{identity}\t{filename}\n"
            for identity, filename in sorted(self.rows.items())
        )
        atomic_write_bytes(self.path, payload.encode("utf-8"))
        self.dirty = False


def iter_input_files(root: Path) -> list[Path]:
    try:
        return sorted(root.iterdir())
    except OSError as e:
        raise ConfigError(f"не удалось прочитать каталог {root}: {e}") from e


def _is_candidate(path: Path) -> bool:
    if expected_kind(path) is None:
        return False
    try:
        if path.is_symlink():
            LOG.warning("пропуск символической ссылки: %s", path)
            return False
        if not path.is_file():
            LOG.warning("пропуск не регулярного файла: %s", path)
            return False
    except OSError as e:
        LOG.warning("пропуск файла %s: %s", path, e)
        return False
    return True


def _count_import(stats: ImportStats, kind: str) -> None:
    if kind == "crl":
        stats.imported_crls += 1
    else:
        stats.imported_certs += 1


def _process_file(
    path: Path,
    *,
    certmgr: CertMgr,
    openssl_bin: str,
    index: ImportIndex,
    seen: set[str],
    result: ImportResult,
    dry_run: bool,
) -> None:
    try:
        file_digest = sha256_file(path)
    except OSError as e:
        result.stats.parse_errors += 1
        LOG.error("%s: ошибка чтения файла: %s", path.name, e)
        return
    LOG.info("%s: SHA-256 файла %s", path.name, file_digest)

    try:
        parsed = parse_file(path, openssl_bin=openssl_bin)
    except ParseFileError as e:
        result.stats.parse_errors += 1
        LOG.warning("%s: ошибка разбора: %s", path.name, e)
        return

    if parsed.identity in seen or index.contains(parsed.identity):
        result.stats.duplicates += 1
        LOG.info("%s: дубликат (%s), пропуск", path.name, parsed.kind)
        return

    if parsed.kind == KIND_CERT:
        try:
            in_store = certmgr.certificate_exists(parsed.der)
        except StoreImportError as e:
            result.stats.import_errors += 1
            LOG.error("%s: ошибка поиска в хранилище: %s", path.name, e)
            return
        if in_store:
            result.stats.duplicates += 1
            store = certmgr.store_for(KIND_CERT)
            index.add(parsed.identity, path.name)
            seen.add(parsed.identity)
            LOG.info(
                "%s: сертификат уже присутствует в хранилище %s, пропуск",
                path.name,
                store,
            )
            return

    if dry_run:
        command = " ".join(certmgr.command_for(path, parsed.kind))
        LOG.info("%s: пробный запуск, планируемая команда: %s", path.name, command)
        _count_import(result.stats, parsed.kind)
        seen.add(parsed.identity)
        return

    try:
        certmgr.install(path, parsed.kind)
    except StoreImportError as e:
        result.stats.import_errors += 1
        LOG.error("%s: ошибка импорта: %s", path.name, e)
        return

    _count_import(result.stats, parsed.kind)
    index.add(parsed.identity, path.name)
    seen.add(parsed.identity)
    LOG.info("%s: импортирован (%s)", path.name, parsed.kind)


def import_directory(
    directory: Path,
    *,
    certmgr: CertMgr,
    openssl_bin: str,
    index: ImportIndex,
    dry_run: bool = False,
) -> ImportResult:
    result = ImportResult()
    seen: set[str] = set()
    for path in iter_input_files(directory):
        if not _is_candidate(path):
            continue
        result.stats.found += 1
        _process_file(
            path,
            certmgr=certmgr,
            openssl_bin=openssl_bin,
            index=index,
            seen=seen,
            result=result,
            dry_run=dry_run,
        )
    if not dry_run and index.dirty:
        index.save()
    return result
