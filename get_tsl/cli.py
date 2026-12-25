#!/usr/bin/env python3
from __future__ import annotations

import argparse
import logging
import signal
import subprocess
from pathlib import Path

from common.config import (
    DEFAULT_SYSLOG_ADDRESS,
    DEFAULT_SYSLOG_FACILITY,
    env_get,
    load_dotenv,
    setup_logging,
)
from common.errors import ConfigError
from common.procs import check_tool
from get_tsl import xmldsig
from get_tsl.certs import collect_existing_cert_cdps, publish_certificates
from get_tsl.config import EXIT_ERROR, EXIT_OK, EXIT_PARTIAL, parse_args
from get_tsl.crl import CrlProcessor
from get_tsl.fetch import fetch_tsl
from get_tsl.storage import Cache, FileLock, ensure_dirs, load_dead_list
from get_tsl.tslparse import (
    extract_certs_and_crls,
    load_ca_filter,
    local_name,
    parse_tsl,
)

LOG = logging.getLogger(__name__)


def _load_args(argv: list[str]) -> argparse.Namespace:
    script_dir = Path(__file__).resolve().parent
    env = load_dotenv(script_dir / ".env")
    setup_logging(
        "get_tsl",
        syslog_address=env_get(env, "SYSLOG_ADDRESS", DEFAULT_SYSLOG_ADDRESS),
        syslog_facility=env_get(env, "SYSLOG_FACILITY", DEFAULT_SYSLOG_FACILITY),
    )
    return parse_args(argv, env)


def _validate_args(args: argparse.Namespace) -> bool:
    if args.timeout <= 0:
        LOG.error("недопустимое значение таймаута")
        return False
    if args.crl_keep < 1:
        LOG.error("недопустимое значение --crl-keep: должно быть не меньше 1")
        return False
    if args.max_crl_bytes < 1:
        LOG.error("недопустимое значение --max-crl-bytes: должно быть не меньше 1")
        return False
    return True


def _acquire_lock(
    args: argparse.Namespace, out_dir: Path, cache_dir: Path
) -> FileLock | None:
    try:
        ensure_dirs(out_dir, cache_dir, args.dry_run)
    except OSError as e:
        LOG.error("не удалось подготовить каталоги: %s", e)
        return None
    lock = FileLock(cache_dir / "lock")
    if not args.dry_run:
        try:
            lock.acquire()
        except ConfigError as e:
            LOG.error("%s", e)
            return None
    return lock


def _run_with_signals(
    args: argparse.Namespace, out_dir: Path, cache_dir: Path, lock: FileLock
) -> int:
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


def main(argv: list[str]) -> int:
    try:
        args = _load_args(argv)
    except ConfigError as e:
        LOG.error("%s", e)
        return EXIT_ERROR
    if not _validate_args(args):
        return EXIT_ERROR
    out_dir = Path(args.out_dir)
    cache_dir = Path(args.cache_dir)
    lock = _acquire_lock(args, out_dir, cache_dir)
    if lock is None:
        return EXIT_ERROR
    return _run_with_signals(args, out_dir, cache_dir, lock)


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
    xml_bytes = fetch_tsl(args, cache, tsl_cache_path)

    root = parse_tsl(xml_bytes)
    if args.verify_signature:
        try:
            xmldsig.verify_signature(xml_bytes, cprocsp_bin=args.cprocsp_bin)
        except (OSError, subprocess.SubprocessError) as e:
            raise ConfigError(f"ошибка проверки подписи: {e}") from e

    extracted = extract_certs_and_crls(
        root, only_active=args.only_active, ca_filter=ca_filter
    )
    certs = extracted.certs
    crl_groups = extracted.crl_groups
    total_uc = sum(1 for n in root.iter() if local_name(n.tag) == "УдостоверяющийЦентр")
    LOG.info(
        "удостоверяющих центров в перечне: %s; выбрано сертификатов: %s; адресов CRL: %s",
        total_uc,
        len(certs),
        sum(len(g) for g in crl_groups),
    )

    cert_stats, cdp_groups = publish_certificates(certs, args=args, out_dir=out_dir)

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

    crl_stats = CrlProcessor(args, out_dir, cache, dead, dead_path).process(crl_groups)

    LOG.info(
        "итог: сертификаты (новых: %s, без изменений: %s, ошибок: %s), "
        "CRL (новых: %s, без изменений: %s, недоступны: %s, "
        "удалено старых версий: %s, ошибок: %s)",
        cert_stats.new,
        cert_stats.skipped,
        cert_stats.errors,
        crl_stats.new,
        crl_stats.cached,
        crl_stats.skipped_dead,
        crl_stats.pruned,
        crl_stats.errors,
    )

    if crl_stats.errors > 0 or cert_stats.errors > 0:
        return EXIT_PARTIAL
    return EXIT_OK
