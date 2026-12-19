#!/usr/bin/env python3
from __future__ import annotations

import argparse
import logging
from pathlib import Path

from common.config import (
    DEFAULT_SYSLOG_ADDRESS,
    DEFAULT_SYSLOG_FACILITY,
    as_bool,
    env_get,
    env_int,
    load_dotenv,
    setup_logging,
)
from common.errors import ConfigError
from common.procs import check_tool
from update_ca_from_tsl.certmgr import DEFAULT_CERTMGR, CertMgr, CertMgrConfig
from update_ca_from_tsl.importer import INDEX_NAME, ImportIndex, import_directory

LOG = logging.getLogger(__name__)


def parse_args(argv: list[str], env: dict[str, str]) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description=(
            "Обновление пользовательского хранилища КриптоПро CA (uCA) "
            "сертификатами (.cer) и списками отзыва (.crl) из каталога, "
            "сформированного утилитой get_tsl (например, на NFS-шаре)."
        )
    )
    p.add_argument(
        "--in-dir",
        dest="directory",
        default=env_get(env, "TSL_SHARE_DIR", "./out"),
        help="каталог с файлами .cer и .crl (без рекурсивного обхода)",
    )
    p.add_argument("--certmgr", default=env_get(env, "CERTMGR_BIN", DEFAULT_CERTMGR))
    p.add_argument("--cert-store", default=env_get(env, "IMPORT_CERT_STORE", "uCA"))
    p.add_argument("--crl-store", default=env_get(env, "IMPORT_CRL_STORE", "uCA"))
    p.add_argument("--openssl", default=env_get(env, "OPENSSL_BIN", "openssl"))
    p.add_argument(
        "--cache-dir",
        default=env_get(env, "UPDATE_CA_CACHE_DIR", env_get(env, "CACHE_DIR", "./cache")),
        help="локальный каталог для индекса импортированных объектов",
    )
    p.add_argument(
        "--timeout",
        type=int,
        default=env_int(env, "IMPORT_TIMEOUT", 120),
    )
    p.add_argument(
        "--dry-run",
        action="store_true",
        default=as_bool(env_get(env, "DRY_RUN"), False),
    )
    return p.parse_args(argv)


def main(argv: list[str]) -> int:
    script_dir = Path(__file__).resolve().parent
    env = load_dotenv(script_dir / ".env")
    try:
        setup_logging(
            "update_ca_from_tsl",
            syslog_address=env_get(env, "SYSLOG_ADDRESS", DEFAULT_SYSLOG_ADDRESS),
            syslog_facility=env_get(
                env, "SYSLOG_FACILITY", DEFAULT_SYSLOG_FACILITY
            ),
        )
        args = parse_args(argv, env)
        directory = Path(args.directory)
        if not directory.is_dir():
            raise ConfigError(f"каталог не найден: {directory}")
        if args.timeout <= 0:
            raise ConfigError("недопустимое значение таймаута")
        certmgr = CertMgr(
            CertMgrConfig(
                executable=args.certmgr,
                cert_store=args.cert_store,
                crl_store=args.crl_store,
                timeout=args.timeout,
            )
        )
        certmgr.check()
        check_tool(args.openssl, "openssl")
        index = ImportIndex(Path(args.cache_dir) / INDEX_NAME)
        result = import_directory(
            directory,
            certmgr=certmgr,
            openssl_bin=args.openssl,
            index=index,
            dry_run=args.dry_run,
        )
    except ConfigError as e:
        LOG.error("%s", e)
        return 1

    stats = result.stats
    LOG.info(
        "итог: найдено=%s, сертификаты=%s, CRL=%s, дубликаты=%s, "
        "ошибки разбора=%s, ошибки импорта=%s",
        stats.found,
        stats.imported_certs,
        stats.imported_crls,
        stats.duplicates,
        stats.parse_errors,
        stats.import_errors,
    )
    return result.exit_code
