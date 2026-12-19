from __future__ import annotations

import logging
import logging.handlers
import socket
import sys
from pathlib import Path

from common.errors import ConfigError

DEFAULT_OPENSSL = "openssl"
DEFAULT_SYSLOG_ADDRESS = "/dev/log"
DEFAULT_SYSLOG_FACILITY = "LOG_DAEMON"

LOG = logging.getLogger(__name__)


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


def _parse_syslog_address(raw: str) -> str | tuple[str, int]:
    value = (raw or "").strip() or DEFAULT_SYSLOG_ADDRESS
    if value.startswith("/"):
        return value
    host, sep, port_raw = value.rpartition(":")
    if not sep or not host:
        raise ConfigError(
            f"некорректное значение SYSLOG_ADDRESS: {value!r} "
            "(ожидается путь к сокету или host:port)"
        )
    try:
        port = int(port_raw)
    except ValueError as e:
        raise ConfigError(
            f"некорректное значение SYSLOG_ADDRESS: {value!r}"
        ) from e
    if not 1 <= port <= 65535:
        raise ConfigError(f"некорректное значение SYSLOG_ADDRESS: {value!r}")
    return host, port


def _parse_syslog_facility(raw: str) -> int:
    value = (raw or "").strip() or DEFAULT_SYSLOG_FACILITY
    key = value.lower()
    if key.startswith("log_"):
        key = key[4:]
    facility = logging.handlers.SysLogHandler.facility_names.get(key)
    if facility is None:
        raise ConfigError(f"некорректное значение SYSLOG_FACILITY: {value!r}")
    return facility


def _unix_socket_available(path: str) -> bool:
    for socktype in (socket.SOCK_DGRAM, socket.SOCK_STREAM):
        sock = socket.socket(socket.AF_UNIX, socktype)
        try:
            sock.connect(path)
            return True
        except OSError:
            continue
        finally:
            sock.close()
    return False


def _build_syslog_handler(
    address: str | tuple[str, int], facility: int, ident: str
) -> logging.Handler | None:
    if isinstance(address, str) and not _unix_socket_available(address):
        return None
    try:
        handler = logging.handlers.SysLogHandler(address=address, facility=facility)
    except OSError:
        return None
    handler.ident = f"{ident}: "
    handler.append_nul = isinstance(address, str)
    return handler


def setup_logging(
    ident: str = "get_tsl",
    *,
    syslog_address: str = DEFAULT_SYSLOG_ADDRESS,
    syslog_facility: str = DEFAULT_SYSLOG_FACILITY,
) -> None:
    stderr_handler = logging.StreamHandler(sys.stderr)
    stderr_handler.setFormatter(
        logging.Formatter(
            "%(asctime)s %(levelname)s: %(message)s", "%Y-%m-%dT%H:%M:%SZ"
        )
    )
    root = logging.getLogger()
    root.handlers.clear()
    root.addHandler(stderr_handler)
    root.setLevel(logging.INFO)

    address = _parse_syslog_address(syslog_address)
    facility = _parse_syslog_facility(syslog_facility)
    syslog_handler = _build_syslog_handler(address, facility, ident)
    if syslog_handler is None:
        LOG.warning(
            "syslog недоступен по адресу %s; журнал выводится только в stderr",
            syslog_address,
        )
        return
    syslog_handler.setFormatter(
        logging.Formatter("%(levelname)s %(name)s: %(message)s")
    )
    root.addHandler(syslog_handler)
