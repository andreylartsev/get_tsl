from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

from common.config import DEFAULT_OPENSSL
from common.errors import ConfigError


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
