from __future__ import annotations

import hashlib
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

from common.errors import StoreImportError
from common.procs import check_tool, run_cmd

DEFAULT_CERTMGR = "/opt/cprocsp/bin/amd64/certmgr"


@dataclass
class CertMgrConfig:
    executable: str = DEFAULT_CERTMGR
    cert_store: str = "uCA"
    crl_store: str = "uCA"
    timeout: int = 120
    extra_args: list[str] = field(default_factory=list)


class CertMgr:
    def __init__(self, config: CertMgrConfig):
        self.config = config

    def check(self) -> None:
        check_tool(self.config.executable, "certmgr")

    def store_for(self, kind: str) -> str:
        return self.config.crl_store if kind == "crl" else self.config.cert_store

    def list_command_for_thumbprint(self, thumbprint: str) -> list[str]:
        return [
            self.config.executable,
            "-list",
            "-store",
            self.store_for("cert"),
            "-thumbprint",
            thumbprint,
        ]

    def certificate_exists(self, der: bytes) -> bool:
        # nosemgrep: python.lang.security.insecure-hash-algorithms.insecure-hash-algorithm-sha1
        thumbprint = hashlib.sha1(der, usedforsecurity=False).hexdigest()
        cmd = self.list_command_for_thumbprint(thumbprint)
        try:
            result = run_cmd(cmd, timeout=self.config.timeout)
        except (OSError, subprocess.SubprocessError) as e:
            raise StoreImportError(
                f"не удалось запустить certmgr для поиска сертификата: {e}"
            ) from e
        if result.returncode != 0:
            return False
        output = (result.stdout or b"").decode("utf-8", errors="replace").lower()
        compact = "".join(ch for ch in output if ch in "0123456789abcdef")
        return thumbprint in compact

    def command_for(self, path: Path, kind: str) -> list[str]:
        cmd = [self.config.executable, "-inst"]
        if kind == "crl":
            cmd.append("-crl")
        cmd += ["-store", self.store_for(kind), "-file", str(path)]
        cmd += list(self.config.extra_args)
        return cmd

    def install(self, path: Path, kind: str) -> None:
        cmd = self.command_for(path, kind)
        try:
            result = run_cmd(cmd, timeout=self.config.timeout)
        except (OSError, subprocess.SubprocessError) as e:
            raise StoreImportError(
                f"не удалось запустить certmgr для {path.name}: {e}"
            ) from e
        if result.returncode != 0:
            err = (result.stderr or result.stdout).decode(
                "utf-8", errors="replace"
            ).strip()
            raise StoreImportError(
                f"certmgr завершился с кодом {result.returncode} "
                f"для {path.name}: {' '.join(cmd)}: {err}"
            )
