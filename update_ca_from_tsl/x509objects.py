from __future__ import annotations

import hashlib
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

from common.crlparse import parse_crl_bytes
from common.errors import ConfigError, ParseFileError
from common.procs import run_cmd

CERT_SUFFIX = ".cer"
CRL_SUFFIX = ".crl"

KIND_CERT = "cert"
KIND_CRL = "crl"


@dataclass(frozen=True)
class ParsedObject:
    kind: str
    der: bytes
    sha256: str
    identity: str
    meta: dict[str, str] = field(default_factory=dict)


def expected_kind(path: Path) -> str | None:
    suffix = path.suffix.lower()
    if suffix == CERT_SUFFIX:
        return KIND_CERT
    if suffix == CRL_SUFFIX:
        return KIND_CRL
    return None


def _cert_to_der(data: bytes, *, openssl_bin: str) -> bytes | None:
    with tempfile.TemporaryDirectory(prefix="cer_") as td:
        p = Path(td) / "cert.bin"
        p.write_bytes(data)
        for inform in ("DER", "PEM"):
            r = run_cmd(
                [
                    openssl_bin,
                    "x509",
                    "-inform",
                    inform,
                    "-in",
                    str(p),
                    "-outform",
                    "DER",
                ]
            )
            if r.returncode == 0 and r.stdout:
                return r.stdout
    return None


def _parse_crl(data: bytes, *, openssl_bin: str) -> tuple[bytes, dict[str, str]]:
    try:
        return parse_crl_bytes(data, openssl_bin=openssl_bin)
    except (ConfigError, OSError, subprocess.SubprocessError) as e:
        raise ParseFileError("файл не распознан как сертификат или CRL") from e


def parse_file(path: Path, *, openssl_bin: str) -> ParsedObject:
    kind = expected_kind(path)
    if kind is None:
        raise ParseFileError(f"неподдерживаемое расширение файла: {path.suffix!r}")
    try:
        data = path.read_bytes()
    except OSError as e:
        raise ParseFileError(f"не удалось прочитать файл: {e}") from e
    file_sha256 = hashlib.sha256(data).hexdigest()

    cert_der = _cert_to_der(data, openssl_bin=openssl_bin)
    if cert_der is not None:
        if kind != KIND_CERT:
            raise ParseFileError(
                "содержимое является сертификатом, а расширение указывает на CRL"
            )
        digest = hashlib.sha256(cert_der).hexdigest()
        return ParsedObject(
            kind=KIND_CERT,
            der=cert_der,
            sha256=digest,
            identity=f"{KIND_CERT}:{digest}",
            meta={"file_sha256": file_sha256},
        )

    crl_der, meta = _parse_crl(data, openssl_bin=openssl_bin)
    if kind != KIND_CRL:
        raise ParseFileError(
            "содержимое является CRL, а расширение указывает на сертификат"
        )
    issuer = (meta.get("issuer") or "").strip()
    if not issuer:
        raise ParseFileError("у CRL не удалось определить издателя")
    number = (meta.get("crl_number") or "").strip()
    this_update = (meta.get("this_update") or "").strip()
    key = number or this_update
    if not key:
        raise ParseFileError("у CRL отсутствуют номер и дата thisUpdate")
    digest = hashlib.sha256(crl_der).hexdigest()
    return ParsedObject(
        kind=KIND_CRL,
        der=crl_der,
        sha256=digest,
        identity=f"{KIND_CRL}:{issuer}|{key}",
        meta={**meta, "file_sha256": file_sha256},
    )
