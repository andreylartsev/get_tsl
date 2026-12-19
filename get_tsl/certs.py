from __future__ import annotations

import argparse
import base64
import hashlib
import logging
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path

from common.errors import ConfigError
from common.procs import run_cmd
from common.storage import atomic_write_bytes
from get_tsl.tslparse import _normalize_group

LOG = logging.getLogger(__name__)


def b64decode_loose(s: str) -> bytes:
    compact = "".join(s.split())
    pad = (-len(compact)) % 4
    compact += "=" * pad
    try:
        return base64.b64decode(compact, validate=False)
    except ValueError as e:
        raise ConfigError(f"ошибка декодирования Base64: {e}") from e


def parse_cert_der(cert_der: bytes, *, openssl_bin: str) -> dict[str, str]:
    with tempfile.TemporaryDirectory(prefix="cert_") as td:
        p = Path(td) / "cert.der"
        p.write_bytes(cert_der)
        r = run_cmd(
            [openssl_bin, "x509", "-inform", "DER", "-in", str(p), "-noout", "-text"]
        )
        if r.returncode != 0:
            raise ConfigError("сертификат не распознан как X.509 (DER)")
        text = (r.stdout or b"").decode("utf-8", errors="replace")
        r2 = run_cmd(
            [
                openssl_bin,
                "x509",
                "-inform",
                "DER",
                "-in",
                str(p),
                "-noout",
                "-fingerprint",
                "-sha1",
            ]
        )
        fp = ""
        if r2.returncode == 0:
            s = (r2.stdout or b"").decode("utf-8", errors="replace").strip()
            if "=" in s:
                fp = s.split("=", 1)[1].replace(":", "").strip().lower()
        if not fp:
            # nosemgrep: python.lang.security.insecure-hash-algorithms.insecure-hash-algorithm-sha1
            fp = hashlib.sha1(cert_der, usedforsecurity=False).hexdigest()
        ski = extract_ski_from_text(text)
        cdp_urls = extract_cdp_urls_from_text(text)
    return {"fingerprint": fp, "ski": ski, "cdp_urls": "\n".join(cdp_urls)}


def extract_ski_from_text(text: str) -> str:
    lines = text.splitlines()
    for i, line in enumerate(lines):
        if "Subject Key Identifier" in line:
            for j in range(i + 1, min(i + 4, len(lines))):
                cand = lines[j].strip()
                if cand.lower().startswith("keyid:"):
                    cand = cand.split(":", 1)[1].strip()
                hexv = "".join(ch for ch in cand if ch in "0123456789abcdefABCDEF")
                if hexv:
                    return hexv.lower()
    return ""


def extract_cdp_urls_from_text(text: str) -> list[str]:
    urls: list[str] = []
    in_cdp = False
    for line in text.splitlines():
        if "X509v3 CRL Distribution Points" in line:
            in_cdp = True
            continue
        if not in_cdp:
            continue
        if line and not line.startswith((" ", "\t")) and "URI:" not in line:
            in_cdp = False
            continue
        m = line.strip()
        if m.startswith("URI:"):
            url = m[4:].strip()
            if url.lower().startswith(("http://", "https://", "ftp://")):
                urls.append(url)
    seen = set()
    out = []
    for u in urls:
        if u not in seen:
            seen.add(u)
            out.append(u)
    return out


def collect_existing_cert_cdps(
    out_dir: Path, *, openssl_bin: str
) -> list[list[str]]:
    groups: list[list[str]] = []
    if not out_dir.is_dir():
        return groups
    for p in out_dir.glob("*.cer"):
        try:
            r = run_cmd(
                [
                    openssl_bin,
                    "x509",
                    "-inform",
                    "DER",
                    "-in",
                    str(p),
                    "-noout",
                    "-text",
                ]
            )
            if r.returncode != 0:
                continue
            text = (r.stdout or b"").decode("utf-8", errors="replace")
            group = _normalize_group(extract_cdp_urls_from_text(text))
            if group:
                groups.append(group)
        except (OSError, subprocess.SubprocessError) as e:
            LOG.debug("пропуск сертификата %s при поиске CDP: %s", p, e)
            continue
    return groups


def publish_cert(
    der: bytes, meta: dict[str, str], out_dir: Path, *, dry_run: bool
) -> tuple[bool, str, list[str]]:
    ski = meta.get("ski") or ""
    # nosemgrep: python.lang.security.insecure-hash-algorithms.insecure-hash-algorithm-sha1
    fp = meta.get("fingerprint") or hashlib.sha1(der, usedforsecurity=False).hexdigest()
    prefix = ski if ski else "noski"
    name = f"{prefix}_{fp}.cer"
    cdp_urls = [u for u in (meta.get("cdp_urls") or "").splitlines() if u.strip()]

    if not dry_run:
        for pat in (f"*_{fp}.cer", f"{fp}.cer"):
            found = list(out_dir.glob(pat))
            if found:
                return False, found[0].name, cdp_urls
        target = out_dir / name
        atomic_write_bytes(target, der)
    return True, name, cdp_urls


@dataclass
class CertStats:
    new: int = 0
    skipped: int = 0
    errors: int = 0


def publish_certificates(
    certs: list[tuple[str, str]], *, args: argparse.Namespace, out_dir: Path
) -> tuple[CertStats, list[list[str]]]:
    stats = CertStats()
    cdp_groups: list[list[str]] = []
    for thumb, data_b64 in certs:
        try:
            der = b64decode_loose(data_b64)
        except ConfigError as e:
            LOG.warning(
                "не удалось декодировать сертификат %s: %s",
                thumb or "<без отпечатка>",
                e,
            )
            stats.errors += 1
            continue
        try:
            meta = parse_cert_der(der, openssl_bin=args.openssl)
        except (ConfigError, OSError, subprocess.SubprocessError) as e:
            LOG.warning("пропуск сертификата %s: %s", thumb or "<без отпечатка>", e)
            stats.errors += 1
            continue
        if (
            thumb
            and meta.get("fingerprint")
            and thumb.lower() != meta["fingerprint"].lower()
        ):
            LOG.warning(
                "отпечаток сертификата не совпал: перечень=%s вычислено=%s",
                thumb,
                meta["fingerprint"],
            )
        try:
            is_new, _name, cdp_urls = publish_cert(
                der, meta, out_dir, dry_run=args.dry_run
            )
            if args.cert_cdp:
                group = _normalize_group(cdp_urls)
                if group:
                    cdp_groups.append(group)
            if is_new:
                stats.new += 1
            else:
                stats.skipped += 1
        except (ConfigError, OSError) as e:
            LOG.warning(
                "не удалось опубликовать сертификат %s: %s",
                meta.get("fingerprint", ""),
                e,
            )
            stats.errors += 1
    return stats, cdp_groups
