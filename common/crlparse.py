from __future__ import annotations

import datetime as dt
import re
import tempfile
from pathlib import Path

from common.errors import ConfigError
from common.procs import run_cmd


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
