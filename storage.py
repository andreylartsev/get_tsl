from __future__ import annotations

import contextlib
import datetime as dt
import fcntl
import hashlib
import os
import tempfile
from pathlib import Path

from errors import ConfigError


def ensure_dirs(out_dir: Path, cache_dir: Path, dry_run: bool) -> None:
    if dry_run:
        return
    out_dir.mkdir(parents=True, exist_ok=True)
    cache_dir.mkdir(parents=True, exist_ok=True)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def atomic_write_bytes(target: Path, data: bytes) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".tmp.", dir=str(target.parent))
    tmp = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, target)
    finally:
        if tmp.exists():
            with contextlib.suppress(OSError):
                tmp.unlink()


class FileLock:
    def __init__(self, path: Path):
        self.path = path
        self.fd: int | None = None

    def acquire(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.fd = os.open(str(self.path), os.O_RDWR | os.O_CREAT, 0o644)
        try:
            fcntl.flock(self.fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as e:
            os.close(self.fd)
            self.fd = None
            raise ConfigError(f"не удалось получить блокировку {self.path}: {e}") from e
        os.ftruncate(self.fd, 0)
        os.write(self.fd, str(os.getpid()).encode("utf-8"))

    def release(self) -> None:
        if self.fd is not None:
            try:
                fcntl.flock(self.fd, fcntl.LOCK_UN)
            finally:
                os.close(self.fd)
                self.fd = None


class Cache:
    def __init__(self, path: Path):
        self.path = path
        self.rows: dict[str, dict[str, str]] = {}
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
            url = parts[0]
            row = {
                "url": url,
                "etag": parts[1] if len(parts) > 1 else "",
                "last_modified": parts[2] if len(parts) > 2 else "",
                "sha256": parts[3] if len(parts) > 3 else "",
                "local_file": parts[4] if len(parts) > 4 else "",
                "checked_at": parts[5] if len(parts) > 5 else "",
            }
            self.rows[url] = row

    def get(self, url: str) -> dict[str, str]:
        return dict(self.rows.get(url, {}))

    def set(
        self,
        url: str,
        *,
        etag: str = "",
        last_modified: str = "",
        sha256: str = "",
        local_file: str = "",
    ) -> None:
        self.rows[url] = {
            "url": url,
            "etag": etag,
            "last_modified": last_modified,
            "sha256": sha256,
            "local_file": local_file,
            "checked_at": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        }

    def save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(prefix=".tmp.", dir=str(self.path.parent))
        tmp = Path(tmp_name)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                for url in sorted(self.rows):
                    r = self.rows[url]
                    f.write(
                        "\t".join(
                            [
                                r.get("url", ""),
                                r.get("etag", ""),
                                r.get("last_modified", ""),
                                r.get("sha256", ""),
                                r.get("local_file", ""),
                                r.get("checked_at", ""),
                            ]
                        )
                        + "\n"
                    )
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, self.path)
        finally:
            if tmp.exists():
                with contextlib.suppress(OSError):
                    tmp.unlink()


def load_dead_list(path: Path) -> dict[str, str]:
    dead: dict[str, str] = {}
    if not path.is_file():
        return dead
    for raw_line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        item = raw_line.strip()
        if not item or item.startswith("#"):
            continue
        parts = item.split("\t")
        url = parts[0].strip()
        code = parts[1].strip() if len(parts) > 1 else ""
        if url:
            dead[url] = code
    return dead


def append_dead(path: Path, url: str, code: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as f:
        f.write(f"{url}\t{code}\n")
