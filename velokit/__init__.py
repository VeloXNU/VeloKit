"""Core helpers and constants for nt01-kit."""
from __future__ import annotations

import hashlib
import json
import os
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


class KitError(RuntimeError):
    """Structured domain error for nt01 CLI operations."""

    def __init__(self, message: str, *, code: str = "error", details: Any = None):
        super().__init__(message)
        self.message = message
        self.code = code
        self.details = details

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {"ok": False, "code": self.code, "error": self.message}
        if self.details is not None:
            out["details"] = self.details
        return out


def find_kit_root(explicit: str | Path | None = None) -> Path:
    """Resolve the nt01-kit root directory cleanly across worktrees and symlinks."""
    if explicit is not None:
        p = Path(explicit).resolve()
        if not (p / "baselines").is_dir():
            raise KitError(f"Invalid kit root: {p}", code="invalid_root")
        return p
    env_root = os.environ.get("VELOKIT_ROOT") or os.environ.get("NT01_KIT_ROOT")
    if env_root:
        p = Path(env_root).resolve()
        if (p / "baselines").is_dir():
            return p
    # Default: parent of kit/ package
    return Path(__file__).resolve().parent.parent


def now_iso() -> str:
    return datetime.now().astimezone().isoformat(timespec="seconds")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while chunk := f.read(1 << 20):
            h.update(chunk)
    return h.hexdigest()


def atomic_write_bytes(path: Path, data: bytes, *, mode: int | None = None) -> None:
    """Write bytes atomically using temp file + fsync + os.replace."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    tmp = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        if mode is not None:
            os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise


def atomic_write_json(path: Path, obj: Any) -> None:
    atomic_write_bytes(path, (json.dumps(obj, indent=2, ensure_ascii=False) + "\n").encode("utf-8"))


def load_json(path: Path) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise KitError(f"Missing JSON file: {path}", code="not_found") from exc
    except json.JSONDecodeError as exc:
        raise KitError(f"Corrupt JSON file {path}: {exc}", code="corrupt_json") from exc
