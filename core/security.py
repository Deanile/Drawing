"""Security controls: chain-of-custody hashing, read-only SQLite, and PII masking."""

from __future__ import annotations

import hashlib
import re
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

# Seconds between Unix epoch (1970-01-01) and macOS CoreData epoch (2001-01-01)
COREDATA_EPOCH_OFFSET: int = 978307200

# Protected live system paths that must never be accessed directly for offline analysis.
_FORBIDDEN_PATH_PREFIXES: tuple[str, ...] = (
    "/private/var/db/CoreDuet",
    "/var/db/CoreDuet",
    "/private/var/db/dslocal",
    "/etc/shadow",
    "/etc/sudoers",
)

_FORBIDDEN_WINDOWS_FRAGMENTS: tuple[str, ...] = (
    "windows\\system32\\config",
    "appdata\\local\\connecteddevicesplatform",
)

_MACOS_USER_PATTERN = re.compile(r"(/Users/)([^/\s\"'`;,\)]+)")
_LINUX_HOME_PATTERN = re.compile(r"(/home/)([^/\s\"'`;,\)]+)")
_WINDOWS_USER_PATTERN = re.compile(
    r'([A-Za-z]:\\Users\\)([^\\/:*?"<>|\s\'"`;,\)]+)', re.IGNORECASE
)
_SENSITIVE_QUERY_PARAM_PATTERN = re.compile(
    r"([?&](?:token|key|api_key|apikey|secret|password|passwd|auth|session|access_token|sig|signature)=)([^&\s\"'#]+)",
    re.IGNORECASE,
)


def coredata_to_utc(coredata_timestamp: float | int) -> datetime:
    """Convert macOS CoreData / Mac Absolute Time to a timezone-aware UTC datetime."""
    unix_ts = float(coredata_timestamp) + COREDATA_EPOCH_OFFSET
    return datetime.fromtimestamp(unix_ts, tz=timezone.utc)


def _is_forbidden_live_path(resolved_path: Path) -> bool:
    """Return True if path points to a protected live system artifact location."""
    posix_str = resolved_path.as_posix()
    for prefix in _FORBIDDEN_PATH_PREFIXES:
        if posix_str == prefix or posix_str.startswith(prefix + "/"):
            return True

    lowered = str(resolved_path).lower()
    for fragment in _FORBIDDEN_WINDOWS_FRAGMENTS:
        if fragment in lowered:
            return True

    return False


def validate_evidence_path(file_path: str | Path) -> Path:
    """Validate that an evidence path exists, is a regular file, and is not a live system path.

    Args:
        file_path: Candidate path to an offline forensic artifact copy.

    Returns:
        Resolved ``pathlib.Path`` object.

    Raises:
        PermissionError: If the path targets a protected live OS artifact path.
        FileNotFoundError: If the path does not exist.
        ValueError: If the path is not a regular file.
    """
    raw_path = Path(file_path)
    resolved = raw_path.resolve()

    if _is_forbidden_live_path(raw_path) or _is_forbidden_live_path(resolved):
        raise PermissionError(
            "Direct access to protected live system paths is forbidden. "
            "Provide an offline forensic copy instead."
        )

    if not resolved.exists():
        raise FileNotFoundError(f"Evidence file not found: {resolved}")

    if not resolved.is_file():
        raise ValueError(f"Evidence path is not a regular file: {resolved}")

    return resolved


def compute_file_hashes(file_path: str | Path) -> dict[str, Any]:
    """Compute SHA-256, MD5, and byte size for chain-of-custody verification."""
    resolved = validate_evidence_path(file_path)
    sha256_hasher = hashlib.sha256()
    md5_hasher = hashlib.md5()
    total_bytes = 0

    with resolved.open("rb") as handle:
        while chunk := handle.read(65536):
            sha256_hasher.update(chunk)
            md5_hasher.update(chunk)
            total_bytes += len(chunk)

    return {
        "file_path": str(resolved),
        "file_name": resolved.name,
        "file_size_bytes": total_bytes,
        "sha256": sha256_hasher.hexdigest(),
        "md5": md5_hasher.hexdigest(),
    }


def open_sqlite_readonly(file_path: str | Path) -> sqlite3.Connection:
    """Open a SQLite evidence database strictly in URI read-only mode (``?mode=ro``).

    Args:
        file_path: Path to the SQLite evidence copy.

    Returns:
        Read-only ``sqlite3.Connection`` configured with ``sqlite3.Row``.
    """
    resolved = validate_evidence_path(file_path)
    ro_uri = f"{resolved.as_uri()}?mode=ro"
    conn = sqlite3.connect(ro_uri, uri=True, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA query_only = ON;")
    return conn


def mask_pii_text(text: str, mask_query_params: bool = True) -> str:
    """Mask local OS usernames in file paths and optional sensitive URL query parameters."""
    if not text:
        return text

    masked = _MACOS_USER_PATTERN.sub(r"\1[REDACTED]", text)
    masked = _LINUX_HOME_PATTERN.sub(r"\1[REDACTED]", masked)
    masked = _WINDOWS_USER_PATTERN.sub(r"\1[REDACTED]", masked)

    if mask_query_params:
        masked = _SENSITIVE_QUERY_PARAM_PATTERN.sub(r"\1[REDACTED]", masked)

    return masked


def mask_pii_data(data: Any, mask_query_params: bool = True) -> Any:
    """Recursively mask PII across strings, lists, tuples, and dictionaries."""
    if isinstance(data, str):
        return mask_pii_text(data, mask_query_params=mask_query_params)
    if isinstance(data, list):
        return [mask_pii_data(item, mask_query_params=mask_query_params) for item in data]
    if isinstance(data, tuple):
        return tuple(
            mask_pii_data(item, mask_query_params=mask_query_params) for item in data
        )
    if isinstance(data, dict):
        return {
            key: mask_pii_data(val, mask_query_params=mask_query_params)
            for key, val in data.items()
        }
    return data
