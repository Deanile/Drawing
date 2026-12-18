"""Security controls: read-only SQLite, safe temp-copy bypass, optional hashing & PII masking."""

from __future__ import annotations

import errno
import hashlib
import os
import platform
import re
import shutil
import sqlite3
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from core.models import FileCopyInfo

# Seconds between Unix epoch (1970-01-01) and macOS CoreData / Cocoa epoch (2001-01-01)
COREDATA_EPOCH_OFFSET: int = 978307200

# Seconds between Windows FILETIME epoch (1601-01-01) and Unix epoch (1970-01-01)
FILETIME_EPOCH_DIFF_100NS: int = 116444736000000000

# PII masking is DISABLED by default per SPEC.md / AGENTS.md (show full native values).
DEFAULT_PII_MASKING_ENABLED: bool = False

_SQLITE_LOCK_HINTS: tuple[str, ...] = (
    "locked",
    "busy",
    "unable to open database file",
    "readonly database",
    "attempt to write a readonly",
    "disk i/o error",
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
    """Convert macOS CoreData / Mac Absolute Time to a timezone-aware UTC datetime.

    Adds ``978307200`` seconds (2001-01-01 to 1970-01-01 offset).
    """
    unix_ts = float(coredata_timestamp) + COREDATA_EPOCH_OFFSET
    return datetime.fromtimestamp(unix_ts, tz=timezone.utc)


def filetime_to_utc(filetime: int) -> datetime | None:
    """Convert a 64-bit Windows FILETIME (100ns ticks since 1601-01-01) to UTC datetime."""
    if not filetime or filetime <= FILETIME_EPOCH_DIFF_100NS:
        return None
    try:
        unix_ts = (float(filetime) - FILETIME_EPOCH_DIFF_100NS) / 10_000_000.0
        return datetime.fromtimestamp(unix_ts, tz=timezone.utc)
    except (OverflowError, OSError, ValueError):
        return None


def get_current_os_type() -> str:
    """Return normalized OS key ('macos', 'windows', or 'linux') from ``platform.system()``."""
    sys_name = platform.system().lower()
    if sys_name == "darwin":
        return "macos"
    if sys_name == "windows":
        return "windows"
    return "linux"


def get_permission_hint(os_type: str | None = None) -> str:
    """Return a concise user-facing permission hint for the specified or current OS."""
    target = (os_type or get_current_os_type()).lower()
    if target == "macos":
        return (
            "macOS 通常需要授權終端機 / 應用程式「完全磁碟取用權 (Full Disk Access)」"
            "才能唯讀讀取 ~/Library/* 與 /private/var/db/* 等原生紀錄。"
        )
    if target == "windows":
        return (
            "Windows 部分系統紀錄（例如 SRUDB.dat、Prefetch、*.evtx、$Recycle.Bin）"
            "可能需要以「系統管理員身分 (Administrator)」執行。"
        )
    return "Linux 部分系統日誌（例如 /var/log/auth.log、/var/log/secure）可能需要讀取權限或 sudo 群組。"


def validate_evidence_path(file_path: str | Path) -> Path:
    """Validate that a local path (including OS native system paths) exists and is a regular file.

    Live OS native paths are ALLOWED for read-only inspection. Distinguishes
    ``PermissionError`` from ``FileNotFoundError`` explicitly (unlike ``Path.exists()``
    which suppresses ``EPERM``/``EACCES``).

    Args:
        file_path: Path to an OS native artifact or user-selected file.

    Returns:
        Resolved ``pathlib.Path`` object.

    Raises:
        PermissionError: If OS permissions deny access to the path.
        FileNotFoundError: If the path does not exist.
        ValueError: If the path is not a regular file.
    """
    raw_path = Path(file_path).expanduser()
    try:
        st = raw_path.stat()
    except PermissionError as exc:
        raise PermissionError(
            f"無權限存取路徑：{raw_path} ({exc})。{get_permission_hint()}"
        ) from exc
    except FileNotFoundError as exc:
        raise FileNotFoundError(f"找不到檔案：{raw_path}") from exc
    except OSError as exc:
        if exc.errno in (errno.EACCES, errno.EPERM):
            raise PermissionError(
                f"無權限存取路徑：{raw_path} ({exc})。{get_permission_hint()}"
            ) from exc
        raise FileNotFoundError(f"無法存取路徑：{raw_path} ({exc})") from exc

    import stat as stat_mod

    if not stat_mod.S_ISREG(st.st_mode):
        raise ValueError(f"路徑並非一般檔案：{raw_path}")

    try:
        return raw_path.resolve()
    except OSError:
        return raw_path


def probe_path_access(path: str | Path) -> tuple[str, str | None]:
    """Check whether a file or directory exists and is readable without raising.

    Returns:
        Tuple of ``(status, error_message)`` where status is one of:
        ``"readable"``, ``"permission_denied"``, ``"not_found"``, ``"error"``.
    """
    target = Path(path).expanduser()
    try:
        st = target.stat()
    except PermissionError as exc:
        return "permission_denied", str(exc)
    except FileNotFoundError:
        return "not_found", None
    except OSError as exc:
        if exc.errno in (errno.EACCES, errno.EPERM):
            return "permission_denied", str(exc)
        return "error", str(exc)

    import stat as stat_mod

    try:
        if stat_mod.S_ISDIR(st.st_mode):
            with os.scandir(target):
                pass
            return "readable", None
        with target.open("rb") as handle:
            handle.read(1)
        return "readable", None
    except PermissionError as exc:
        return "permission_denied", str(exc)
    except OSError as exc:
        if exc.errno in (errno.EACCES, errno.EPERM):
            return "permission_denied", str(exc)
        return "error", str(exc)


def compute_file_hashes(file_path: str | Path) -> dict[str, Any]:
    """Optionally compute SHA-256, MD5, and byte size for a readable file.

    Hashing is strictly optional and is NOT a prerequisite for viewing artifacts.
    """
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


def copy_to_temp_readonly(
    file_path: str | Path,
    include_sqlite_sidecars: bool = True,
) -> FileCopyInfo:
    """Safely copy a source file (and optional SQLite ``-wal``/``-shm`` sidecars) to a temp dir.

    The original file is NEVER modified. The caller should remove the temporary
    directory via :func:`cleanup_temp_copy` when done.

    Args:
        file_path: Original artifact path.
        include_sqlite_sidecars: If True, also copy readable ``-wal`` and ``-shm`` files.

    Returns:
        :class:`FileCopyInfo` describing the original and temporary copy paths.
    """
    resolved = validate_evidence_path(file_path)
    temp_dir = Path(tempfile.mkdtemp(prefix="forensicmind_ro_"))
    dest = temp_dir / resolved.name
    copied_sidecars: list[str] = []

    try:
        shutil.copy2(resolved, dest)
        try:
            dest.chmod(0o444)
        except OSError:
            pass

        if include_sqlite_sidecars:
            for suffix in ("-wal", "-shm"):
                sidecar = resolved.with_name(resolved.name + suffix)
                try:
                    if sidecar.is_file():
                        sidecar_dest = temp_dir / sidecar.name
                        shutil.copy2(sidecar, sidecar_dest)
                        copied_sidecars.append(sidecar.name)
                except OSError:
                    # Sidecar may be absent or unreadable; continue with main DB copy.
                    pass
    except Exception:
        shutil.rmtree(temp_dir, ignore_errors=True)
        raise

    return FileCopyInfo(
        original_path=str(resolved),
        temp_copy_path=str(dest),
        temp_dir=str(temp_dir),
        copied_for_lock_bypass=True,
        copied_sidecars=copied_sidecars,
    )


def cleanup_temp_copy(copy_info: FileCopyInfo | None) -> None:
    """Safely remove the temporary directory created by :func:`copy_to_temp_readonly`."""
    if copy_info is None or not copy_info.temp_dir:
        return
    temp_dir = Path(copy_info.temp_dir)
    if not temp_dir.exists():
        return
    # Ensure read-only temp files can be unlinked on all platforms.
    for item in temp_dir.glob("*"):
        try:
            item.chmod(0o644)
        except OSError:
            pass
    shutil.rmtree(temp_dir, ignore_errors=True)


def _is_sqlite_lock_error(exc: BaseException) -> bool:
    msg = str(exc).lower()
    return any(hint in msg for hint in _SQLITE_LOCK_HINTS)


def open_sqlite_readonly(file_path: str | Path) -> sqlite3.Connection:
    """Open a SQLite file strictly in URI read-only mode (``?mode=ro``).

    Args:
        file_path: Path to the SQLite database file.

    Returns:
        Read-only ``sqlite3.Connection`` configured with ``sqlite3.Row``.
    """
    resolved = validate_evidence_path(file_path)
    ro_uri = f"{resolved.resolve().as_uri()}?mode=ro"
    conn = sqlite3.connect(ro_uri, uri=True, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA query_only = ON;")
    return conn


@contextmanager
def open_sqlite_readonly_safe(
    file_path: str | Path,
    force_temp_copy: bool = False,
) -> Iterator[tuple[sqlite3.Connection, FileCopyInfo | None]]:
    """Open a SQLite file strictly read-only, falling back to a temp copy if locked.

    If direct ``?mode=ro`` fails because the database is locked, in WAL mode inside a
    read-only directory, or otherwise busy, this helper copies the database (and any
    readable ``-wal``/``-shm`` sidecars) into a temporary directory, opens the copy
    with ``?mode=ro``, and deletes the temporary directory on exit.

    Yields:
        Tuple of ``(conn, copy_info)`` where ``copy_info`` is ``None`` when opened directly.
    """
    copy_info: FileCopyInfo | None = None
    conn: sqlite3.Connection | None = None

    try:
        if not force_temp_copy:
            try:
                conn = open_sqlite_readonly(file_path)
                # Probe schema to trigger WAL/lock errors early.
                conn.execute("SELECT name FROM sqlite_master LIMIT 1").fetchall()
            except sqlite3.OperationalError as exc:
                if conn is not None:
                    conn.close()
                    conn = None
                if not _is_sqlite_lock_error(exc):
                    raise
                copy_info = copy_to_temp_readonly(file_path, include_sqlite_sidecars=True)
                conn = _open_temp_sqlite_readonly(copy_info.temp_copy_path)
        else:
            copy_info = copy_to_temp_readonly(file_path, include_sqlite_sidecars=True)
            conn = _open_temp_sqlite_readonly(copy_info.temp_copy_path)

        yield conn, copy_info
    finally:
        if conn is not None:
            try:
                conn.close()
            except sqlite3.Error:
                pass
        cleanup_temp_copy(copy_info)


def _open_temp_sqlite_readonly(temp_path: str | Path) -> sqlite3.Connection:
    """Open a temporary SQLite copy strictly with ``?mode=ro`` (immutable if needed)."""
    resolved = Path(temp_path).resolve()
    ro_uri = f"{resolved.as_uri()}?mode=ro"
    try:
        conn = sqlite3.connect(ro_uri, uri=True, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA query_only = ON;")
        conn.execute("SELECT name FROM sqlite_master LIMIT 1").fetchall()
        return conn
    except sqlite3.OperationalError:
        # Temp file may be chmod 0444 with a WAL sidecar; open with immutable=1 read-only.
        imm_uri = f"{resolved.as_uri()}?mode=ro&immutable=1"
        conn = sqlite3.connect(imm_uri, uri=True, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA query_only = ON;")
        return conn


@contextmanager
def open_file_readonly_safe(
    file_path: str | Path,
    force_temp_copy: bool = False,
) -> Iterator[tuple[Path, FileCopyInfo | None]]:
    """Provide a readable ``Path`` to a non-SQLite artifact, copying to temp if locked.

    Yields:
        Tuple of ``(readable_path, copy_info)`` where ``copy_info`` is ``None`` if opened directly.
    """
    resolved = validate_evidence_path(file_path)
    copy_info: FileCopyInfo | None = None

    try:
        if force_temp_copy:
            copy_info = copy_to_temp_readonly(resolved, include_sqlite_sidecars=False)
            yield Path(copy_info.temp_copy_path), copy_info
            return

        try:
            with resolved.open("rb") as handle:
                handle.read(1)
            yield resolved, None
        except OSError as exc:
            if exc.errno in (errno.EACCES, errno.EPERM):
                # Attempt lock-bypass copy only if Windows sharing violation; otherwise re-raise.
                if getattr(exc, "winerror", None) == 32 or exc.errno == errno.EBUSY:
                    copy_info = copy_to_temp_readonly(resolved, include_sqlite_sidecars=False)
                    yield Path(copy_info.temp_copy_path), copy_info
                    return
                raise PermissionError(
                    f"無權限讀取檔案：{resolved} ({exc})。{get_permission_hint()}"
                ) from exc
            copy_info = copy_to_temp_readonly(resolved, include_sqlite_sidecars=False)
            yield Path(copy_info.temp_copy_path), copy_info
    finally:
        cleanup_temp_copy(copy_info)


def mask_pii_text(text: str, mask_query_params: bool = True) -> str:
    """Mask local OS usernames in file paths and optional sensitive URL query parameters.

    NOTE: This helper always masks when invoked directly. Callers must gate usage behind
    ``enabled`` (defaulting to :data:`DEFAULT_PII_MASKING_ENABLED` = ``False``).
    """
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


def apply_pii_mask(
    data: Any,
    enabled: bool = DEFAULT_PII_MASKING_ENABLED,
    mask_query_params: bool = True,
) -> Any:
    """Conditionally apply PII masking; disabled by default (``enabled=False``)."""
    if not enabled:
        return data
    return mask_pii_data(data, mask_query_params=mask_query_params)
