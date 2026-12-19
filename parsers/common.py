"""Shared helpers for native source readers."""

from __future__ import annotations

import errno
from collections.abc import Callable
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from core.models import FileCopyInfo, OSType, ReadResult, ScanResult, SourceDescriptor
from core.security import get_permission_hint, probe_path_access


def make_columns(rows: list[dict[str, Any]]) -> list[str]:
    """Preserve insertion order of all unique keys across ``rows``."""
    cols: list[str] = []
    seen: set[str] = set()
    for row in rows:
        for key in row.keys():
            if key not in seen:
                seen.add(key)
                cols.append(key)
    return cols


def build_ok_result(
    descriptor: SourceDescriptor,
    source_path: str | Path | None,
    rows: list[dict[str, Any]],
    warnings: list[str] | None = None,
    copy_info: FileCopyInfo | None = None,
) -> ReadResult:
    """Construct a ``ReadResult`` for a successful or empty native read."""
    all_warnings = list(warnings or [])
    if copy_info is not None and copy_info.copied_for_lock_bypass:
        all_warnings.append(
            f"檔案使用中或處於唯讀目錄，已安全複製暫存副本後以 ?mode=ro 唯讀讀取（原始檔未更動）。"
        )
    return ReadResult(
        source_id=descriptor.source_id,
        source_name=descriptor.name,
        os_type=descriptor.os_type,
        source_path=str(source_path) if source_path else None,
        status="ok" if rows else "empty",
        rows=rows,
        columns=make_columns(rows),
        row_count=len(rows),
        warnings=all_warnings,
        copy_info=copy_info,
        parsed_at_utc=datetime.now(timezone.utc),
    )


def build_error_result(
    descriptor: SourceDescriptor,
    source_path: str | Path | None,
    exc: BaseException | str,
    status_override: str | None = None,
    warnings: list[str] | None = None,
) -> ReadResult:
    """Gracefully convert an exception or message into a structured ``ReadResult``."""
    if isinstance(exc, PermissionError):
        status = "permission_denied"
        message = str(exc) or get_permission_hint(descriptor.os_type)
    elif isinstance(exc, FileNotFoundError):
        status = "not_found"
        message = str(exc) or "找不到原生檔案"
    elif isinstance(exc, OSError) and exc.errno in (errno.EACCES, errno.EPERM):
        status = "permission_denied"
        message = f"權限不足 ({exc})。{get_permission_hint(descriptor.os_type)}"
    elif isinstance(exc, ImportError):
        status = "missing_dependency"
        message = f"缺少選用解析套件：{exc}"
    else:
        status = status_override or "error"
        message = str(exc)

    return ReadResult(
        source_id=descriptor.source_id,
        source_name=descriptor.name,
        os_type=descriptor.os_type,
        source_path=str(source_path) if source_path else None,
        status=status,  # type: ignore[arg-type]
        rows=[],
        columns=[],
        row_count=0,
        warnings=list(warnings or []),
        error=message,
        parsed_at_utc=datetime.now(timezone.utc),
    )


def scan_candidate_paths(
    descriptor: SourceDescriptor,
    candidate_paths: list[Path],
    extra_glob_fn: Callable[[], list[Path]] | None = None,
) -> ScanResult:
    """Probe a list of candidate native paths and return a summarized ``ScanResult``."""
    found: list[str] = []
    readable_paths: list[str] = []
    denied_errors: list[str] = []
    other_errors: list[str] = []

    expanded: list[Path] = list(candidate_paths)
    if extra_glob_fn is not None:
        try:
            expanded.extend(extra_glob_fn())
        except PermissionError as exc:
            denied_errors.append(str(exc))
        except OSError as exc:
            if exc.errno in (errno.EACCES, errno.EPERM):
                denied_errors.append(str(exc))
            else:
                other_errors.append(str(exc))

    seen: set[str] = set()
    for p in expanded:
        key = str(p)
        if key in seen:
            continue
        seen.add(key)
        access, err = probe_path_access(p)
        if access == "readable":
            found.append(key)
            readable_paths.append(key)
        elif access == "permission_denied":
            found.append(key)
            denied_errors.append(f"{p}: {err or 'Permission denied'}")
        elif access == "error":
            other_errors.append(f"{p}: {err or 'OS error'}")

    hint = ""
    if descriptor.requires_full_disk_access:
        hint = get_permission_hint("macos")
    elif descriptor.requires_admin:
        hint = get_permission_hint("windows")

    if readable_paths:
        return ScanResult(
            source_id=descriptor.source_id,
            source_name=descriptor.name,
            os_type=descriptor.os_type,
            found_paths=readable_paths,
            readable=True,
            status="available",
            permission_note=hint if denied_errors else "",
            error="; ".join(denied_errors) if denied_errors else None,
        )

    if denied_errors:
        return ScanResult(
            source_id=descriptor.source_id,
            source_name=descriptor.name,
            os_type=descriptor.os_type,
            found_paths=found,
            readable=False,
            status="permission_denied",
            permission_note=hint or get_permission_hint(descriptor.os_type),
            error="; ".join(denied_errors),
        )

    if other_errors:
        return ScanResult(
            source_id=descriptor.source_id,
            source_name=descriptor.name,
            os_type=descriptor.os_type,
            found_paths=found,
            readable=False,
            status="error",
            permission_note=hint,
            error="; ".join(other_errors),
        )

    return ScanResult(
        source_id=descriptor.source_id,
        source_name=descriptor.name,
        os_type=descriptor.os_type,
        found_paths=[],
        readable=False,
        status="not_found",
        permission_note=hint,
        error=None,
    )


def format_utc_iso(dt: datetime | None) -> str | None:
    """Format a datetime as UTC ISO string, or return None."""
    if dt is None:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).isoformat()


def format_human_size(size_bytes: int | float | str | None) -> str:
    """Format a byte count into a human-readable string (B/KB/MB/GB/TB)."""
    if size_bytes is None or size_bytes == "":
        return ""
    try:
        size = float(size_bytes)
    except (TypeError, ValueError):
        return ""
    if size < 0:
        return ""
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if size < 1024 or unit == "TB":
            return f"{int(size)} B" if unit == "B" else f"{size:.2f} {unit}"
        size /= 1024
    return ""


def extract_domain(url_or_text: str | None) -> str:
    """Extract lowercase hostname/netloc from a URL (or pipe-separated URLs)."""
    if not url_or_text:
        return ""
    first = str(url_or_text).split(" | ")[0].strip()
    if not first:
        return ""
    try:
        parsed = urlparse(first)
        if parsed.netloc:
            return parsed.netloc.lower()
        if parsed.scheme == "file":
            return "local file"
    except ValueError:
        return ""
    return ""


def short_bundle_name(bundle_id: str | None) -> str:
    """Turn a reverse-DNS bundle ID (e.g. ``com.apple.Safari``) into a readable label."""
    if not bundle_id:
        return ""
    text = str(bundle_id).strip()
    if "." not in text or "/" in text or "\\" in text:
        return text
    parts = [p for p in text.split(".") if p]
    if len(parts) >= 2:
        return parts[-1]
    return text
