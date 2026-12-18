"""macOS SharedFileList (.sfl2/.sfl3) and com.apple.recentitems.plist native reader."""

from __future__ import annotations

import plistlib
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from core.models import ReadResult, ScanResult, SourceDescriptor
from core.security import open_file_readonly_safe
from parsers.common import (
    build_error_result,
    build_ok_result,
    format_utc_iso,
    scan_candidate_paths,
)

_PRINTABLE_PATH_RE = re.compile(
    rb"(?:file://[^\x00-\x1f\"'<>]{3,300}|/(?:Users|Applications|System|Library|Volumes|tmp|var|private)/[^\x00-\x1f\"'<>]{2,260})"
)


def get_source_descriptor() -> SourceDescriptor:
    """Return descriptor metadata for macOS SharedFileList / recentitems."""
    home = Path.home()
    return SourceDescriptor(
        os_type="macos",
        source_id="macos_shared_file_list",
        name="SharedFileList / Recent Items (.sfl2/.sfl3/.plist)",
        description="最近開啟的應用程式、文件、資料夾與伺服器項目。",
        default_paths=[
            str(home / "Library" / "Application Support" / "com.apple.sharedfilelist"),
            str(home / "Library" / "Preferences" / "com.apple.recentitems.plist"),
        ],
        supported_formats=[".sfl2", ".sfl3", ".sfl", ".plist"],
        requires_full_disk_access=True,
    )


def _discover_sfl_files(base_paths: list[Path]) -> list[Path]:
    discovered: list[Path] = []
    for bp in base_paths:
        if bp.is_dir():
            for ext in ("*.sfl3", "*.sfl2", "*.sfl", "*.plist"):
                discovered.extend(sorted(bp.rglob(ext)))
        elif bp.is_file():
            discovered.append(bp)
    return discovered


def scan_default_paths() -> ScanResult:
    """Scan default macOS SharedFileList and recentitems paths."""
    desc = get_source_descriptor()
    base_paths = [Path(p) for p in desc.default_paths]
    return scan_candidate_paths(
        desc,
        base_paths,
        extra_glob_fn=lambda: _discover_sfl_files(base_paths),
    )


def _resolve_nskeyed(obj: Any, objects: list[Any], depth: int = 0) -> Any:
    """Resolve ``plistlib.UID`` references inside an NSKeyedArchiver ``$objects`` list."""
    if depth > 16:
        return None
    if isinstance(obj, plistlib.UID):
        idx = obj.data
        if 0 <= idx < len(objects):
            return _resolve_nskeyed(objects[idx], objects, depth + 1)
        return None
    if isinstance(obj, dict):
        if "$class" in obj and "NS.keys" in obj and "NS.objects" in obj:
            keys = _resolve_nskeyed(obj["NS.keys"], objects, depth + 1) or []
            vals = _resolve_nskeyed(obj["NS.objects"], objects, depth + 1) or []
            if isinstance(keys, list) and isinstance(vals, list):
                return {str(k): v for k, v in zip(keys, vals)}
        if "$class" in obj and "NS.objects" in obj:
            return _resolve_nskeyed(obj["NS.objects"], objects, depth + 1)
        if "NS.string" in obj:
            return obj["NS.string"]
        if "NS.relative" in obj:
            return _resolve_nskeyed(obj["NS.relative"], objects, depth + 1)
        return {k: _resolve_nskeyed(v, objects, depth + 1) for k, v in obj.items() if k != "$class"}
    if isinstance(obj, list):
        return [_resolve_nskeyed(item, objects, depth + 1) for item in obj]
    return obj


def _extract_strings_from_bookmark(bookmark_bytes: bytes) -> list[str]:
    """Best-effort extraction of readable paths/URLs from macOS Bookmark binary data."""
    if not bookmark_bytes:
        return []
    matches = _PRINTABLE_PATH_RE.findall(bookmark_bytes)
    results: list[str] = []
    seen: set[str] = set()
    for m in matches:
        try:
            text = m.decode("utf-8", errors="ignore").strip()
        except Exception:
            continue
        if len(text) >= 4 and text not in seen:
            seen.add(text)
            results.append(text)
    return results


def _extract_items_from_plist(file_path: Path, data: Any, file_mtime_iso: str | None) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    if not isinstance(data, dict):
        return rows

    # Handle NSKeyedArchiver (.sfl2 / .sfl3)
    if "$objects" in data and isinstance(data["$objects"], list):
        objects = data["$objects"]
        top = data.get("$top", {})
        root = top.get("root") if isinstance(top, dict) else None
        resolved = _resolve_nskeyed(root, objects) if root is not None else None
        items: list[Any] = []
        if isinstance(resolved, dict) and isinstance(resolved.get("items"), list):
            items = resolved["items"]
        elif isinstance(resolved, list):
            items = resolved

        for idx, item in enumerate(items, start=1):
            if not isinstance(item, dict):
                continue
            name = item.get("Name") or item.get("name") or ""
            uuid_val = item.get("uuid") or item.get("UUID") or ""
            bookmark = item.get("Bookmark") or item.get("bookmark")
            extracted_paths: list[str] = []
            if isinstance(bookmark, (bytes, bytearray)):
                extracted_paths = _extract_strings_from_bookmark(bytes(bookmark))
            elif isinstance(bookmark, str):
                extracted_paths = [bookmark]

            if not name and extracted_paths:
                name = Path(extracted_paths[0].replace("file://", "")).name

            rows.append(
                {
                    "清單檔案": file_path.name,
                    "序號": idx,
                    "項目名稱": str(name),
                    "推測路徑或URL": " | ".join(extracted_paths[:3]),
                    "UUID": str(uuid_val),
                    "清單修改時間_UTC": file_mtime_iso,
                    "來源檔案路徑": str(file_path),
                }
            )
        return rows

    # Handle classic com.apple.recentitems.plist
    for section_key in ("RecentApplications", "RecentDocuments", "RecentServers", "Hosts"):
        section = data.get(section_key)
        custom_items = section.get("CustomListItems", []) if isinstance(section, dict) else []
        if not isinstance(custom_items, list):
            continue
        for idx, item in enumerate(custom_items, start=1):
            if not isinstance(item, dict):
                continue
            name = item.get("Name", "")
            bookmark = item.get("Bookmark")
            paths = _extract_strings_from_bookmark(bytes(bookmark)) if isinstance(bookmark, (bytes, bytearray)) else []
            rows.append(
                {
                    "清單檔案": f"{file_path.name} ({section_key})",
                    "序號": idx,
                    "項目名稱": str(name),
                    "推測路徑或URL": " | ".join(paths[:3]),
                    "UUID": str(item.get("UUID", "")),
                    "清單修改時間_UTC": file_mtime_iso,
                    "來源檔案路徑": str(file_path),
                }
            )

    return rows


def read_shared_file_list(path: str | Path | None = None, max_files: int = 120) -> ReadResult:
    """Read macOS SharedFileList (``.sfl2``/``.sfl3``) and ``recentitems.plist`` into native rows."""
    desc = get_source_descriptor()
    warnings: list[str] = []
    rows: list[dict[str, Any]] = []
    target_desc = str(path) if path is not None else ", ".join(desc.default_paths)

    try:
        if path is not None:
            base = Path(path).expanduser()
            files = _discover_sfl_files([base]) if base.is_dir() else [base]
        else:
            files = _discover_sfl_files([Path(p) for p in desc.default_paths])

        if not files:
            return build_error_result(
                desc,
                target_desc,
                FileNotFoundError("找不到任何 .sfl2 / .sfl3 / recentitems.plist 檔案"),
            )

        any_readable = False
        first_permission_err: PermissionError | None = None

        for file_path in files[:max_files]:
            try:
                with open_file_readonly_safe(file_path) as (readable_path, _copy_info):
                    raw_bytes = readable_path.read_bytes()
                    any_readable = True
                    st_mtime = datetime.fromtimestamp(file_path.stat().st_mtime, tz=timezone.utc)
                    mtime_iso = format_utc_iso(st_mtime)
                    plist_obj = plistlib.loads(raw_bytes)
                    extracted = _extract_items_from_plist(file_path, plist_obj, mtime_iso)
                    if extracted:
                        rows.extend(extracted)
                    else:
                        warnings.append(f"{file_path.name}: 已讀取但無可展開項目（可能為空清單或新格式）。")
            except PermissionError as exc:
                if first_permission_err is None:
                    first_permission_err = exc
                warnings.append(f"{file_path.name}: 權限不足，已略過。")
            except Exception as exc:  # noqa: BLE001
                warnings.append(f"{file_path.name}: 解析失敗 ({exc})")

        if not any_readable and first_permission_err is not None:
            return build_error_result(desc, target_desc, first_permission_err, warnings=warnings)

        return build_ok_result(desc, target_desc, rows, warnings=warnings)
    except Exception as exc:  # noqa: BLE001
        return build_error_result(desc, target_desc, exc, warnings=warnings)
