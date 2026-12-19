"""macOS SharedFileList (.sfl2/.sfl3) and com.apple.recentitems.plist native reader."""

from __future__ import annotations

import plistlib
import re
import struct
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from core.models import ReadResult, ScanResult, SourceDescriptor
from core.security import coredata_to_utc, open_file_readonly_safe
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


def _decode_bookmark_value(data: bytes, base: int, rel_offset: int) -> tuple[int, Any] | None:
    """Decode a single value entry inside a macOS ``book`` Bookmark binary blob."""
    abs_off = base + rel_offset
    if abs_off < base or abs_off + 8 > len(data):
        return None
    length, data_type = struct.unpack_from("<II", data, abs_off)
    payload_start = abs_off + 8
    payload_end = payload_start + length
    if payload_end > len(data):
        return None
    payload = data[payload_start:payload_end]

    if data_type in (0x0101, 0x0901):  # UTF-8 string / URL string
        return data_type, payload.decode("utf-8", errors="replace").rstrip("\x00")
    if data_type == 0x0400 and length == 8:  # CoreData / Mac Absolute Time (big-endian double)
        try:
            core_ts = struct.unpack(">d", payload)[0]
            if -1e9 < core_ts < 1e10:
                return data_type, format_utc_iso(coredata_to_utc(core_ts))
        except (OverflowError, OSError, ValueError):
            return None
        return None
    if data_type == 0x0601 and length % 4 == 0:  # Array of relative offsets
        items: list[Any] = []
        count = length // 4
        for idx in range(count):
            item_rel = struct.unpack_from("<I", payload, idx * 4)[0]
            decoded = _decode_bookmark_value(data, base, item_rel)
            if decoded is not None:
                items.append(decoded[1])
        return data_type, items
    return None


def _parse_bookmark_blob(bookmark_bytes: bytes) -> dict[str, Any]:
    """Parse macOS ``book`` Bookmark binary data into path, creation date, volume, and user."""
    result: dict[str, Any] = {
        "path": "",
        "name": "",
        "volume": "",
        "volume_url": "",
        "file_created_utc": None,
        "username": "",
        "fallback_paths": [],
    }
    if not bookmark_bytes:
        return result

    if len(bookmark_bytes) >= 64 and bookmark_bytes[:4] == b"book":
        header_len = struct.unpack_from("<I", bookmark_bytes, 12)[0]
        if 48 <= header_len < len(bookmark_bytes) - 4:
            first_toc_rel = struct.unpack_from("<I", bookmark_bytes, header_len)[0]
            toc_pos = header_len + first_toc_rel
            visited: set[int] = set()
            while 0 <= toc_pos <= len(bookmark_bytes) - 20 and toc_pos not in visited:
                visited.add(toc_pos)
                _toc_size, magic, _toc_id, next_toc_rel, entry_count = struct.unpack_from(
                    "<IIIII", bookmark_bytes, toc_pos
                )
                if magic != 0xFFFFFFFE or entry_count > 2048:
                    break
                cur = toc_pos + 20
                for _ in range(entry_count):
                    if cur + 12 > len(bookmark_bytes):
                        break
                    key, val_rel, _reserved = struct.unpack_from("<III", bookmark_bytes, cur)
                    cur += 12
                    decoded = _decode_bookmark_value(bookmark_bytes, header_len, val_rel)
                    if decoded is None:
                        continue
                    _dtype, val = decoded
                    if key == 0x1004 and isinstance(val, list) and val:
                        parts = [str(p).strip("/") for p in val if str(p).strip("/")]
                        if parts:
                            full_path = "/" + "/".join(parts)
                            result["path"] = full_path
                            result["name"] = parts[-1]
                    elif key == 0x1040 and isinstance(val, str):
                        result["file_created_utc"] = val
                    elif key == 0x2010 and isinstance(val, str):
                        result["volume_url"] = val
                    elif key == 0x2012 and isinstance(val, str):
                        result["volume"] = val
                    elif key == 0xC012 and isinstance(val, str):
                        result["username"] = val
                if next_toc_rel == 0:
                    break
                toc_pos = header_len + next_toc_rel

    if not result["path"]:
        fallback = _extract_strings_from_bookmark(bookmark_bytes)
        result["fallback_paths"] = fallback
        if fallback:
            result["path"] = fallback[0]
            if not result["name"]:
                result["name"] = Path(fallback[0].replace("file://", "")).name

    return result


def _extract_strings_from_bookmark(bookmark_bytes: bytes) -> list[str]:
    """Best-effort fallback extraction of readable paths/URLs from Bookmark binary data."""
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


def _clean_list_label(file_path: Path) -> str:
    """Turn a SharedFileList filename into a readable app or category label."""
    stem = file_path.stem
    prefix = "com.apple.LSSharedFileList."
    if stem.startswith(prefix):
        return stem[len(prefix) :]
    return stem


def _extract_items_from_plist(file_path: Path, data: Any, file_mtime_iso: str | None) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    if not isinstance(data, dict):
        return rows

    list_label = _clean_list_label(file_path)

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
            bm_info: dict[str, Any] = {}
            if isinstance(bookmark, (bytes, bytearray)):
                bm_info = _parse_bookmark_blob(bytes(bookmark))
            elif isinstance(bookmark, str):
                bm_info = {"path": bookmark, "name": Path(bookmark).name}

            decoded_path = str(bm_info.get("path") or "")
            if not name:
                name = str(bm_info.get("name") or "")
            if not name and decoded_path:
                name = Path(decoded_path.replace("file://", "")).name

            rows.append(
                {
                    "來源App清單": list_label,
                    "項目名稱": str(name),
                    "推測路徑或URL": decoded_path,
                    "檔案建立時間_UTC": bm_info.get("file_created_utc"),
                    "清單修改時間_UTC": file_mtime_iso,
                    "磁碟區": str(bm_info.get("volume") or ""),
                    "Bookmark使用者": str(bm_info.get("username") or ""),
                    "清單檔案": file_path.name,
                    "序號": idx,
                    "UUID": str(uuid_val),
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
            bm_info = (
                _parse_bookmark_blob(bytes(bookmark))
                if isinstance(bookmark, (bytes, bytearray))
                else {}
            )
            decoded_path = str(bm_info.get("path") or "")
            if not name and decoded_path:
                name = Path(decoded_path.replace("file://", "")).name
            rows.append(
                {
                    "來源App清單": section_key,
                    "項目名稱": str(name),
                    "推測路徑或URL": decoded_path,
                    "檔案建立時間_UTC": bm_info.get("file_created_utc"),
                    "清單修改時間_UTC": file_mtime_iso,
                    "磁碟區": str(bm_info.get("volume") or ""),
                    "Bookmark使用者": str(bm_info.get("username") or ""),
                    "清單檔案": f"{file_path.name} ({section_key})",
                    "序號": idx,
                    "UUID": str(item.get("UUID", "")),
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
        empty_count = 0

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
                        empty_count += 1
            except PermissionError as exc:
                if first_permission_err is None:
                    first_permission_err = exc
                warnings.append(f"{file_path.name}: 權限不足，已略過。")
            except Exception as exc:  # noqa: BLE001
                warnings.append(f"{file_path.name}: 解析失敗 ({exc})")

        if empty_count:
            warnings.append(f"已略過 {empty_count} 個空清單檔案（無最近項目）。")

        if not any_readable and first_permission_err is not None:
            return build_error_result(desc, target_desc, first_permission_err, warnings=warnings)

        return build_ok_result(desc, target_desc, rows, warnings=warnings)
    except Exception as exc:  # noqa: BLE001
        return build_error_result(desc, target_desc, exc, warnings=warnings)
