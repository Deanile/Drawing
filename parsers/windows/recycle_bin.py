"""Windows Recycle Bin ($I / $R) pure-stdlib binary reader."""

from __future__ import annotations

import struct
from pathlib import Path
from typing import Any

from core.models import ReadResult, ScanResult, SourceDescriptor
from core.security import filetime_to_utc, open_file_readonly_safe
from parsers.common import (
    build_error_result,
    build_ok_result,
    format_utc_iso,
    scan_candidate_paths,
)


def get_source_descriptor() -> SourceDescriptor:
    """Return descriptor metadata for Windows Recycle Bin ``$I/$R`` files."""
    return SourceDescriptor(
        os_type="windows",
        source_id="windows_recycle_bin",
        name="資源回收筒 ($I / $R)",
        description="刪除檔案的原始路徑、檔案大小、刪除時間、SID 與對應 $R 狀態。",
        default_paths=[str(Path("C:\\") / "$Recycle.Bin")],
        supported_formats=["$I*", "$R*"],
        requires_admin=True,
    )


def _discover_i_files(root: Path) -> list[Path]:
    if not root.is_dir():
        return []
    return sorted(root.rglob("$I*"))


def scan_default_paths() -> ScanResult:
    """Scan ``C:\\$Recycle.Bin`` for ``$I*`` metadata files."""
    desc = get_source_descriptor()
    root = Path(desc.default_paths[0])
    return scan_candidate_paths(desc, [root], extra_glob_fn=lambda: _discover_i_files(root))


def parse_recycle_i_bytes(data: bytes, i_path: Path) -> dict[str, Any]:
    """Parse a Windows Vista/7/10/11 Recycle Bin ``$I`` metadata buffer."""
    if len(data) < 24:
        raise ValueError("檔案過短，不符合 Recycle Bin $I 結構")

    version, orig_size, deleted_filetime = struct.unpack_from("<QQQ", data, 0)
    if version == 2:
        if len(data) < 28:
            raise ValueError("$I v2 標頭不完整")
        char_len = struct.unpack_from("<I", data, 24)[0]
        raw_path = data[28 : 28 + char_len * 2]
        original_path = raw_path.decode("utf-16-le", errors="replace").rstrip("\x00")
    elif version == 1:
        raw_path = data[24:544]
        original_path = raw_path.decode("utf-16-le", errors="replace").split("\x00", 1)[0]
    else:
        raise ValueError(f"不支援的 $I 版本：{version}")

    r_name = "$R" + i_path.name[2:]
    r_path = i_path.with_name(r_name)
    sid = i_path.parent.name if i_path.parent.name.startswith("S-1-") else ""

    return {
        "刪除時間_UTC": format_utc_iso(filetime_to_utc(deleted_filetime)),
        "原始路徑": original_path,
        "檔案大小_Bytes": orig_size,
        "SID": sid,
        "I檔版本": version,
        "對應R檔存在": r_path.exists(),
        "I檔路徑": str(i_path),
        "R檔路徑": str(r_path) if r_path.exists() else "",
    }


def read_recycle_bin(path: str | Path | None = None, max_files: int = 500) -> ReadResult:
    """Read Windows Recycle Bin ``$I`` files and pair them with ``$R`` entries."""
    desc = get_source_descriptor()
    target = Path(path) if path is not None else Path(desc.default_paths[0])
    warnings: list[str] = []
    rows: list[dict[str, Any]] = []

    try:
        files = _discover_i_files(target) if target.is_dir() else [target]
        if not files:
            return build_error_result(
                desc, target, FileNotFoundError(f"找不到任何資源回收筒 $I 檔案：{target}")
            )

        for i_file in files[:max_files]:
            try:
                with open_file_readonly_safe(i_file) as (readable_path, _copy_info):
                    raw = readable_path.read_bytes()
                rows.append(parse_recycle_i_bytes(raw, i_file))
            except PermissionError as exc:
                warnings.append(f"{i_file.name}: 權限不足 ({exc})")
            except Exception as exc:  # noqa: BLE001
                warnings.append(f"{i_file.name}: 解析失敗 ({exc})")

        rows.sort(key=lambda r: r.get("刪除時間_UTC") or "", reverse=True)
        return build_ok_result(desc, target, rows, warnings=warnings)
    except Exception as exc:  # noqa: BLE001
        return build_error_result(desc, target, exc, warnings=warnings)
