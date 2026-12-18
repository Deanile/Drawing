"""Windows Registry Hive (NTUSER.DAT) reader with graceful fallback."""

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
    """Return descriptor metadata for Windows ``NTUSER.DAT`` Registry Hive."""
    return SourceDescriptor(
        os_type="windows",
        source_id="windows_ntuser_dat",
        name="Registry Hive (NTUSER.DAT)",
        description="使用者層級 Registry（RecentDocs、Run、UserAssist 等 MRU 紀錄）。",
        default_paths=[str(Path.home() / "NTUSER.DAT")],
        supported_formats=[".dat", ".hive"],
        requires_admin=False,
    )


def scan_default_paths() -> ScanResult:
    """Scan default ``%USERPROFILE%\\NTUSER.DAT`` path."""
    desc = get_source_descriptor()
    return scan_candidate_paths(desc, [Path(p) for p in desc.default_paths])


def read_ntuser_dat(path: str | Path | None = None, limit: int = 500) -> ReadResult:
    """Read ``NTUSER.DAT`` keys using optional ``python-registry`` or report raw ``regf`` header."""
    desc = get_source_descriptor()
    target = Path(path) if path is not None else Path(desc.default_paths[0])

    try:
        with open_file_readonly_safe(target) as (readable_path, copy_info):
            header = readable_path.read_bytes()[:64]
            sig = header[:4].decode("ascii", errors="replace")
            last_write_ft = struct.unpack_from("<Q", header, 12)[0] if len(header) >= 20 else 0
            last_write_iso = format_utc_iso(filetime_to_utc(last_write_ft))

            try:
                from Registry import Registry  # type: ignore[import-not-found]
            except ImportError:
                return build_error_result(
                    desc,
                    target,
                    f"已偵測到 NTUSER.DAT（標頭簽章 {sig}，最後寫入 {last_write_iso}），"
                    "但尚未安裝選用套件 python-registry；請執行 `uv add python-registry` 以展開機碼。",
                    status_override="missing_dependency",
                )

            reg = Registry.Registry(str(readable_path))
            rows: list[dict[str, Any]] = []
            interesting_paths = [
                r"Software\Microsoft\Windows\CurrentVersion\Run",
                r"Software\Microsoft\Windows\CurrentVersion\Explorer\RecentDocs",
                r"Software\Microsoft\Windows\CurrentVersion\Explorer\TypedPaths",
            ]
            for key_path in interesting_paths:
                try:
                    key = reg.open(key_path)
                    for val in key.values():
                        rows.append(
                            {
                                "機碼路徑": key_path,
                                "值名稱": val.name(),
                                "資料型別": val.value_type_str(),
                                "值內容": str(val.value())[:500],
                                "最後修改時間_UTC": format_utc_iso(key.timestamp()),
                            }
                        )
                        if len(rows) >= limit:
                            break
                except Registry.RegistryKeyNotFoundException:
                    continue

            return build_ok_result(desc, target, rows, copy_info=copy_info)
    except Exception as exc:  # noqa: BLE001
        return build_error_result(desc, target, exc)
