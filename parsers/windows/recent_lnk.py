"""Windows Recent .lnk (MS-SHLLINK) pure-stdlib binary reader."""

from __future__ import annotations

import os
import struct
from pathlib import Path, PureWindowsPath
from typing import Any

from core.models import ReadResult, ScanResult, SourceDescriptor
from core.security import filetime_to_utc, open_file_readonly_safe
from parsers.common import (
    build_error_result,
    build_ok_result,
    format_utc_iso,
    scan_candidate_paths,
)

_LNK_HEADER_SIZE = 0x4C
_LNK_MAGIC = 0x0000004C
_LNK_CLSID = bytes.fromhex("0114020000000000c000000000000046")

# LinkFlags bits
_HAS_LINK_TARGET_ID_LIST = 1 << 0
_HAS_LINK_INFO = 1 << 1
_HAS_NAME = 1 << 2
_HAS_RELATIVE_PATH = 1 << 3
_HAS_WORKING_DIR = 1 << 4
_HAS_ARGUMENTS = 1 << 5
_HAS_ICON_LOCATION = 1 << 6
_IS_UNICODE = 1 << 7


def _default_recent_dir() -> Path:
    appdata = os.environ.get("APPDATA")
    if appdata:
        return Path(appdata) / "Microsoft" / "Windows" / "Recent"
    return Path.home() / "AppData" / "Roaming" / "Microsoft" / "Windows" / "Recent"


def get_source_descriptor() -> SourceDescriptor:
    """Return descriptor metadata for Windows Recent ``.lnk`` shortcuts."""
    return SourceDescriptor(
        os_type="windows",
        source_id="windows_recent_lnk",
        name="Recent 捷徑 (.lnk)",
        description="最近開啟檔案捷徑：開啟時間、檔名、原始目標路徑、工作目錄與參數。",
        default_paths=[str(_default_recent_dir())],
        supported_formats=[".lnk"],
        requires_admin=False,
    )


def _discover_lnk_files(root: Path) -> list[Path]:
    if not root.is_dir():
        return []
    return sorted(root.glob("*.lnk"))


def scan_default_paths() -> ScanResult:
    """Scan default Windows Recent directory for ``.lnk`` files."""
    desc = get_source_descriptor()
    root = _default_recent_dir()
    return scan_candidate_paths(desc, [root], extra_glob_fn=lambda: _discover_lnk_files(root))


def _read_c_string(data: bytes, offset: int, encoding: str = "mbcs") -> str:
    if offset <= 0 or offset >= len(data):
        return ""
    if encoding == "utf-16-le":
        end = offset
        while end + 1 < len(data):
            if data[end : end + 2] == b"\x00\x00":
                break
            end += 2
        return data[offset:end].decode("utf-16-le", errors="replace")
    end = data.find(b"\x00", offset)
    if end == -1:
        end = len(data)
    return data[offset:end].decode("cp1252", errors="replace")


def _read_string_data(data: bytes, offset: int, is_unicode: bool) -> tuple[str, int]:
    if offset + 2 > len(data):
        return "", len(data)
    char_count = struct.unpack_from("<H", data, offset)[0]
    offset += 2
    byte_len = char_count * 2 if is_unicode else char_count
    raw = data[offset : offset + byte_len]
    text = raw.decode("utf-16-le" if is_unicode else "cp1252", errors="replace")
    return text, offset + byte_len


def parse_lnk_bytes(data: bytes, lnk_path: Path) -> dict[str, Any]:
    """Parse a single Windows Shell Link (``.lnk``) binary buffer using stdlib ``struct``."""
    if len(data) < _LNK_HEADER_SIZE:
        raise ValueError("檔案過短，不符合 LNK 標頭長度 (76 bytes)")

    header_size = struct.unpack_from("<I", data, 0x00)[0]
    clsid = data[0x04:0x14]
    if header_size != _LNK_MAGIC or clsid != _LNK_CLSID:
        raise ValueError("無效的 LNK Magic / CLSID 標頭")

    link_flags = struct.unpack_from("<I", data, 0x14)[0]
    ctime = struct.unpack_from("<Q", data, 0x1C)[0]
    atime = struct.unpack_from("<Q", data, 0x24)[0]
    mtime = struct.unpack_from("<Q", data, 0x2C)[0]
    file_size = struct.unpack_from("<I", data, 0x34)[0]

    offset = _LNK_HEADER_SIZE
    if link_flags & _HAS_LINK_TARGET_ID_LIST and offset + 2 <= len(data):
        id_list_size = struct.unpack_from("<H", data, offset)[0]
        offset += 2 + id_list_size

    local_base_path = ""
    if link_flags & _HAS_LINK_INFO and offset + 4 <= len(data):
        link_info_start = offset
        link_info_size = struct.unpack_from("<I", data, offset)[0]
        if link_info_size >= 28 and link_info_start + link_info_size <= len(data):
            link_info_header_size = struct.unpack_from("<I", data, offset + 4)[0]
            link_info_flags = struct.unpack_from("<I", data, offset + 8)[0]
            if link_info_flags & 0x1:  # VolumeIDAndLocalBasePath
                local_base_off = struct.unpack_from("<I", data, offset + 16)[0]
                local_base_uni_off = (
                    struct.unpack_from("<I", data, offset + 28)[0]
                    if link_info_header_size >= 0x24 and offset + 32 <= len(data)
                    else 0
                )
                if local_base_uni_off:
                    local_base_path = _read_c_string(data, link_info_start + local_base_uni_off, "utf-16-le")
                elif local_base_off:
                    local_base_path = _read_c_string(data, link_info_start + local_base_off, "cp1252")
        offset = link_info_start + link_info_size

    is_unicode = bool(link_flags & _IS_UNICODE)
    name = ""
    rel_path = ""
    working_dir = ""
    arguments = ""
    if link_flags & _HAS_NAME:
        name, offset = _read_string_data(data, offset, is_unicode)
    if link_flags & _HAS_RELATIVE_PATH:
        rel_path, offset = _read_string_data(data, offset, is_unicode)
    if link_flags & _HAS_WORKING_DIR:
        working_dir, offset = _read_string_data(data, offset, is_unicode)
    if link_flags & _HAS_ARGUMENTS:
        arguments, offset = _read_string_data(data, offset, is_unicode)
    if link_flags & _HAS_ICON_LOCATION:
        _, offset = _read_string_data(data, offset, is_unicode)

    target_path = local_base_path or rel_path or name
    file_name = PureWindowsPath(target_path).name if target_path else lnk_path.stem

    return {
        "開啟時間_UTC": format_utc_iso(filetime_to_utc(atime)),
        "建立時間_UTC": format_utc_iso(filetime_to_utc(ctime)),
        "修改時間_UTC": format_utc_iso(filetime_to_utc(mtime)),
        "檔名": file_name,
        "原始路徑": target_path,
        "工作目錄": working_dir,
        "參數": arguments,
        "目標檔案大小_Bytes": file_size,
        "捷徑檔案": str(lnk_path),
    }


def read_recent_lnk(path: str | Path | None = None, max_files: int = 500) -> ReadResult:
    """Read Windows Recent ``.lnk`` file(s) into native columns: 開啟時間 / 檔名 / 原始路徑."""
    desc = get_source_descriptor()
    target = Path(path) if path is not None else _default_recent_dir()
    warnings: list[str] = []
    rows: list[dict[str, Any]] = []

    try:
        files = _discover_lnk_files(target) if target.is_dir() else [target]
        if not files:
            return build_error_result(
                desc, target, FileNotFoundError(f"找不到任何 .lnk 捷徑檔：{target}")
            )

        for lnk_file in files[:max_files]:
            try:
                with open_file_readonly_safe(lnk_file) as (readable_path, _copy_info):
                    raw = readable_path.read_bytes()
                rows.append(parse_lnk_bytes(raw, lnk_file))
            except PermissionError as exc:
                warnings.append(f"{lnk_file.name}: 權限不足 ({exc})")
            except Exception as exc:  # noqa: BLE001
                warnings.append(f"{lnk_file.name}: 解析失敗 ({exc})")

        rows.sort(key=lambda r: r.get("開啟時間_UTC") or "", reverse=True)
        return build_ok_result(desc, target, rows, warnings=warnings)
    except Exception as exc:  # noqa: BLE001
        return build_error_result(desc, target, exc, warnings=warnings)
