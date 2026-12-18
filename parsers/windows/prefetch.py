"""Windows Prefetch (.pf) reader using stdlib struct (supports uncompressed SCCA v17/23/26/30)."""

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
    """Return descriptor metadata for Windows Prefetch ``.pf`` files."""
    return SourceDescriptor(
        os_type="windows",
        source_id="windows_prefetch",
        name="Prefetch 程式執行紀錄 (.pf)",
        description="程式名稱、執行次數、最後執行時間、Prefetch 雜湊與格式版本。",
        default_paths=[str(Path("C:\\") / "Windows" / "Prefetch")],
        supported_formats=[".pf"],
        requires_admin=True,
    )


def _discover_pf_files(root: Path) -> list[Path]:
    if not root.is_dir():
        return []
    return sorted(root.glob("*.pf"))


def scan_default_paths() -> ScanResult:
    """Scan ``C:\\Windows\\Prefetch`` for ``.pf`` files."""
    desc = get_source_descriptor()
    root = Path(desc.default_paths[0])
    return scan_candidate_paths(desc, [root], extra_glob_fn=lambda: _discover_pf_files(root))


def parse_prefetch_bytes(data: bytes, pf_path: Path) -> dict[str, Any]:
    """Parse uncompressed Windows SCCA Prefetch binary bytes, or report MAM-compressed metadata."""
    if len(data) < 8:
        raise ValueError("Prefetch 檔案過短")

    # Windows 10/11 MAM (XPRESS_HUFF) compressed prefetch header
    if data[:3] == b"MAM":
        uncompressed_size = struct.unpack_from("<I", data, 4)[0]
        stem_parts = pf_path.stem.rsplit("-", 1)
        exe_name = stem_parts[0]
        pf_hash = stem_parts[1] if len(stem_parts) > 1 else ""
        return {
            "程式名稱": exe_name,
            "執行次數": None,
            "最後執行時間_UTC": None,
            "Prefetch雜湊": pf_hash,
            "格式版本": "MAM 壓縮 (Win10/11)",
            "壓縮未展開大小_Bytes": uncompressed_size,
            "檔案大小_Bytes": len(data),
            "Prefetch檔案": str(pf_path),
            "備註": "此檔案為 MAM 壓縮格式；如需完整解壓請安裝 pyscca / windowsprefetch",
        }

    if len(data) < 0x54 or data[4:8] != b"SCCA":
        raise ValueError("非預期的 Prefetch 簽章（預期 SCCA 或 MAM）")

    version = struct.unpack_from("<I", data, 0x00)[0]
    exe_name = data[0x10:0x4C].decode("utf-16-le", errors="replace").split("\x00", 1)[0]
    pf_hash = f"{struct.unpack_from('<I', data, 0x4C)[0]:08X}"

    last_run_ft = 0
    run_count: int | None = None

    if version == 17 and len(data) >= 0x94:  # Win XP / 2003
        last_run_ft = struct.unpack_from("<Q", data, 0x78)[0]
        run_count = struct.unpack_from("<I", data, 0x90)[0]
    elif version == 23 and len(data) >= 0x9C:  # Win Vista / 7
        last_run_ft = struct.unpack_from("<Q", data, 0x80)[0]
        run_count = struct.unpack_from("<I", data, 0x98)[0]
    elif version == 26 and len(data) >= 0xD4:  # Win 8.x
        last_run_ft = struct.unpack_from("<Q", data, 0x80)[0]
        run_count = struct.unpack_from("<I", data, 0xD0)[0]
    elif version in (30, 31) and len(data) >= 0xD4:  # Win 10 / 11 (uncompressed)
        last_run_ft = struct.unpack_from("<Q", data, 0x80)[0]
        run_count = struct.unpack_from("<I", data, 0xD0)[0]
        if run_count == 0 and len(data) >= 0xC8:
            run_count = struct.unpack_from("<I", data, 0xC8)[0]

    return {
        "程式名稱": exe_name,
        "執行次數": run_count,
        "最後執行時間_UTC": format_utc_iso(filetime_to_utc(last_run_ft)),
        "Prefetch雜湊": pf_hash,
        "格式版本": f"SCCA v{version}",
        "壓縮未展開大小_Bytes": len(data),
        "檔案大小_Bytes": len(data),
        "Prefetch檔案": str(pf_path),
        "備註": "",
    }


def read_prefetch(path: str | Path | None = None, max_files: int = 500) -> ReadResult:
    """Read Windows Prefetch ``.pf`` file(s) into native columns: 程式名稱 / 執行次數 / 最後執行時間."""
    desc = get_source_descriptor()
    target = Path(path) if path is not None else Path(desc.default_paths[0])
    warnings: list[str] = []
    rows: list[dict[str, Any]] = []

    try:
        files = _discover_pf_files(target) if target.is_dir() else [target]
        if not files:
            return build_error_result(
                desc, target, FileNotFoundError(f"找不到任何 Prefetch .pf 檔案：{target}")
            )

        mam_count = 0
        for pf_file in files[:max_files]:
            try:
                with open_file_readonly_safe(pf_file) as (readable_path, _copy_info):
                    raw = readable_path.read_bytes()
                parsed = parse_prefetch_bytes(raw, pf_file)
                if "MAM" in str(parsed.get("格式版本", "")):
                    mam_count += 1
                rows.append(parsed)
            except PermissionError as exc:
                warnings.append(f"{pf_file.name}: 權限不足 ({exc})")
            except Exception as exc:  # noqa: BLE001
                warnings.append(f"{pf_file.name}: 解析失敗 ({exc})")

        if mam_count:
            warnings.append(f"偵測到 {mam_count} 份 Windows 10/11 MAM 壓縮 .pf 檔，已保留檔名與雜湊基本資訊。")

        rows.sort(key=lambda r: r.get("最後執行時間_UTC") or "", reverse=True)
        return build_ok_result(desc, target, rows, warnings=warnings)
    except Exception as exc:  # noqa: BLE001
        return build_error_result(desc, target, exc, warnings=warnings)
