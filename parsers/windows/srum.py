"""Windows SRUM (SRUDB.dat) reader with graceful fallback for missing ESE library."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

from core.models import ReadResult, ScanResult, SourceDescriptor
from core.security import open_file_readonly_safe
from parsers.common import (
    build_error_result,
    build_ok_result,
    format_utc_iso,
    scan_candidate_paths,
)


def get_source_descriptor() -> SourceDescriptor:
    """Return descriptor metadata for Windows SRUM ``SRUDB.dat``."""
    return SourceDescriptor(
        os_type="windows",
        source_id="windows_srum",
        name="SRUM (SRUDB.dat 資源與網路使用)",
        description="Windows 應用程式網路流量與能源/CPU 使用紀錄（ESE 資料庫格式）。",
        default_paths=[str(Path("C:\\") / "Windows" / "System32" / "sru" / "SRUDB.dat")],
        supported_formats=[".dat"],
        requires_admin=True,
    )


def scan_default_paths() -> ScanResult:
    """Scan default path for Windows ``SRUDB.dat``."""
    desc = get_source_descriptor()
    return scan_candidate_paths(desc, [Path(p) for p in desc.default_paths])


def read_srum(path: str | Path | None = None) -> ReadResult:
    """Read basic metadata of ``SRUDB.dat`` and gracefully report if ESE parser package is missing."""
    desc = get_source_descriptor()
    target = Path(path) if path is not None else Path(desc.default_paths[0])

    try:
        with open_file_readonly_safe(target) as (readable_path, copy_info):
            st = readable_path.stat()
            header_hex = readable_path.read_bytes()[:16].hex()
            mtime_iso = format_utc_iso(datetime.fromtimestamp(st.st_mtime, tz=timezone.utc))

        try:
            import pyesedb  # type: ignore[import-not-found]
        except ImportError:
            return build_error_result(
                desc,
                target,
                "已偵測到 SRUDB.dat（大小 "
                f"{st.st_size:,} Bytes，修改時間 {mtime_iso}，標頭 {header_hex}），"
                "但尚未安裝 ESE 解析套件（例如 pyesedb / dissect.esedb）。",
                status_override="missing_dependency",
            )

        rows = []
        with open_file_readonly_safe(target, force_temp_copy=True) as (temp_path, copy_info):
            ese = pyesedb.file()
            ese.open(str(temp_path))
            try:
                for idx in range(ese.get_number_of_tables()):
                    table = ese.get_table(idx)
                    rows.append(
                        {
                            "資料表名稱": table.get_name(),
                            "紀錄筆數": table.get_number_of_records(),
                            "欄位數": table.get_number_of_columns(),
                            "來源檔案": str(target),
                        }
                    )
            finally:
                ese.close()
        return build_ok_result(desc, target, rows, copy_info=copy_info)
    except Exception as exc:  # noqa: BLE001
        return build_error_result(desc, target, exc)
