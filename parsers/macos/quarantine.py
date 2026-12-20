"""macOS QuarantineEventsV2 native reader (download origins & sender metadata)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from core.models import ReadResult, ScanResult, SourceDescriptor
from core.security import coredata_to_utc, open_sqlite_readonly_safe
from parsers.common import (
    build_error_result,
    build_ok_result,
    format_utc_iso,
    scan_candidate_paths,
)


def get_source_descriptor() -> SourceDescriptor:
    """Return descriptor metadata for macOS ``QuarantineEventsV2``."""
    return SourceDescriptor(
        os_type="macos",
        source_id="macos_quarantine",
        name="QuarantineEventsV2 (下載來源紀錄)",
        description="macOS 下載隔離紀錄：時間、來源網址、來源 App、Agent、檔案類型與發送者資訊。",
        default_paths=[
            str(
                Path.home()
                / "Library"
                / "Preferences"
                / "com.apple.LaunchServices.QuarantineEventsV2"
            ),
        ],
        supported_formats=["QuarantineEventsV2", ".db", ".sqlite"],
        requires_full_disk_access=True,
    )


def scan_default_paths() -> ScanResult:
    """Scan default macOS path for ``QuarantineEventsV2``."""
    desc = get_source_descriptor()
    return scan_candidate_paths(desc, [Path(p) for p in desc.default_paths])


_TYPE_NUMBER_LABELS: dict[int, str] = {
    0: "網頁下載 (Web Download)",
    1: "電子郵件附件 (Email Attachment)",
    2: "即時通訊附件 (IM Attachment)",
    3: "行事曆事件 (Calendar)",
    4: "其他附件 (Other Attachment)",
    5: "書籤 (Bookmark)",
    6: "AirDrop / 共享 (Sharing)",
}


def read_quarantine(path: str | Path | None = None, limit: int = 2000) -> ReadResult:
    """Read macOS ``QuarantineEventsV2`` into native columns: 時間 / 來源網址 / 來源App / 檔案或發送者."""
    desc = get_source_descriptor()
    target = Path(path) if path is not None else Path(desc.default_paths[0])
    safe_limit = max(1, min(int(limit), 20000))

    try:
        with open_sqlite_readonly_safe(target) as (conn, copy_info):
            tables = {
                row["name"]
                for row in conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'"
                ).fetchall()
            }
            if "LSQuarantineEvent" not in tables:
                return build_error_result(
                    desc,
                    target,
                    f"資料庫不含 LSQuarantineEvent 資料表（實際資料表：{sorted(tables)[:10]}）",
                    status_override="unsupported",
                )

            cols = {
                row["name"]
                for row in conn.execute("PRAGMA table_info(LSQuarantineEvent)").fetchall()
            }

            def _col(name: str) -> str:
                return name if name in cols else f"NULL AS {name}"

            order_col = "LSQuarantineTimeStamp" if "LSQuarantineTimeStamp" in cols else "rowid"
            sql = f"""
                SELECT
                    {_col('LSQuarantineEventIdentifier')},
                    {_col('LSQuarantineTimeStamp')},
                    {_col('LSQuarantineAgentBundleIdentifier')},
                    {_col('LSQuarantineAgentName')},
                    {_col('LSQuarantineDataURLString')},
                    {_col('LSQuarantineOriginURLString')},
                    {_col('LSQuarantineOriginTitle')},
                    {_col('LSQuarantineOriginAlias')},
                    {_col('LSQuarantineSenderName')},
                    {_col('LSQuarantineSenderAddress')},
                    {_col('LSQuarantineTypeNumber')}
                FROM LSQuarantineEvent
                ORDER BY {order_col} DESC
                LIMIT ?
            """
            raw_rows = conn.execute(sql, (safe_limit,)).fetchall()
            rows: list[dict[str, Any]] = []
            url_filled = 0
            for r in raw_rows:
                raw_ts = r["LSQuarantineTimeStamp"]
                ts_utc = format_utc_iso(coredata_to_utc(raw_ts)) if raw_ts is not None else None
                origin_url = r["LSQuarantineOriginURLString"] or ""
                data_url = r["LSQuarantineDataURLString"] or ""
                if origin_url or data_url:
                    url_filled += 1
                type_num = r["LSQuarantineTypeNumber"]
                type_label = (
                    _TYPE_NUMBER_LABELS.get(int(type_num), f"未知類型 ({type_num})")
                    if type_num is not None
                    else ""
                )
                sender_parts = [
                    str(v)
                    for v in (r["LSQuarantineSenderName"], r["LSQuarantineSenderAddress"])
                    if v
                ]
                file_or_sender = " / ".join(sender_parts) or r["LSQuarantineOriginTitle"] or ""
                rows.append(
                    {
                        "時間_UTC": ts_utc,
                        "來源App": r["LSQuarantineAgentName"] or r["LSQuarantineAgentBundleIdentifier"] or "",
                        "類型": type_label,
                        "來源網址": origin_url,
                        "下載網址": data_url,
                        "檔案或發送者": file_or_sender,
                        "來源App_BundleID": r["LSQuarantineAgentBundleIdentifier"] or "",
                        "發送者名稱": r["LSQuarantineSenderName"] or "",
                        "發送者地址": r["LSQuarantineSenderAddress"] or "",
                        "來源標題": r["LSQuarantineOriginTitle"] or "",
                        "類型代碼": type_num,
                        "事件UUID": r["LSQuarantineEventIdentifier"],
                        "原始CoreData時間": raw_ts,
                    }
                )
            warnings: list[str] = []
            if rows and url_filled == 0:
                warnings.append(
                    "注意：目前資料庫中的所有紀錄皆不含來源網址/下載網址（新版 macOS 與 Firefox 常會清空 URL 欄位，僅保留 Agent 與類型）。若需查詢實際下載網址，建議切換至「Spotlight / mdls」檢視檔案的 kMDItemWhereFroms。"
                )
            elif rows and url_filled < len(rows) * 0.2:
                warnings.append(
                    f"僅 {url_filled}/{len(rows)} 筆紀錄含有來源或下載網址；可在本分頁的關鍵字篩選中輸入網址或網域來篩選。"
                )
            return build_ok_result(desc, target, rows, warnings=warnings, copy_info=copy_info)
    except Exception as exc:  # noqa: BLE001
        return build_error_result(desc, target, exc)
