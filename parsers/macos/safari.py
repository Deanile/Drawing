"""macOS Safari native readers: History.db and Downloads.plist (kept separate)."""

from __future__ import annotations

import plistlib
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from core.models import ReadResult, ScanResult, SourceDescriptor
from core.security import coredata_to_utc, open_file_readonly_safe, open_sqlite_readonly_safe
from parsers.common import (
    build_error_result,
    build_ok_result,
    extract_domain,
    format_human_size,
    format_utc_iso,
    scan_candidate_paths,
)


def get_history_descriptor() -> SourceDescriptor:
    """Return descriptor metadata for macOS Safari ``History.db``."""
    return SourceDescriptor(
        os_type="macos",
        source_id="macos_safari_history",
        name="Safari History.db (瀏覽紀錄)",
        description="Safari 瀏覽網址、頁面標題、造訪時間與造訪次數。",
        default_paths=[
            str(Path.home() / "Library" / "Safari" / "History.db"),
        ],
        supported_formats=[".db"],
        requires_full_disk_access=True,
    )


def get_downloads_descriptor() -> SourceDescriptor:
    """Return descriptor metadata for macOS Safari ``Downloads.plist``."""
    return SourceDescriptor(
        os_type="macos",
        source_id="macos_safari_downloads",
        name="Safari Downloads.plist (下載清單)",
        description="Safari 下載網址、本機儲存路徑、檔案大小與下載時間。",
        default_paths=[
            str(Path.home() / "Library" / "Safari" / "Downloads.plist"),
        ],
        supported_formats=[".plist"],
        requires_full_disk_access=True,
    )


def scan_history_default_paths() -> ScanResult:
    """Scan default path for Safari ``History.db``."""
    desc = get_history_descriptor()
    return scan_candidate_paths(desc, [Path(p) for p in desc.default_paths])


def scan_downloads_default_paths() -> ScanResult:
    """Scan default path for Safari ``Downloads.plist``."""
    desc = get_downloads_descriptor()
    return scan_candidate_paths(desc, [Path(p) for p in desc.default_paths])


def read_safari_history(path: str | Path | None = None, limit: int = 2000) -> ReadResult:
    """Read Safari ``History.db`` strictly read-only into source-native rows."""
    desc = get_history_descriptor()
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
            if not {"history_items", "history_visits"}.issubset(tables):
                return build_error_result(
                    desc,
                    target,
                    f"非預期的 Safari History schema（資料表：{sorted(tables)[:10]}）",
                    status_override="unsupported",
                )

            visit_cols = {
                r["name"] for r in conn.execute("PRAGMA table_info(history_visits)").fetchall()
            }
            item_cols = {
                r["name"] for r in conn.execute("PRAGMA table_info(history_items)").fetchall()
            }

            title_expr = "hv.title" if "title" in visit_cols else "NULL"
            http_expr = "hv.http_non_get" if "http_non_get" in visit_cols else "NULL"
            load_expr = "hv.load_successful" if "load_successful" in visit_cols else "NULL"
            count_expr = "hi.visit_count" if "visit_count" in item_cols else "NULL"
            domain_expr = "hi.domain_expansion" if "domain_expansion" in item_cols else "NULL"

            sql = f"""
                SELECT
                    hv.visit_time AS visit_time,
                    hi.url AS url,
                    {title_expr} AS title,
                    {count_expr} AS visit_count,
                    {domain_expr} AS domain_expansion,
                    {load_expr} AS load_successful,
                    {http_expr} AS http_non_get
                FROM history_visits hv
                LEFT JOIN history_items hi ON hv.history_item = hi.id
                ORDER BY hv.visit_time DESC
                LIMIT ?
            """
            raw_rows = conn.execute(sql, (safe_limit,)).fetchall()
            rows: list[dict[str, Any]] = []
            for r in raw_rows:
                raw_ts = r["visit_time"]
                ts_utc = format_utc_iso(coredata_to_utc(raw_ts)) if raw_ts is not None else None
                url = r["url"] or ""
                rows.append(
                    {
                        "造訪時間_UTC": ts_utc,
                        "網址": url,
                        "標題": r["title"] or "",
                        "網域": r["domain_expansion"] or "",
                        "網址網域": extract_domain(url),
                        "造訪次數": r["visit_count"],
                        "載入成功": r["load_successful"],
                        "原始CoreData時間": raw_ts,
                    }
                )
            return build_ok_result(desc, target, rows, copy_info=copy_info)
    except Exception as exc:  # noqa: BLE001
        return build_error_result(desc, target, exc)


def _fmt_plist_date(value: Any) -> str | None:
    if isinstance(value, datetime):
        if value.tzinfo is None:
            value = value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc).isoformat()
    return str(value) if value is not None else None


def read_safari_downloads(path: str | Path | None = None) -> ReadResult:
    """Read Safari ``Downloads.plist`` into source-native rows."""
    desc = get_downloads_descriptor()
    target = Path(path) if path is not None else Path(desc.default_paths[0])

    try:
        with open_file_readonly_safe(target) as (readable_path, copy_info):
            data = plistlib.loads(readable_path.read_bytes())

        history = data.get("DownloadHistory", []) if isinstance(data, dict) else []
        rows: list[dict[str, Any]] = []
        for entry in history:
            if not isinstance(entry, dict):
                continue
            download_url = entry.get("DownloadEntryURL", "")
            downloaded_bytes = entry.get("DownloadEntryProgressBytesSoFar")
            total_bytes = entry.get("DownloadEntryProgressTotalToLoad")
            rows.append(
                {
                    "下載完成時間_UTC": _fmt_plist_date(entry.get("DownloadEntryDateFinishedKey")),
                    "開始時間_UTC": _fmt_plist_date(entry.get("DownloadEntryDateAddedKey")),
                    "下載網址": download_url,
                    "下載來源網域": extract_domain(str(download_url)) if download_url else "",
                    "本機儲存路徑": entry.get("DownloadEntryPath", ""),
                    "已下載Bytes": downloaded_bytes,
                    "已下載大小": format_human_size(downloaded_bytes) or None,
                    "總大小Bytes": total_bytes,
                    "總大小": format_human_size(total_bytes) or None,
                    "識別碼": entry.get("DownloadEntryIdentifier", ""),
                }
            )
        return build_ok_result(desc, target, rows, copy_info=copy_info)
    except Exception as exc:  # noqa: BLE001
        return build_error_result(desc, target, exc)
