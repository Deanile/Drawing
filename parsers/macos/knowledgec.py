"""macOS knowledgeC.db native reader (CoreData epoch +978307200)."""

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
    """Return descriptor metadata for macOS ``knowledgeC.db``."""
    return SourceDescriptor(
        os_type="macos",
        source_id="macos_knowledgec",
        name="knowledgeC.db (App 使用紀錄)",
        description="前景 App 使用時長、裝置鎖定/螢幕背光、Safari/Intent 活動。",
        default_paths=[
            str(Path.home() / "Library" / "Application Support" / "Knowledge" / "knowledgeC.db"),
        ],
        supported_formats=[".db"],
        requires_full_disk_access=True,
    )


def scan_default_paths() -> ScanResult:
    """Scan default macOS path for ``knowledgeC.db``."""
    desc = get_source_descriptor()
    return scan_candidate_paths(desc, [Path(p) for p in desc.default_paths])


def _get_table_columns(conn: Any, table_name: str) -> set[str]:
    rows = conn.execute(f"PRAGMA table_info({table_name})").fetchall()
    return {row["name"] for row in rows}


def read_knowledgec(path: str | Path | None = None, limit: int = 2000) -> ReadResult:
    """Read macOS ``knowledgeC.db`` strictly read-only into source-native rows."""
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
            if "ZOBJECT" not in tables:
                return build_error_result(
                    desc,
                    target,
                    f"資料庫不含 ZOBJECT 資料表（實際資料表：{sorted(tables)[:10]}）",
                    status_override="unsupported",
                )

            zobj_cols = _get_table_columns(conn, "ZOBJECT")
            has_meta = "ZSTRUCTUREDMETADATA" in tables
            meta_cols = _get_table_columns(conn, "ZSTRUCTUREDMETADATA") if has_meta else set()

            int_col = (
                "ZOBJECT.ZVALUEINTEGER"
                if "ZVALUEINTEGER" in zobj_cols
                else ("ZOBJECT.ZINTEGER" if "ZINTEGER" in zobj_cols else "NULL")
            )
            start_col = "ZOBJECT.ZSTARTDATE" if "ZSTARTDATE" in zobj_cols else "ZOBJECT.ZCREATIONDATE"
            end_col = "ZOBJECT.ZENDDATE" if "ZENDDATE" in zobj_cols else "NULL"
            create_col = "ZOBJECT.ZCREATIONDATE" if "ZCREATIONDATE" in zobj_cols else "NULL"
            val_str_col = "ZOBJECT.ZVALUESTRING" if "ZVALUESTRING" in zobj_cols else "NULL"
            fk_col = "ZOBJECT.ZSTRUCTUREDMETADATA" if "ZSTRUCTUREDMETADATA" in zobj_cols else "NULL"
            dev_col = "ZOBJECT.ZUUID" if "ZUUID" in zobj_cols else "NULL"

            extra_meta: list[str] = []
            for col in (
                "Z_DKSAFARIHISTORYMETADATAKEY__URL",
                "Z_DKSAFARIHISTORYMETADATAKEY__TITLE",
                "Z_DKAPPLICATIONACTIVITYMETADATAKEY__USERACTIVITYREQUIREDSTRING",
                "Z_DKAPPLICATIONACTIVITYMETADATAKEY__ACTIVITYTYPE",
                "Z_DKDIGITALHEALTHMETADATAKEY__WEBDOMAIN",
            ):
                if col in meta_cols:
                    extra_meta.append(f"ZSTRUCTUREDMETADATA.{col} AS meta_{col}")

            join_sql = (
                f"LEFT JOIN ZSTRUCTUREDMETADATA ON {fk_col} = ZSTRUCTUREDMETADATA.Z_PK"
                if has_meta and fk_col != "NULL"
                else ""
            )
            meta_select = (", " + ", ".join(extra_meta)) if extra_meta else ""

            sql = f"""
                SELECT
                    ZOBJECT.Z_PK AS z_pk,
                    ZOBJECT.ZSTREAMNAME AS stream_name,
                    {val_str_col} AS value_str,
                    {int_col} AS value_int,
                    {start_col} AS start_date,
                    {end_col} AS end_date,
                    {create_col} AS creation_date,
                    {dev_col} AS z_uuid
                    {meta_select}
                FROM ZOBJECT
                {join_sql}
                ORDER BY COALESCE({start_col}, {create_col}) DESC
                LIMIT ?
            """
            raw_rows = conn.execute(sql, (safe_limit,)).fetchall()
            rows: list[dict[str, Any]] = []
            for r in raw_rows:
                raw_start = r["start_date"] if r["start_date"] is not None else r["creation_date"]
                start_utc = format_utc_iso(coredata_to_utc(raw_start)) if raw_start is not None else None
                end_utc = format_utc_iso(coredata_to_utc(r["end_date"])) if r["end_date"] is not None else None

                duration_sec: float | None = None
                if r["start_date"] is not None and r["end_date"] is not None:
                    diff = float(r["end_date"]) - float(r["start_date"])
                    if diff >= 0:
                        duration_sec = round(diff, 3)

                row_keys = set(r.keys())
                rows.append(
                    {
                        "開始時間_UTC": start_utc,
                        "結束時間_UTC": end_utc,
                        "持續秒數": duration_sec,
                        "Stream": r["stream_name"],
                        "App或值": r["value_str"],
                        "整數值": r["value_int"],
                        "URL": r["meta_Z_DKSAFARIHISTORYMETADATAKEY__URL"]
                        if "meta_Z_DKSAFARIHISTORYMETADATAKEY__URL" in row_keys
                        else None,
                        "標題": r["meta_Z_DKSAFARIHISTORYMETADATAKEY__TITLE"]
                        if "meta_Z_DKSAFARIHISTORYMETADATAKEY__TITLE" in row_keys
                        else None,
                        "網域": r["meta_Z_DKDIGITALHEALTHMETADATAKEY__WEBDOMAIN"]
                        if "meta_Z_DKDIGITALHEALTHMETADATAKEY__WEBDOMAIN" in row_keys
                        else None,
                        "活動詳情": r["meta_Z_DKAPPLICATIONACTIVITYMETADATAKEY__USERACTIVITYREQUIREDSTRING"]
                        if "meta_Z_DKAPPLICATIONACTIVITYMETADATAKEY__USERACTIVITYREQUIREDSTRING" in row_keys
                        else None,
                        "Z_PK": r["z_pk"],
                        "ZUUID": r["z_uuid"],
                        "原始CoreData開始時間": raw_start,
                        "原始CoreData結束時間": r["end_date"],
                    }
                )
            return build_ok_result(desc, target, rows, copy_info=copy_info)
    except Exception as exc:  # noqa: BLE001
        return build_error_result(desc, target, exc)
