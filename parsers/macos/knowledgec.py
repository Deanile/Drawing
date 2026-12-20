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
    short_bundle_name,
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


_STREAM_LABELS: dict[str, str] = {
    "/app/usage": "App 前景使用",
    "/app/inFocus": "App 前景焦點",
    "/app/mediaUsage": "媒體播放",
    "/app/intents": "App Intent 動作",
    "/notification/usage": "系統通知",
    "/display/isBacklit": "螢幕背光狀態",
    "/device/isLocked": "裝置鎖定狀態",
    "/bluetooth/isConnected": "藍牙裝置連線",
    "/media/nowPlaying": "正在播放媒體",
    "/safari/history": "Safari 瀏覽紀錄",
    "/discoverability/signals": "系統功能訊號",
}

_META_COLUMNS: tuple[str, ...] = (
    "Z_DKSAFARIHISTORYMETADATAKEY__URL",
    "Z_DKSAFARIHISTORYMETADATAKEY__TITLE",
    "Z_DKAPPLICATIONACTIVITYMETADATAKEY__USERACTIVITYREQUIREDSTRING",
    "Z_DKAPPLICATIONACTIVITYMETADATAKEY__ACTIVITYTYPE",
    "Z_DKDIGITALHEALTHMETADATAKEY__WEBDOMAIN",
    "Z_DKNOTIFICATIONUSAGEMETADATAKEY__BUNDLEID",
    "Z_DKNOTIFICATIONUSAGEMETADATAKEY__IDENTIFIER",
    "Z_DKBLUETOOTHMETADATAKEY__NAME",
    "Z_DKBLUETOOTHMETADATAKEY__ADDRESS",
    "Z_DKBLUETOOTHMETADATAKEY__DEVICETYPE",
    "Z_DKBLUETOOTHMETADATAKEY__BATTERYLEVELHEADPHONELEFT",
    "Z_DKBLUETOOTHMETADATAKEY__BATTERYLEVELHEADPHONERIGHT",
    "Z_DKBLUETOOTHMETADATAKEY__BATTERYLEVELHEADPHONECASE",
    "Z_DKNOWPLAYINGMETADATAKEY__TITLE",
    "Z_DKNOWPLAYINGMETADATAKEY__ARTIST",
    "Z_DKNOWPLAYINGMETADATAKEY__ALBUM",
    "Z_DKNOWPLAYINGMETADATAKEY__PLAYING",
)


def _format_duration(seconds: float | None) -> str:
    if seconds is None:
        return ""
    if seconds < 60:
        return f"{seconds:.0f} 秒" if seconds.is_integer() else f"{seconds:.1f} 秒"
    mins, secs = divmod(int(round(seconds)), 60)
    if mins < 60:
        return f"{mins} 分 {secs} 秒" if secs else f"{mins} 分"
    hours, mins = divmod(mins, 60)
    return f"{hours} 小時 {mins} 分"


def _stream_label(stream: str | None) -> str:
    if not stream:
        return ""
    if stream in _STREAM_LABELS:
        return _STREAM_LABELS[stream]
    if stream.startswith("/knowledge-sync-"):
        return "內部同步紀錄"
    return stream


def _build_summary(
    stream: str | None,
    value_str: Any,
    value_int: Any,
    duration_sec: float | None,
    meta: dict[str, Any],
) -> tuple[str, str, str]:
    """Build human-readable ``(summary, extra_detail, battery_text)`` for a knowledgeC row."""
    bt_name = meta.get("Z_DKBLUETOOTHMETADATAKEY__NAME")
    bt_addr = meta.get("Z_DKBLUETOOTHMETADATAKEY__ADDRESS")
    bt_left = meta.get("Z_DKBLUETOOTHMETADATAKEY__BATTERYLEVELHEADPHONELEFT")
    bt_right = meta.get("Z_DKBLUETOOTHMETADATAKEY__BATTERYLEVELHEADPHONERIGHT")
    bt_case = meta.get("Z_DKBLUETOOTHMETADATAKEY__BATTERYLEVELHEADPHONECASE")
    notif_bundle = meta.get("Z_DKNOTIFICATIONUSAGEMETADATAKEY__BUNDLEID")
    notif_id = meta.get("Z_DKNOTIFICATIONUSAGEMETADATAKEY__IDENTIFIER")
    np_title = meta.get("Z_DKNOWPLAYINGMETADATAKEY__TITLE")
    np_artist = meta.get("Z_DKNOWPLAYINGMETADATAKEY__ARTIST")
    url = meta.get("Z_DKSAFARIHISTORYMETADATAKEY__URL")
    title = meta.get("Z_DKSAFARIHISTORYMETADATAKEY__TITLE")

    battery_parts = []
    if bt_left is not None:
        battery_parts.append(f"L:{bt_left}%")
    if bt_right is not None:
        battery_parts.append(f"R:{bt_right}%")
    if bt_case is not None:
        battery_parts.append(f"盒:{bt_case}%")
    battery_text = " / ".join(battery_parts)

    if stream in ("/app/usage", "/app/inFocus"):
        dur_str = f"（{_format_duration(duration_sec)}）" if duration_sec is not None else ""
        app_name = short_bundle_name(str(value_str)) if value_str else "(未知 App)"
        return f"使用 {app_name}{dur_str}", "", battery_text
    if stream == "/display/isBacklit":
        state = "螢幕開啟" if value_int == 1 else ("螢幕關閉" if value_int == 0 else str(value_int))
        dur_str = f"（{_format_duration(duration_sec)}）" if duration_sec is not None else ""
        return f"{state}{dur_str}", "", battery_text
    if stream == "/device/isLocked":
        state = "已鎖定" if value_int == 1 else ("已解鎖" if value_int == 0 else str(value_int))
        return state, "", battery_text
    if stream == "/notification/usage":
        app = notif_bundle or value_str or "(未知來源)"
        event_kind = f"動作: {value_str}" if value_str and value_str != notif_bundle else ""
        extra = " | ".join(p for p in (event_kind, str(notif_id) if notif_id else "") if p)
        return f"通知：{app}", extra, battery_text
    if stream == "/bluetooth/isConnected":
        state = "已連線" if value_int == 1 else ("已斷線" if value_int == 0 else "藍牙事件")
        label = bt_name or str(value_str or "(未知裝置)")
        extra = f"{bt_name or ''} ({bt_addr})".strip() if bt_addr else (bt_name or "")
        return f"{state}：{label}", extra, battery_text
    if stream == "/media/nowPlaying":
        parts = [str(p) for p in (np_title, np_artist) if p]
        return ("正在播放：" + " - ".join(parts)) if parts else f"媒體：{value_str or ''}", "", battery_text
    if stream == "/app/mediaUsage":
        dur_str = f"（{_format_duration(duration_sec)}）" if duration_sec is not None else ""
        app_name = short_bundle_name(str(value_str)) if value_str else ""
        return f"媒體 App：{app_name}{dur_str}", "", battery_text
    if url:
        return f"{title or url}", str(url), battery_text
    return str(value_str or value_int or ""), "", battery_text


def read_knowledgec(
    path: str | Path | None = None,
    limit: int = 5000,
    include_sync_streams: bool = False,
) -> ReadResult:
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

            selected_meta_cols: list[str] = []
            extra_meta: list[str] = []
            for col in _META_COLUMNS:
                if col in meta_cols:
                    selected_meta_cols.append(col)
                    extra_meta.append(f"ZSTRUCTUREDMETADATA.{col} AS meta_{col}")

            join_sql = (
                f"LEFT JOIN ZSTRUCTUREDMETADATA ON {fk_col} = ZSTRUCTUREDMETADATA.Z_PK"
                if has_meta and fk_col != "NULL"
                else ""
            )
            meta_select = (", " + ", ".join(extra_meta)) if extra_meta else ""
            where_sql = (
                ""
                if include_sync_streams
                else "WHERE ZOBJECT.ZSTREAMNAME NOT LIKE '/knowledge-sync-%'"
            )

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
                {where_sql}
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
                meta = {
                    col: r[f"meta_{col}"]
                    for col in selected_meta_cols
                    if f"meta_{col}" in row_keys and r[f"meta_{col}"] is not None
                }
                summary, extra_detail, battery_text = _build_summary(
                    r["stream_name"],
                    r["value_str"],
                    r["value_int"],
                    duration_sec,
                    meta,
                )

                rows.append(
                    {
                        "開始時間_UTC": start_utc,
                        "結束時間_UTC": end_utc,
                        "活動類型": _stream_label(r["stream_name"]),
                        "摘要": summary,
                        "持續秒數": duration_sec,
                        "App或值": r["value_str"],
                        "裝置或通知資訊": extra_detail or None,
                        "電量": battery_text or None,
                        "URL": meta.get("Z_DKSAFARIHISTORYMETADATAKEY__URL"),
                        "標題": meta.get("Z_DKSAFARIHISTORYMETADATAKEY__TITLE"),
                        "網域": meta.get("Z_DKDIGITALHEALTHMETADATAKEY__WEBDOMAIN"),
                        "活動詳情": meta.get("Z_DKAPPLICATIONACTIVITYMETADATAKEY__USERACTIVITYREQUIREDSTRING"),
                        "Stream": r["stream_name"],
                        "整數值": r["value_int"],
                        "Z_PK": r["z_pk"],
                        "ZUUID": r["z_uuid"],
                        "原始CoreData開始時間": raw_start,
                        "原始CoreData結束時間": r["end_date"],
                    }
                )
            return build_ok_result(desc, target, rows, copy_info=copy_info)
    except Exception as exc:  # noqa: BLE001
        return build_error_result(desc, target, exc)
