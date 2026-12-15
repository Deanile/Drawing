"""macOS knowledgeC.db forensic parser."""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any

from core.models import EventCategory, UnifiedEvent
from core.security import coredata_to_utc, open_sqlite_readonly


def _get_table_columns(conn: Any, table_name: str) -> set[str]:
    rows = conn.execute(f"PRAGMA table_info({table_name})").fetchall()
    return {row["name"] for row in rows}


def _make_event_id(source: str, row_pk: Any, stream: str, raw_ts: Any) -> str:
    seed = f"macos|{source}|{row_pk}|{stream}|{raw_ts}"
    return hashlib.sha256(seed.encode("utf-8")).hexdigest()[:24]


def _classify_stream(
    stream_name: str, value_str: str | None, value_int: int | None
) -> tuple[EventCategory, str, str]:
    stream_lower = stream_name.lower()

    if stream_lower == "/app/usage":
        actor = value_str or "unknown_app"
        return "app_usage", actor, "foreground_usage"

    if stream_lower in ("/app/intents", "/safari/history", "/app/webusage"):
        actor = value_str or "com.apple.Safari"
        return "file_or_web", actor, "app_intent"

    if stream_lower == "/device/islocked":
        action = "locked" if value_int == 1 else "unlocked"
        return "device_state", "macOS Device", action

    if stream_lower == "/display/isbacklit":
        action = "screen_backlit" if value_int == 1 else "screen_dimmed"
        return "device_state", "macOS Display", action

    actor = value_str or stream_name
    return "app_usage", actor, "activity_recorded"


def parse_macos_knowledgec(file_path: str | Path) -> list[UnifiedEvent]:
    """Parse a macOS ``knowledgeC.db`` copy in read-only URI mode into UnifiedEvents."""
    conn = open_sqlite_readonly(file_path)
    source_name = Path(file_path).name
    events: list[UnifiedEvent] = []

    try:
        zobj_cols = _get_table_columns(conn, "ZOBJECT")
        meta_cols = _get_table_columns(conn, "ZSTRUCTUREDMETADATA")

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

        extra_meta_selects: list[str] = []
        optional_meta_fields = (
            "Z_DKSAFARIHISTORYMETADATAKEY__URL",
            "Z_DKSAFARIHISTORYMETADATAKEY__TITLE",
            "Z_DKAPPLICATIONACTIVITYMETADATAKEY__USERACTIVITYREQUIREDSTRING",
            "Z_DKAPPLICATIONACTIVITYMETADATAKEY__ACTIVITYTYPE",
            "Z_DKDIGITALHEALTHMETADATAKEY__WEBDOMAIN",
            "ZMETADATAHASH",
        )
        for col in optional_meta_fields:
            if col in meta_cols:
                extra_meta_selects.append(f"ZSTRUCTUREDMETADATA.{col} AS meta_{col}")

        meta_sql = ", ".join(extra_meta_selects)
        if meta_sql:
            meta_sql = ", " + meta_sql

        sql = f"""
            SELECT
                ZOBJECT.Z_PK AS z_pk,
                ZOBJECT.ZSTREAMNAME AS stream_name,
                {val_str_col} AS value_str,
                {int_col} AS value_int,
                {start_col} AS start_date,
                {end_col} AS end_date,
                {create_col} AS creation_date
                {meta_sql}
            FROM ZOBJECT
            LEFT JOIN ZSTRUCTUREDMETADATA
                ON {fk_col} = ZSTRUCTUREDMETADATA.Z_PK
            ORDER BY COALESCE({start_col}, {create_col}) ASC
        """

        rows = conn.execute(sql).fetchall()
        for row in rows:
            raw_start = row["start_date"] if row["start_date"] is not None else row["creation_date"]
            if raw_start is None:
                continue

            stream_name = row["stream_name"] or "/unknown"
            value_str = row["value_str"]
            value_int = row["value_int"]
            ts_utc = coredata_to_utc(raw_start)

            duration_seconds: float | None = None
            if row["start_date"] is not None and row["end_date"] is not None:
                diff = float(row["end_date"]) - float(row["start_date"])
                if diff >= 0:
                    duration_seconds = round(diff, 3)

            category, actor_or_app, action = _classify_stream(
                stream_name, value_str, value_int
            )

            details: dict[str, Any] = {
                "stream_name": stream_name,
                "coredata_start": raw_start,
            }
            if duration_seconds is not None:
                details["duration_seconds"] = duration_seconds
            if value_int is not None:
                details["value_integer"] = value_int

            row_keys = set(row.keys())
            if "meta_Z_DKSAFARIHISTORYMETADATAKEY__URL" in row_keys and row["meta_Z_DKSAFARIHISTORYMETADATAKEY__URL"]:
                details["url"] = row["meta_Z_DKSAFARIHISTORYMETADATAKEY__URL"]
            if "meta_Z_DKSAFARIHISTORYMETADATAKEY__TITLE" in row_keys and row["meta_Z_DKSAFARIHISTORYMETADATAKEY__TITLE"]:
                details["title"] = row["meta_Z_DKSAFARIHISTORYMETADATAKEY__TITLE"]
            if (
                "meta_Z_DKAPPLICATIONACTIVITYMETADATAKEY__USERACTIVITYREQUIREDSTRING" in row_keys
                and row["meta_Z_DKAPPLICATIONACTIVITYMETADATAKEY__USERACTIVITYREQUIREDSTRING"]
            ):
                details["activity_detail"] = row[
                    "meta_Z_DKAPPLICATIONACTIVITYMETADATAKEY__USERACTIVITYREQUIREDSTRING"
                ]
            if (
                "meta_Z_DKDIGITALHEALTHMETADATAKEY__WEBDOMAIN" in row_keys
                and row["meta_Z_DKDIGITALHEALTHMETADATAKEY__WEBDOMAIN"]
            ):
                details["web_domain"] = row["meta_Z_DKDIGITALHEALTHMETADATAKEY__WEBDOMAIN"]

            events.append(
                UnifiedEvent(
                    event_id=_make_event_id(source_name, row["z_pk"], stream_name, raw_start),
                    timestamp_utc=ts_utc,
                    os_type="macos",
                    artifact_source=source_name,
                    event_category=category,
                    actor_or_app=actor_or_app,
                    action=action,
                    details=details,
                )
            )
    finally:
        conn.close()

    return events
