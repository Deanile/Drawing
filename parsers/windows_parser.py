"""Windows ActivitiesCache.db forensic parser."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path, PureWindowsPath
from typing import Any

from core.models import EventCategory, UnifiedEvent
from core.security import open_sqlite_readonly


def _epoch_to_utc(raw_ts: int | float) -> datetime:
    """Convert Unix seconds (or Windows FILETIME if > 10^14) to UTC datetime."""
    val = float(raw_ts)
    if val > 1e14:
        unix_ts = (val - 116444736000000000.0) / 10_000_000.0
        return datetime.fromtimestamp(unix_ts, tz=timezone.utc)
    return datetime.fromtimestamp(val, tz=timezone.utc)


def _extract_app_name(raw_app_id: Any) -> tuple[str, str | None]:
    """Parse Windows ActivitiesCache AppId JSON/string into (short_app_name, full_app_id)."""
    if raw_app_id is None:
        return "unknown_windows_app", None

    candidate: str = ""
    if isinstance(raw_app_id, str):
        stripped = raw_app_id.strip()
        if stripped.startswith("[") or stripped.startswith("{"):
            try:
                parsed = json.loads(stripped)
                if isinstance(parsed, list) and parsed:
                    preferred = next(
                        (
                            item
                            for item in parsed
                            if isinstance(item, dict)
                            and item.get("platform") in ("windows_win32", "x_exe_path")
                            and item.get("application")
                        ),
                        None,
                    )
                    first_dict = next(
                        (item for item in parsed if isinstance(item, dict) and item.get("application")),
                        None,
                    )
                    chosen = preferred or first_dict
                    if chosen:
                        candidate = str(chosen["application"])
                elif isinstance(parsed, dict) and parsed.get("application"):
                    candidate = str(parsed["application"])
            except (json.JSONDecodeError, TypeError):
                candidate = stripped
        else:
            candidate = stripped
    else:
        candidate = str(raw_app_id)

    if not candidate:
        return "unknown_windows_app", None

    # Handle both Windows backslashes and POSIX slashes regardless of host OS.
    if "\\" in candidate:
        short_name = PureWindowsPath(candidate).name or candidate
    elif "/" in candidate:
        short_name = candidate.rsplit("/", 1)[-1] or candidate
    else:
        short_name = candidate

    return short_name, candidate


def _safe_json_loads(raw_payload: Any) -> dict[str, Any]:
    if not raw_payload:
        return {}
    if isinstance(raw_payload, bytes):
        raw_payload = raw_payload.decode("utf-8", errors="replace")
    if isinstance(raw_payload, str):
        try:
            loaded = json.loads(raw_payload)
            if isinstance(loaded, dict):
                return loaded
            return {"raw_payload": loaded}
        except (json.JSONDecodeError, TypeError):
            return {"raw_payload_text": raw_payload[:500]}
    if isinstance(raw_payload, dict):
        return raw_payload
    return {}


def _classify_windows_activity(
    app_name: str, payload_dict: dict[str, Any], clipboard_dict: dict[str, Any]
) -> tuple[EventCategory, str]:
    lowered_app = app_name.lower()
    has_uri = bool(payload_dict.get("contentUri") or payload_dict.get("activationUri") or payload_dict.get("url"))
    has_file = bool(payload_dict.get("file") or payload_dict.get("target_file"))

    if clipboard_dict:
        return "file_or_web", "clipboard_activity"
    if has_uri or has_file:
        return "file_or_web", "file_or_web_access"
    if any(shell in lowered_app for shell in ("powershell", "cmd.exe", "pwsh", "wt.exe")):
        return "app_usage", "foreground_usage"
    return "app_usage", "foreground_usage"


def parse_windows_activities(file_path: str | Path) -> list[UnifiedEvent]:
    """Parse a Windows ``ActivitiesCache.db`` copy in read-only URI mode into UnifiedEvents."""
    conn = open_sqlite_readonly(file_path)
    source_name = Path(file_path).name
    events: list[UnifiedEvent] = []
    seen_ids: set[str] = set()

    try:
        tables = {
            row["name"]
            for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            ).fetchall()
        }

        target_tables = [t for t in ("Activity", "ActivityOperation") if t in tables]
        for table_name in target_tables:
            cols = {
                row["name"]
                for row in conn.execute(f"PRAGMA table_info({table_name})").fetchall()
            }
            id_expr = "Id" if "Id" in cols else "rowid"
            app_id_expr = "AppId" if "AppId" in cols else "NULL"
            start_expr = "StartTime" if "StartTime" in cols else "LastModifiedTime"
            end_expr = "EndTime" if "EndTime" in cols else "NULL"
            last_mod_expr = "LastModifiedTime" if "LastModifiedTime" in cols else "NULL"
            type_expr = "ActivityType" if "ActivityType" in cols else "NULL"
            payload_expr = "Payload" if "Payload" in cols else "NULL"
            clip_expr = "ClipboardPayload" if "ClipboardPayload" in cols else "NULL"

            sql = f"""
                SELECT
                    {id_expr} AS row_id,
                    {app_id_expr} AS app_id,
                    {type_expr} AS activity_type,
                    {start_expr} AS start_time,
                    {end_expr} AS end_time,
                    {last_mod_expr} AS last_modified,
                    {payload_expr} AS payload,
                    {clip_expr} AS clipboard_payload
                FROM {table_name}
                ORDER BY COALESCE({start_expr}, {last_mod_expr}) ASC
            """

            for row in conn.execute(sql).fetchall():
                raw_start = row["start_time"] if row["start_time"] is not None else row["last_modified"]
                if raw_start is None:
                    continue

                raw_id = str(row["row_id"])
                if raw_id in seen_ids:
                    continue
                seen_ids.add(raw_id)

                app_name, full_app_path = _extract_app_name(row["app_id"])
                payload_dict = _safe_json_loads(row["payload"])
                clipboard_dict = _safe_json_loads(row["clipboard_payload"])
                category, action = _classify_windows_activity(
                    app_name, payload_dict, clipboard_dict
                )

                ts_utc = _epoch_to_utc(raw_start)
                details: dict[str, Any] = {
                    "source_table": table_name,
                }
                if full_app_path:
                    details["app_id_raw"] = full_app_path
                if row["activity_type"] is not None:
                    details["activity_type"] = row["activity_type"]
                if row["end_time"] is not None and row["start_time"] is not None:
                    dur = float(row["end_time"]) - float(row["start_time"])
                    if dur > 1e10:
                        dur = dur / 10_000_000.0
                    if dur >= 0:
                        details["duration_seconds"] = round(dur, 3)

                for key in (
                    "displayText",
                    "description",
                    "contentUri",
                    "activationUri",
                    "url",
                    "file",
                    "command_args",
                ):
                    if key in payload_dict and payload_dict[key]:
                        details[key] = payload_dict[key]

                if clipboard_dict:
                    details["clipboard"] = clipboard_dict

                event_id = hashlib.sha256(
                    f"windows|{source_name}|{raw_id}|{raw_start}".encode("utf-8")
                ).hexdigest()[:24]

                events.append(
                    UnifiedEvent(
                        event_id=event_id,
                        timestamp_utc=ts_utc,
                        os_type="windows",
                        artifact_source=source_name,
                        event_category=category,
                        actor_or_app=app_name,
                        action=action,
                        details=details,
                    )
                )
    finally:
        conn.close()

    return events
