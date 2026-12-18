"""Windows ActivitiesCache.db native reader."""

from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from pathlib import Path, PureWindowsPath
from typing import Any

from core.models import ReadResult, ScanResult, SourceDescriptor
from core.security import filetime_to_utc, open_sqlite_readonly_safe
from parsers.common import (
    build_error_result,
    build_ok_result,
    format_utc_iso,
    scan_candidate_paths,
)


def _default_cdp_dir() -> Path:
    local_app = os.environ.get("LOCALAPPDATA")
    if local_app:
        return Path(local_app) / "ConnectedDevicesPlatform"
    return Path.home() / "AppData" / "Local" / "ConnectedDevicesPlatform"


def get_source_descriptor() -> SourceDescriptor:
    """Return descriptor metadata for Windows ``ActivitiesCache.db``."""
    return SourceDescriptor(
        os_type="windows",
        source_id="windows_activities_cache",
        name="ActivitiesCache.db (活動時間軸)",
        description="Windows 應用程式與檔案活動紀錄（保留原始 AppId JSON 與 Payload）。",
        default_paths=[str(_default_cdp_dir())],
        supported_formats=[".db"],
        requires_admin=False,
    )


def _discover_dbs() -> list[Path]:
    root = _default_cdp_dir()
    if not root.is_dir():
        return []
    return sorted(root.rglob("ActivitiesCache.db"))


def scan_default_paths() -> ScanResult:
    """Scan ``%LOCALAPPDATA%\\ConnectedDevicesPlatform\\<account>\\ActivitiesCache.db``."""
    desc = get_source_descriptor()
    return scan_candidate_paths(desc, [], extra_glob_fn=_discover_dbs)


def _epoch_or_filetime_to_utc(raw_ts: Any) -> str | None:
    if raw_ts is None:
        return None
    try:
        val = float(raw_ts)
        if val > 1e14:
            return format_utc_iso(filetime_to_utc(int(val)))
        return format_utc_iso(datetime.fromtimestamp(val, tz=timezone.utc))
    except (OverflowError, OSError, TypeError, ValueError):
        return None


def _parse_app_id(raw: Any) -> tuple[str, str]:
    if raw is None:
        return "", ""
    text = str(raw).strip()
    candidate = text
    if text.startswith("[") or text.startswith("{"):
        try:
            loaded = json.loads(text)
            if isinstance(loaded, list) and loaded:
                for pref in ("windows_win32", "x_exe_path"):
                    match = next(
                        (
                            item
                            for item in loaded
                            if isinstance(item, dict) and item.get("platform") == pref and item.get("application")
                        ),
                        None,
                    )
                    if match:
                        candidate = str(match["application"])
                        break
                else:
                    first = next((i for i in loaded if isinstance(i, dict) and i.get("application")), None)
                    if first:
                        candidate = str(first["application"])
            elif isinstance(loaded, dict) and loaded.get("application"):
                candidate = str(loaded["application"])
        except (json.JSONDecodeError, TypeError):
            pass

    if "\\" in candidate:
        short = PureWindowsPath(candidate).name or candidate
    elif "/" in candidate:
        short = candidate.rsplit("/", 1)[-1] or candidate
    else:
        short = candidate
    return short, text


def read_activities_cache(path: str | Path | None = None, limit: int = 2000) -> ReadResult:
    """Read Windows ``ActivitiesCache.db`` strictly read-only into source-native rows."""
    desc = get_source_descriptor()
    safe_limit = max(1, min(int(limit), 20000))

    targets: list[Path]
    if path is not None:
        targets = [Path(path)]
    else:
        targets = _discover_dbs()
        if not targets:
            return build_error_result(
                desc,
                desc.default_paths[0],
                FileNotFoundError("找不到 ActivitiesCache.db"),
            )

    rows: list[dict[str, Any]] = []
    warnings: list[str] = []
    last_copy = None
    first_err: Exception | None = None

    for db_path in targets:
        try:
            with open_sqlite_readonly_safe(db_path) as (conn, copy_info):
                last_copy = copy_info or last_copy
                tables = {
                    r["name"]
                    for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
                }
                for tbl in [t for t in ("Activity", "ActivityOperation") if t in tables]:
                    cols = {r["name"] for r in conn.execute(f"PRAGMA table_info({tbl})").fetchall()}

                    def _col(name: str) -> str:
                        return name if name in cols else f"NULL AS {name}"

                    order_col = "StartTime" if "StartTime" in cols else ("LastModifiedTime" if "LastModifiedTime" in cols else "rowid")
                    sql = f"""
                        SELECT
                            {_col('Id')},
                            {_col('AppId')},
                            {_col('ActivityType')},
                            {_col('StartTime')},
                            {_col('EndTime')},
                            {_col('LastModifiedTime')},
                            {_col('Payload')},
                            {_col('ClipboardPayload')}
                        FROM {tbl}
                        ORDER BY {order_col} DESC
                        LIMIT ?
                    """
                    for r in conn.execute(sql, (safe_limit,)).fetchall():
                        short_app, raw_app = _parse_app_id(r["AppId"])
                        raw_payload = r["Payload"]
                        payload_str = (
                            raw_payload.decode("utf-8", errors="replace")
                            if isinstance(raw_payload, bytes)
                            else (str(raw_payload) if raw_payload is not None else "")
                        )
                        payload_obj: dict[str, Any] = {}
                        if payload_str.strip().startswith("{"):
                            try:
                                loaded = json.loads(payload_str)
                                if isinstance(loaded, dict):
                                    payload_obj = loaded
                            except json.JSONDecodeError:
                                pass

                        rows.append(
                            {
                                "開始時間_UTC": _epoch_or_filetime_to_utc(r["StartTime"]),
                                "結束時間_UTC": _epoch_or_filetime_to_utc(r["EndTime"]),
                                "最後修改時間_UTC": _epoch_or_filetime_to_utc(r["LastModifiedTime"]),
                                "應用程式": short_app,
                                "活動類型": r["ActivityType"],
                                "顯示文字": payload_obj.get("displayText", ""),
                                "內容URI": payload_obj.get("contentUri") or payload_obj.get("url") or "",
                                "啟用URI": payload_obj.get("activationUri", ""),
                                "檔案": payload_obj.get("file", ""),
                                "資料表": tbl,
                                "ActivityId": str(r["Id"]) if r["Id"] is not None else "",
                                "原始AppId": raw_app,
                                "原始Payload": payload_str[:1000],
                                "原始StartTime": r["StartTime"],
                                "來源資料庫": str(db_path),
                            }
                        )
        except Exception as exc:  # noqa: BLE001
            if first_err is None:
                first_err = exc
            warnings.append(f"{db_path}: {exc}")

    if rows:
        return build_ok_result(desc, str(targets[0]), rows, warnings=warnings, copy_info=last_copy)
    if first_err is not None:
        return build_error_result(desc, str(targets[0]), first_err, warnings=warnings)
    return build_ok_result(desc, str(targets[0]), [], warnings=warnings, copy_info=last_copy)
