"""macOS Unified Logs reader using read-only ``log show`` command (no shell=True)."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from datetime import datetime, timezone
from typing import Any, Literal

from core.models import ReadResult, ScanResult, SourceDescriptor
from parsers.common import build_error_result, build_ok_result, format_utc_iso

_ALLOWED_LAST_RE = re.compile(r"^\d+[smhd]$")
_ALLOWED_PROCESS_RE = re.compile(r"[A-Za-z0-9._ -]{1,128}")

FilterMode = Literal["security", "errors", "all"]

# Hardcoded safe predicates focusing on actionable events instead of drowning
# in kernel Wi-Fi p2p and bluetoothd audio chatter.
_PREDICATE_MODES: dict[str, str | None] = {
    "security": (
        '(messageType == error OR messageType == fault) OR '
        'process IN {"sudo", "sshd", "loginwindow", "authd", "securityd", "tccd", "syspolicyd", "Installer", "installer"} OR '
        '(subsystem == "com.apple.TCC" OR subsystem == "com.apple.securityd")'
    ),
    "errors": "(messageType == error OR messageType == fault)",
    "all": None,
}

_MODE_LABELS: dict[str, str] = {
    "security": "安全/權限/錯誤事件",
    "errors": "僅 Error / Fault",
    "all": "全部（未篩選）",
}


def _parse_log_timestamp_utc(raw_ts: str) -> str | None:
    if not raw_ts:
        return None
    text = raw_ts.strip()
    # macOS log show ndjson example: "2026-12-19 17:10:02.123456+0800"
    for fmt in ("%Y-%m-%d %H:%M:%S.%f%z", "%Y-%m-%d %H:%M:%S%z", "%Y-%m-%d %H:%M:%S.%f", "%Y-%m-%d %H:%M:%S"):
        try:
            dt = datetime.strptime(text, fmt)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return format_utc_iso(dt)
        except ValueError:
            continue
    return None


def get_source_descriptor() -> SourceDescriptor:
    """Return descriptor metadata for macOS Unified Logs via ``log show``."""
    return SourceDescriptor(
        os_type="macos",
        source_id="macos_unified_logs",
        name="Unified Logs (log show 系統日誌)",
        description="透過 macOS 內建唯讀指令 log show 查詢近期系統日誌（預設聚焦安全/權限/錯誤事件）。",
        default_paths=["/var/db/diagnostics"],
        supported_formats=["log show", ".tracev3"],
        requires_full_disk_access=False,
    )


def scan_default_paths() -> ScanResult:
    """Check whether ``log`` CLI tool is available on this system."""
    desc = get_source_descriptor()
    log_bin = shutil.which("log")
    if log_bin is None:
        return ScanResult(
            source_id=desc.source_id,
            source_name=desc.name,
            os_type="macos",
            found_paths=[],
            readable=False,
            status="unsupported",
            error="找不到 macOS log 指令。",
        )
    return ScanResult(
        source_id=desc.source_id,
        source_name=desc.name,
        os_type="macos",
        found_paths=[log_bin],
        readable=True,
        status="available",
        permission_note="使用唯讀 log show 查詢，不直接修改 /var/db/diagnostics。",
    )


def read_unified_logs(
    last_window: str = "15m",
    limit: int = 300,
    process_filter: str | None = None,
    filter_mode: FilterMode = "security",
) -> ReadResult:
    """Query recent Unified Logs with an allowlisted predicate and no ``shell=True``.

    Args:
        last_window: Relative time window accepted by ``log show`` (for example ``15m``).
        limit: Maximum number of parsed rows to return.
        process_filter: Optional process name restricted to safe filename-like characters.
        filter_mode: ``security`` (default), ``errors``, or ``all``.
    """
    desc = get_source_descriptor()
    log_bin = shutil.which("log")
    if log_bin is None:
        return build_error_result(
            desc,
            None,
            "找不到 macOS log 指令（僅支援 macOS）。",
            status_override="unsupported",
        )

    window = last_window.strip()
    if not _ALLOWED_LAST_RE.match(window):
        return build_error_result(
            desc,
            log_bin,
            f"無效的時間範圍參數：{window}（僅允許如 10m、1h、1d）。",
        )

    mode = str(filter_mode)
    if mode not in _PREDICATE_MODES:
        allowed = "、".join(
            f"{key}（{label}）" for key, label in _MODE_LABELS.items()
        )
        return build_error_result(desc, log_bin, f"無效的日誌篩選模式：{mode}；可用模式：{allowed}。")

    safe_limit = max(1, min(int(limit), 2000))
    cmd = [log_bin, "show", "--last", window, "--style", "ndjson"]
    predicates: list[str] = []
    base_predicate = _PREDICATE_MODES[mode]
    if base_predicate:
        predicates.append(f"({base_predicate})")

    if process_filter:
        clean_proc = process_filter.strip()
        if clean_proc and not _ALLOWED_PROCESS_RE.fullmatch(clean_proc):
            return build_error_result(
                desc,
                log_bin,
                "無效的程序篩選值；僅允許英數字、空格、點、底線與連字號。",
            )
        if clean_proc:
            predicates.append(f'process == "{clean_proc}"')

    if predicates:
        cmd.extend(["--predicate", " AND ".join(predicates)])

    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=20,
            shell=False,
            check=False,
        )
        if proc.returncode != 0 and not proc.stdout.strip():
            stderr = proc.stderr.strip() or f"exit code {proc.returncode}"
            if "permission" in stderr.lower() or "not permitted" in stderr.lower():
                return build_error_result(desc, log_bin, PermissionError(stderr))
            return build_error_result(desc, log_bin, stderr)

        rows: list[dict[str, Any]] = []
        warnings: list[str] = []
        invalid_timestamp_count = 0
        lines = proc.stdout.splitlines()
        for line in lines:
            text = line.strip()
            if not text or not text.startswith("{"):
                continue
            try:
                entry = json.loads(text)
            except json.JSONDecodeError:
                continue
            raw_timestamp = entry.get("timestamp")
            timestamp_utc = _parse_log_timestamp_utc(str(raw_timestamp or ""))
            if raw_timestamp and timestamp_utc is None:
                invalid_timestamp_count += 1
            process_image = entry.get("processImagePath")
            rows.append(
                {
                    "時間_UTC": timestamp_utc,
                    "原始時間": raw_timestamp,
                    "層級": entry.get("messageType", ""),
                    "程序": str(process_image).rsplit("/", 1)[-1]
                    if process_image
                    else "",
                    "PID": entry.get("processID"),
                    "Subsystem": entry.get("subsystem", ""),
                    "Category": entry.get("category", ""),
                    "訊息": (entry.get("eventMessage") or "")[:500],
                }
            )
            if len(rows) >= safe_limit:
                warnings.append(f"已達顯示上限 {safe_limit} 筆（可縮小時間範圍）。")
                break

        if invalid_timestamp_count:
            warnings.append(
                f"{invalid_timestamp_count} 筆日誌的原始時間無法轉換為 UTC，已保留原始值。"
            )
        return build_ok_result(
            desc,
            f"{log_bin} show --last {window}（篩選：{_MODE_LABELS[mode]}）",
            rows,
            warnings=warnings,
        )
    except subprocess.TimeoutExpired:
        return build_error_result(desc, log_bin, "log show 查詢逾時（20 秒），請縮短時間範圍。")
    except Exception as exc:  # noqa: BLE001
        return build_error_result(desc, log_bin, exc)
