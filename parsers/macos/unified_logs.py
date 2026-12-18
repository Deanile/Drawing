"""macOS Unified Logs reader using read-only ``log show`` command (no shell=True)."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from typing import Any

from core.models import ReadResult, ScanResult, SourceDescriptor
from parsers.common import build_error_result, build_ok_result

_ALLOWED_LAST_RE = re.compile(r"^\d+[smhd]$")


def get_source_descriptor() -> SourceDescriptor:
    """Return descriptor metadata for macOS Unified Logs via ``log show``."""
    return SourceDescriptor(
        os_type="macos",
        source_id="macos_unified_logs",
        name="Unified Logs (log show 系統日誌)",
        description="透過 macOS 內建唯讀指令 log show 查詢近期系統日誌（預設最近 15 分鐘）。",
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
) -> ReadResult:
    """Query recent macOS Unified Logs with strictly validated parameters and no ``shell=True``."""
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

    safe_limit = max(1, min(int(limit), 2000))
    cmd = [log_bin, "show", "--last", window, "--style", "ndjson"]
    if process_filter:
        clean_proc = re.sub(r"[^A-Za-z0-9._\- ]", "", process_filter).strip()
        if clean_proc:
            cmd.extend(["--predicate", f'process == "{clean_proc}"'])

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
        lines = proc.stdout.splitlines()
        for line in lines:
            text = line.strip()
            if not text or not text.startswith("{"):
                continue
            try:
                entry = json.loads(text)
            except json.JSONDecodeError:
                continue
            rows.append(
                {
                    "時間": entry.get("timestamp", ""),
                    "層級": entry.get("messageType", ""),
                    "程序": entry.get("processImagePath", "").rsplit("/", 1)[-1]
                    if entry.get("processImagePath")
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

        return build_ok_result(desc, f"{log_bin} show --last {window}", rows, warnings=warnings)
    except subprocess.TimeoutExpired:
        return build_error_result(desc, log_bin, "log show 查詢逾時（20 秒），請縮短時間範圍。")
    except Exception as exc:  # noqa: BLE001
        return build_error_result(desc, log_bin, exc)
