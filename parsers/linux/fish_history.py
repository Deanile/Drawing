"""Read-only parser for Fish shell's YAML-like ``fish_history`` file."""

from __future__ import annotations

import os
import shlex
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from core.models import ReadResult, ScanResult, SourceDescriptor
from core.security import open_file_readonly_safe
from parsers.common import build_error_result, build_ok_result, scan_candidate_paths


def _default_history_path() -> Path:
    """Return Fish's default history path, respecting an absolute XDG data home."""
    xdg_data_home = os.environ.get("XDG_DATA_HOME", "")
    if xdg_data_home:
        candidate = Path(xdg_data_home).expanduser()
        if candidate.is_absolute():
            return candidate / "fish" / "fish_history"
    return Path.home() / ".local" / "share" / "fish" / "fish_history"


def get_source_descriptor() -> SourceDescriptor:
    """Describe the current user's Fish command-history source."""
    return SourceDescriptor(
        os_type="linux",
        source_id="linux_fish_history",
        name="Fish History (fish_history)",
        description=(
            "唯讀讀取 Fish 指令、時間與關聯路徑；指令內容可能包含敏感資訊。"
        ),
        default_paths=[str(_default_history_path())],
        supported_formats=["fish_history"],
        requires_admin=False,
    )


def scan_default_paths() -> ScanResult:
    """Check whether the default Fish history file exists and is readable."""
    desc = get_source_descriptor()
    return scan_candidate_paths(desc, [Path(path) for path in desc.default_paths])


def _unescape_fish_value(value: str) -> str:
    """Decode Fish's on-disk escapes for backslashes and embedded newlines."""
    decoded: list[str] = []
    index = 0
    while index < len(value):
        if value[index] == "\\" and index + 1 < len(value):
            next_char = value[index + 1]
            if next_char == "\\":
                decoded.append("\\")
                index += 2
                continue
            if next_char == "n":
                decoded.append("\n")
                index += 2
                continue
        decoded.append(value[index])
        index += 1
    return "".join(decoded)


def _parse_fish_history_text(text: str) -> tuple[list[dict[str, Any]], list[str]]:
    """Parse Fish 2.0+ history records without evaluating command contents."""
    entries: list[dict[str, Any]] = []
    warnings: list[str] = []
    current: dict[str, Any] | None = None
    list_key: str | None = None
    list_indent = 0

    for line_number, line in enumerate(text.splitlines(), start=1):
        if line.startswith("- cmd"):
            if current is not None:
                entries.append(current)
            if not line.startswith("- cmd:"):
                warnings.append(f"第 {line_number} 行的 Fish history 記錄格式無效，已略過。")
                current = None
                list_key = None
                continue
            _, raw_command = line[2:].split(":", 1)
            current = {
                "command": _unescape_fish_value(raw_command.lstrip()),
                "when": None,
                "added_when": None,
                "paths": [],
                "metadata": {},
            }
            list_key = None
            continue

        if current is None or not line.strip():
            continue

        indent = len(line) - len(line.lstrip(" "))
        field_text = line[indent:]
        if list_key is not None and indent > list_indent:
            if field_text.startswith("- "):
                current[list_key].append(_unescape_fish_value(field_text[2:].lstrip()))
                continue
        list_key = None

        if indent == 0 or ":" not in field_text:
            if field_text.startswith(("%", "---", "...")):
                continue
            warnings.append(f"第 {line_number} 行的 Fish history 欄位無法解析，已略過。")
            continue

        key, raw_value = field_text.split(":", 1)
        key = key.strip()
        value = _unescape_fish_value(raw_value.lstrip())
        if key == "paths":
            if value:
                current["paths"].append(value)
            else:
                list_key = "paths"
                list_indent = indent
        elif key in ("when", "added_when"):
            if value:
                try:
                    current[key] = int(value)
                except ValueError:
                    warnings.append(
                        f"第 {line_number} 行的 Fish history 時間戳無效，已保留為空。"
                    )
        elif key == "cwd":
            current["cwd"] = value
        else:
            current["metadata"][key] = value

    if current is not None:
        entries.append(current)
    return entries, warnings


def _format_unix_utc(timestamp: int | None) -> str | None:
    if timestamp is None:
        return None
    try:
        return datetime.fromtimestamp(timestamp, tz=timezone.utc).isoformat()
    except (OverflowError, OSError, ValueError):
        return None


def _base_command(command: str) -> str:
    try:
        tokens = shlex.split(command, posix=True)
    except ValueError:
        tokens = command.strip().split(maxsplit=1)
    return Path(tokens[0]).name if tokens else ""


def read_fish_history(
    path: str | Path | None = None,
    limit: int = 2000,
) -> ReadResult:
    """Read Fish history entries in read-only mode into source-native rows.

    Args:
        path: Optional Fish history file. Defaults to ``$XDG_DATA_HOME/fish/fish_history``
            or ``~/.local/share/fish/fish_history``.
        limit: Maximum number of most recently stored entries to return.
    """
    desc = get_source_descriptor()
    target = Path(path).expanduser() if path is not None else Path(desc.default_paths[0])

    try:
        safe_limit = max(1, min(int(limit), 20000))
        with open_file_readonly_safe(target) as (readable_path, copy_info):
            text = readable_path.read_text(encoding="utf-8", errors="replace")

        entries, warnings = _parse_fish_history_text(text)
        rows: list[dict[str, Any]] = []
        for entry in entries[-safe_limit:]:
            command = entry["command"]
            rows.append(
                {
                    "時間_UTC": _format_unix_utc(entry["when"]),
                    "原始時間_Unix": entry["when"],
                    "首次加入時間_UTC": _format_unix_utc(entry["added_when"]),
                    "原始首次加入時間_Unix": entry["added_when"],
                    "基礎指令": _base_command(command),
                    "完整指令": command,
                    "關聯路徑": entry["paths"],
                    "工作目錄": entry.get("cwd", ""),
                    "其他Fish欄位": entry["metadata"],
                    "來源檔案": str(target),
                }
            )
        return build_ok_result(desc, target, rows, warnings=warnings, copy_info=copy_info)
    except Exception as exc:  # noqa: BLE001
        return build_error_result(desc, target, exc)


__all__ = ["get_source_descriptor", "read_fish_history", "scan_default_paths"]
