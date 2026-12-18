"""Cross-platform forensic artifact detection, native OS readers, and legacy parsers."""

from __future__ import annotations

from pathlib import Path

from core.models import UnifiedEvent
from parsers.detector import detect_evidence_type
from parsers.linux import LINUX_SOURCE_REGISTRY
from parsers.linux_parser import parse_linux_auth_log, parse_linux_shell_history
from parsers.macos import MACOS_SOURCE_REGISTRY
from parsers.macos_parser import parse_macos_knowledgec
from parsers.windows import WINDOWS_SOURCE_REGISTRY
from parsers.windows_parser import parse_windows_activities


def parse_evidence_file(
    file_path: str | Path,
    default_year: int | None = None,
    syslog_tz_offset_hours: int = 0,
) -> tuple[str, str, list[UnifiedEvent]]:
    """Auto-detect a forensic artifact's OS/type and parse it into UnifiedEvents (legacy).

    Returns:
        Tuple of ``(detected_os, artifact_type, events)``.
    """
    detected_os, artifact_type = detect_evidence_type(file_path)

    if artifact_type == "knowledgeC":
        events = parse_macos_knowledgec(file_path)
    elif artifact_type == "ActivitiesCache":
        events = parse_windows_activities(file_path)
    elif artifact_type == "linux_auth_log":
        events = parse_linux_auth_log(
            file_path,
            default_year=default_year,
            tz_offset_hours=syslog_tz_offset_hours,
        )
    elif artifact_type == "linux_shell_history":
        events = parse_linux_shell_history(file_path)
    else:
        raise ValueError(f"Unsupported artifact type: {artifact_type}")

    return detected_os, artifact_type, events


__all__ = [
    "LINUX_SOURCE_REGISTRY",
    "MACOS_SOURCE_REGISTRY",
    "WINDOWS_SOURCE_REGISTRY",
    "detect_evidence_type",
    "parse_evidence_file",
    "parse_linux_auth_log",
    "parse_linux_shell_history",
    "parse_macos_knowledgec",
    "parse_windows_activities",
]
