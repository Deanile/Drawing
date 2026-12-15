"""Automatic forensic artifact type and OS detector."""

from __future__ import annotations

import re
from pathlib import Path

from core.models import OSType
from core.security import open_sqlite_readonly, validate_evidence_path

SQLITE_MAGIC_HEADER = b"SQLite format 3\x00"

_ZSH_HISTORY_RE = re.compile(r"^:\s*\d{9,12}:\d+;", re.MULTILINE)
_BASH_TIMESTAMP_RE = re.compile(r"^#\d{9,12}\s*$", re.MULTILINE)
_SYSLOG_PREFIX_RE = re.compile(
    r"^(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+\S+",
    re.MULTILINE,
)
_ISO_SYSLOG_PREFIX_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\s+\S+",
    re.MULTILINE,
)


def detect_evidence_type(file_path: str | Path) -> tuple[OSType, str]:
    """Identify the OS and artifact format of a forensic evidence file.

    Uses SQLite magic bytes + schema inspection for database artifacts and
    content signatures for plain-text Linux logs / shell history files.
    """
    resolved = validate_evidence_path(file_path)

    with resolved.open("rb") as handle:
        header = handle.read(len(SQLITE_MAGIC_HEADER))

    if header == SQLITE_MAGIC_HEADER:
        conn = open_sqlite_readonly(resolved)
        try:
            rows = conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            ).fetchall()
            tables = {row["name"] for row in rows}
        finally:
            conn.close()

        if {"ZOBJECT", "ZSTRUCTUREDMETADATA"}.issubset(tables):
            return "macos", "knowledgeC"
        if "Activity" in tables or "ActivityOperation" in tables:
            return "windows", "ActivitiesCache"

        raise ValueError(
            f"Unrecognized SQLite forensic schema in {resolved.name}. "
            f"Found tables: {sorted(tables)}"
        )

    sample = resolved.read_bytes()[:65536].decode("utf-8", errors="replace")

    if _ZSH_HISTORY_RE.search(sample) or _BASH_TIMESTAMP_RE.search(sample):
        return "linux", "linux_shell_history"

    if (
        "sshd[" in sample
        or "sudo:" in sample
        or _SYSLOG_PREFIX_RE.search(sample)
        or _ISO_SYSLOG_PREFIX_RE.search(sample)
    ):
        return "linux", "linux_auth_log"

    raise ValueError(
        f"Unable to identify forensic artifact type for {resolved.name}."
    )
