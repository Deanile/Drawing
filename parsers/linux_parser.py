"""Linux auth.log and shell history (.zsh_history / .bash_history) parsers."""

from __future__ import annotations

import hashlib
import re
import shlex
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from core.models import UnifiedEvent
from core.security import validate_evidence_path

_MONTHS = {
    "Jan": 1,
    "Feb": 2,
    "Mar": 3,
    "Apr": 4,
    "May": 5,
    "Jun": 6,
    "Jul": 7,
    "Aug": 8,
    "Sep": 9,
    "Oct": 10,
    "Nov": 11,
    "Dec": 12,
}

_SYSLOG_LINE_RE = re.compile(
    r"^(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+(\d{1,2})\s+(\d{2}:\d{2}:\d{2})\s+(\S+)\s+([^:\[]+)(?:\[(\d+)\])?:\s*(.*)$"
)
_ISO_LINE_RE = re.compile(
    r"^(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+(\S+)\s+([^:\[]+)(?:\[(\d+)\])?:\s*(.*)$"
)

_SSH_FAILED_RE = re.compile(
    r"Failed\s+\S+\s+for\s+(invalid user\s+)?(\S+)\s+from\s+(\S+)\s+port\s+(\d+)"
)
_SSH_ACCEPTED_RE = re.compile(
    r"Accepted\s+(\S+)\s+for\s+(\S+)\s+from\s+(\S+)\s+port\s+(\d+)"
)
_SSH_INVALID_USER_RE = re.compile(
    r"Invalid user\s+(\S+)\s+from\s+(\S+)(?:\s+port\s+(\d+))?"
)
_SUDO_RE = re.compile(
    r"^\s*(\S+)\s*:\s*(?:.*?;\s*)?(?:TTY=([^;\s]+)\s*;\s*)?(?:PWD=([^;]+?)\s*;\s*)?(?:USER=([^;\s]+)\s*;\s*)?COMMAND=(.+)$"
)

_ZSH_EXTENDED_RE = re.compile(r"^:\s*(\d{9,12}):(\d+);(.*)$")
_BASH_TS_RE = re.compile(r"^#(\d{9,12})\s*$")

_SENSITIVE_CMD_KEYWORDS: tuple[str, ...] = (
    "tar",
    "zip",
    "7z",
    "scp",
    "rsync",
    "curl",
    "wget",
    "nc ",
    "ncat",
    "history -c",
    "rm -rf",
    "base64",
    "openssl",
    "chmod",
    "sudo",
)


def _make_linux_event_id(source: str, line_no: int, ts_iso: str, summary: str) -> str:
    seed = f"linux|{source}|{line_no}|{ts_iso}|{summary}"
    return hashlib.sha256(seed.encode("utf-8")).hexdigest()[:24]


def _parse_syslog_timestamp(
    month_abbr: str,
    day_str: str,
    time_str: str,
    year: int,
    tz_offset_hours: int,
) -> datetime:
    month = _MONTHS[month_abbr]
    day = int(day_str)
    hour, minute, second = (int(part) for part in time_str.split(":"))
    tz = timezone(timedelta(hours=tz_offset_hours))
    local_dt = datetime(year, month, day, hour, minute, second, tzinfo=tz)
    return local_dt.astimezone(timezone.utc)


def _parse_iso_timestamp(raw_iso: str) -> datetime:
    normalized = raw_iso.strip()
    if normalized.endswith("Z"):
        normalized = normalized[:-1] + "+00:00"
    dt = datetime.fromisoformat(normalized)
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def parse_linux_auth_log(
    file_path: str | Path,
    default_year: int | None = None,
    tz_offset_hours: int = 0,
) -> list[UnifiedEvent]:
    """Parse Linux ``auth.log`` / ``secure`` into UnifiedEvents (SSH & sudo)."""
    resolved = validate_evidence_path(file_path)
    source_name = resolved.name
    year = default_year or datetime.now(timezone.utc).year
    events: list[UnifiedEvent] = []

    text = resolved.read_text(encoding="utf-8", errors="replace")
    for line_no, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.strip()
        if not line:
            continue

        ts_utc: datetime | None = None
        host = ""
        service = ""
        pid: str | None = None
        message = ""

        iso_match = _ISO_LINE_RE.match(line)
        if iso_match:
            raw_iso, host, service, pid, message = iso_match.groups()
            ts_utc = _parse_iso_timestamp(raw_iso)
        else:
            sys_match = _SYSLOG_LINE_RE.match(line)
            if sys_match:
                mon, day, tod, host, service, pid, message = sys_match.groups()
                ts_utc = _parse_syslog_timestamp(mon, day, tod, year, tz_offset_hours)

        if ts_utc is None:
            continue

        service_clean = service.strip()
        ts_iso = ts_utc.isoformat()

        if service_clean.startswith("sshd"):
            failed_m = _SSH_FAILED_RE.search(message)
            if failed_m:
                invalid_prefix, user, src_ip, port = failed_m.groups()
                details: dict[str, Any] = {
                    "host": host,
                    "service": service_clean,
                    "source_ip": src_ip,
                    "port": int(port),
                    "invalid_user": bool(invalid_prefix),
                    "raw_message": message,
                }
                if pid:
                    details["pid"] = int(pid)
                events.append(
                    UnifiedEvent(
                        event_id=_make_linux_event_id(source_name, line_no, ts_iso, user),
                        timestamp_utc=ts_utc,
                        os_type="linux",
                        artifact_source=source_name,
                        event_category="auth_event",
                        actor_or_app=user,
                        action="ssh_login_failed",
                        details=details,
                    )
                )
                continue

            accepted_m = _SSH_ACCEPTED_RE.search(message)
            if accepted_m:
                auth_method, user, src_ip, port = accepted_m.groups()
                details = {
                    "host": host,
                    "service": service_clean,
                    "auth_method": auth_method,
                    "source_ip": src_ip,
                    "port": int(port),
                    "raw_message": message,
                }
                if pid:
                    details["pid"] = int(pid)
                events.append(
                    UnifiedEvent(
                        event_id=_make_linux_event_id(source_name, line_no, ts_iso, user),
                        timestamp_utc=ts_utc,
                        os_type="linux",
                        artifact_source=source_name,
                        event_category="auth_event",
                        actor_or_app=user,
                        action="ssh_login_success",
                        details=details,
                    )
                )
                continue

            invalid_m = _SSH_INVALID_USER_RE.search(message)
            if invalid_m:
                user, src_ip, port = invalid_m.groups()
                details = {
                    "host": host,
                    "service": service_clean,
                    "source_ip": src_ip,
                    "invalid_user": True,
                    "raw_message": message,
                }
                if port:
                    details["port"] = int(port)
                events.append(
                    UnifiedEvent(
                        event_id=_make_linux_event_id(source_name, line_no, ts_iso, user),
                        timestamp_utc=ts_utc,
                        os_type="linux",
                        artifact_source=source_name,
                        event_category="auth_event",
                        actor_or_app=user,
                        action="ssh_invalid_user",
                        details=details,
                    )
                )
                continue

        if service_clean.startswith("sudo"):
            sudo_m = _SUDO_RE.match(message)
            if sudo_m:
                invoking_user, tty, pwd, target_user, command = sudo_m.groups()
                details = {
                    "host": host,
                    "service": service_clean,
                    "command_args": command.strip(),
                    "target_user": target_user or "root",
                }
                if tty:
                    details["tty"] = tty
                if pwd:
                    details["pwd"] = pwd.strip()
                events.append(
                    UnifiedEvent(
                        event_id=_make_linux_event_id(
                            source_name, line_no, ts_iso, command.strip()
                        ),
                        timestamp_utc=ts_utc,
                        os_type="linux",
                        artifact_source=source_name,
                        event_category="command_exec",
                        actor_or_app=invoking_user,
                        action="sudo_exec",
                        details=details,
                    )
                )

    return events


def _extract_base_command(command: str) -> str:
    stripped = command.strip()
    if not stripped:
        return "unknown_cmd"
    try:
        tokens = shlex.split(stripped)
        if not tokens:
            return stripped.split()[0]
        if tokens[0] == "sudo" and len(tokens) > 1:
            return f"sudo {Path(tokens[1]).name}"
        return Path(tokens[0]).name
    except ValueError:
        return stripped.split()[0]


def _is_sensitive_command(command: str) -> bool:
    lowered = command.lower()
    return any(kw in lowered for kw in _SENSITIVE_CMD_KEYWORDS)


def parse_linux_shell_history(file_path: str | Path) -> list[UnifiedEvent]:
    """Parse Zsh extended history (``: <epoch>:<elapsed>;<cmd>``) and Bash ``#<epoch>`` history."""
    resolved = validate_evidence_path(file_path)
    source_name = resolved.name
    events: list[UnifiedEvent] = []

    lines = resolved.read_text(encoding="utf-8", errors="replace").splitlines()
    idx = 0
    while idx < len(lines):
        line = lines[idx].strip()
        line_no = idx + 1
        idx += 1
        if not line:
            continue

        zsh_m = _ZSH_EXTENDED_RE.match(line)
        if zsh_m:
            epoch_str, elapsed_str, command = zsh_m.groups()
            cmd_clean = command.strip()
            ts_utc = datetime.fromtimestamp(int(epoch_str), tz=timezone.utc)
            events.append(
                UnifiedEvent(
                    event_id=_make_linux_event_id(
                        source_name, line_no, ts_utc.isoformat(), cmd_clean
                    ),
                    timestamp_utc=ts_utc,
                    os_type="linux",
                    artifact_source=source_name,
                    event_category="command_exec",
                    actor_or_app=_extract_base_command(cmd_clean),
                    action="shell_command",
                    details={
                        "shell": "zsh",
                        "command_args": cmd_clean,
                        "elapsed_seconds": int(elapsed_str),
                        "sensitive_command": _is_sensitive_command(cmd_clean),
                    },
                )
            )
            continue

        bash_m = _BASH_TS_RE.match(line)
        if bash_m and idx < len(lines):
            epoch_str = bash_m.group(1)
            cmd_clean = lines[idx].strip()
            idx += 1
            if not cmd_clean:
                continue
            ts_utc = datetime.fromtimestamp(int(epoch_str), tz=timezone.utc)
            events.append(
                UnifiedEvent(
                    event_id=_make_linux_event_id(
                        source_name, line_no, ts_utc.isoformat(), cmd_clean
                    ),
                    timestamp_utc=ts_utc,
                    os_type="linux",
                    artifact_source=source_name,
                    event_category="command_exec",
                    actor_or_app=_extract_base_command(cmd_clean),
                    action="shell_command",
                    details={
                        "shell": "bash",
                        "command_args": cmd_clean,
                        "sensitive_command": _is_sensitive_command(cmd_clean),
                    },
                )
            )

    return events
