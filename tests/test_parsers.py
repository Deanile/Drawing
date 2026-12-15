"""Tests for cross-platform forensic detector and macOS/Windows/Linux parsers."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

from parsers import (
    detect_evidence_type,
    parse_evidence_file,
    parse_linux_auth_log,
    parse_linux_shell_history,
)
from sample_data.generate_mock_db import generate_all_mock_evidence


def test_generate_and_parse_all_mock_artifacts(tmp_path: Path) -> None:
    generated = generate_all_mock_evidence(tmp_path)

    # 1. macOS knowledgeC.db
    os_type, art_type, mac_events = parse_evidence_file(generated["macos_knowledgeC"])
    assert os_type == "macos"
    assert art_type == "knowledgeC"
    assert len(mac_events) >= 15
    assert all(ev.os_type == "macos" for ev in mac_events)
    assert all(ev.timestamp_utc.tzinfo == timezone.utc for ev in mac_events)
    assert any(ev.actor_or_app == "ru.keepcoder.Telegram" for ev in mac_events)
    assert any(ev.action == "unlocked" for ev in mac_events)
    assert any("url" in ev.details for ev in mac_events)

    # 2. Windows ActivitiesCache.db
    os_type, art_type, win_events = parse_evidence_file(generated["windows_activities"])
    assert os_type == "windows"
    assert art_type == "ActivitiesCache"
    assert len(win_events) >= 7
    assert all(ev.os_type == "windows" for ev in win_events)
    actors = {ev.actor_or_app for ev in win_events}
    assert "powershell.exe" in actors
    assert "7zFM.exe" in actors
    assert "Telegram.exe" in actors

    # 3. Linux auth.log
    os_type, art_type, auth_events = parse_evidence_file(generated["linux_auth_log"])
    assert os_type == "linux"
    assert art_type == "linux_auth_log"
    assert any(ev.action == "ssh_login_failed" for ev in auth_events)
    assert any(ev.action == "ssh_login_success" for ev in auth_events)
    assert any(ev.action == "sudo_exec" for ev in auth_events)

    # 4. Linux zsh_history
    os_type, art_type, zsh_events = parse_evidence_file(generated["linux_zsh_history"])
    assert os_type == "linux"
    assert art_type == "linux_shell_history"
    assert len(zsh_events) >= 8
    assert any(
        ev.details.get("command_args") == "history -c"
        and ev.details.get("sensitive_command") is True
        for ev in zsh_events
    )


def test_classic_syslog_and_bash_timestamp_history(tmp_path: Path) -> None:
    syslog_file = tmp_path / "classic_auth.log"
    syslog_file.write_text(
        "Dec 14 17:42:10 web-01 sshd[101]: Failed password for root from 203.0.113.5 port 44112 ssh2\n"
        "Dec 14 17:43:00 web-01 sudo: ops : TTY=pts/0 ; PWD=/home/ops ; USER=root ; COMMAND=/bin/cat /etc/passwd\n",
        encoding="utf-8",
    )
    detected_os, art_type = detect_evidence_type(syslog_file)
    assert detected_os == "linux"
    assert art_type == "linux_auth_log"

    syslog_events = parse_linux_auth_log(syslog_file, default_year=2026, tz_offset_hours=0)
    assert len(syslog_events) == 2
    assert syslog_events[0].timestamp_utc == datetime(2026, 12, 14, 17, 42, 10, tzinfo=timezone.utc)
    assert syslog_events[0].details["source_ip"] == "203.0.113.5"
    assert syslog_events[1].action == "sudo_exec"

    bash_file = tmp_path / "mock_bash_history"
    bash_file.write_text(
        "#1765734000\nls -la /var/www\n#1765734060\ntar -czf /tmp/dump.tar.gz /var/www\n",
        encoding="utf-8",
    )
    detected_os, art_type = detect_evidence_type(bash_file)
    assert detected_os == "linux"
    assert art_type == "linux_shell_history"

    bash_events = parse_linux_shell_history(bash_file)
    assert len(bash_events) == 2
    assert bash_events[0].actor_or_app == "ls"
    assert bash_events[1].details["sensitive_command"] is True
