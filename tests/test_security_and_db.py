"""Tests for core security controls, read-only SQLite mounting, PII masking, and ForensicDatabase."""

from __future__ import annotations

import sqlite3
from datetime import datetime, timezone
from pathlib import Path

import pytest

from core.database import ForensicDatabase
from core.models import EvidenceMetadata, UnifiedEvent
from core.security import (
    COREDATA_EPOCH_OFFSET,
    compute_file_hashes,
    coredata_to_utc,
    mask_pii_data,
    mask_pii_text,
    open_sqlite_readonly,
    validate_evidence_path,
)


def test_coredata_to_utc_conversion() -> None:
    # CoreData 0 == 2001-01-01T00:00:00Z (Unix 978307200)
    dt_zero = coredata_to_utc(0)
    assert dt_zero == datetime(2001, 1, 1, 0, 0, 0, tzinfo=timezone.utc)
    assert int(dt_zero.timestamp()) == COREDATA_EPOCH_OFFSET

    # Verify timezone-aware UTC output
    sample_ts = coredata_to_utc(818962800.0)
    assert sample_ts.tzinfo == timezone.utc
    assert int(sample_ts.timestamp()) == 818962800 + 978307200


def test_forbidden_live_system_paths_blocked() -> None:
    with pytest.raises(PermissionError):
        validate_evidence_path("/private/var/db/CoreDuet/Knowledge/knowledgeC.db")

    with pytest.raises(PermissionError):
        validate_evidence_path("/etc/shadow")


def test_compute_file_hashes_and_readonly_sqlite(tmp_path: Path) -> None:
    db_file = tmp_path / "test_evidence.db"
    rw_conn = sqlite3.connect(db_file)
    rw_conn.execute("CREATE TABLE sample (id INTEGER PRIMARY KEY, val TEXT)")
    rw_conn.execute("INSERT INTO sample (val) VALUES ('immutable')")
    rw_conn.commit()
    rw_conn.close()

    hashes_before = compute_file_hashes(db_file)
    assert len(hashes_before["sha256"]) == 64
    assert len(hashes_before["md5"]) == 32
    assert hashes_before["file_size_bytes"] > 0

    ro_conn = open_sqlite_readonly(db_file)
    try:
        rows = ro_conn.execute("SELECT val FROM sample").fetchall()
        assert rows[0]["val"] == "immutable"

        with pytest.raises(sqlite3.OperationalError):
            ro_conn.execute("INSERT INTO sample (val) VALUES ('tamper')")
    finally:
        ro_conn.close()

    hashes_after = compute_file_hashes(db_file)
    assert hashes_before["sha256"] == hashes_after["sha256"]
    assert hashes_before["md5"] == hashes_after["md5"]


def test_pii_masking_across_platforms_and_urls() -> None:
    mac_text = "Opened /Users/alice.lin/Documents/secret.pdf"
    assert mask_pii_text(mac_text) == "Opened /Users/[REDACTED]/Documents/secret.pdf"

    win_text = r"Executed C:\Users\bob.chen\Desktop\payload.ps1"
    assert mask_pii_text(win_text) == r"Executed C:\Users\[REDACTED]\Desktop\payload.ps1"

    linux_text = "tar -czf /tmp/out.tar.gz /home/deploy/company_secrets"
    assert (
        mask_pii_text(linux_text)
        == "tar -czf /tmp/out.tar.gz /home/[REDACTED]/company_secrets"
    )

    url_text = "https://portal.corp.local/api?token=supersecret123&page=2&api_key=xyz999"
    assert (
        mask_pii_text(url_text)
        == "https://portal.corp.local/api?token=[REDACTED]&page=2&api_key=[REDACTED]"
    )

    nested = {
        "path": "/Users/daniel/keys.pem",
        "items": [r"C:\Users\bob\notes.txt", "/home/ubuntu/.ssh/id_rsa"],
    }
    masked = mask_pii_data(nested)
    assert masked["path"] == "/Users/[REDACTED]/keys.pem"
    assert masked["items"][0] == r"C:\Users\[REDACTED]\notes.txt"
    assert masked["items"][1] == "/home/[REDACTED]/.ssh/id_rsa"


def test_forensic_database_parameterized_queries_and_sqli_safety() -> None:
    db = ForensicDatabase()
    meta = EvidenceMetadata(
        file_name="mock.db",
        file_path="/tmp/mock.db",
        file_size_bytes=1234,
        sha256="a" * 64,
        md5="b" * 32,
        detected_os="macos",
        artifact_type="knowledgeC",
        ingested_at_utc=datetime(2026, 12, 15, 0, 0, tzinfo=timezone.utc),
        event_count=2,
    )
    events = [
        UnifiedEvent(
            event_id="ev-1",
            timestamp_utc=datetime(2026, 12, 14, 10, 0, tzinfo=timezone.utc),
            os_type="macos",
            artifact_source="mock.db",
            event_category="app_usage",
            actor_or_app="com.apple.Terminal",
            action="foreground_usage",
            details={"duration_seconds": 120},
        ),
        UnifiedEvent(
            event_id="ev-2",
            timestamp_utc=datetime(2026, 12, 14, 18, 0, tzinfo=timezone.utc),
            os_type="macos",
            artifact_source="mock.db",
            event_category="device_state",
            actor_or_app="macOS Device",
            action="unlocked",
            details={},
        ),
    ]
    inserted = db.add_evidence(meta, events)
    assert inserted == 2

    summary = db.get_activity_summary()
    assert summary["total_events"] == 2
    assert summary["events_by_os"]["macos"] == 2

    # SQL injection payload passed as keyword should be safely treated as literal text
    sqli_results = db.query_events(keyword="'; DROP TABLE events; --")
    assert sqli_results == []
    assert db.get_activity_summary()["total_events"] == 2

    term_results = db.query_events(
        start_utc="2026-12-14T09:00:00Z",
        end_utc="2026-12-14T12:00:00Z",
        keyword="Terminal",
    )
    assert len(term_results) == 1
    assert term_results[0].event_id == "ev-1"
    db.close()
