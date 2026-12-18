"""Tests for core security controls, temp-copy read-only SQLite, PII defaults, and ForensicDatabase."""

from __future__ import annotations

import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

import pytest

from core.database import ForensicDatabase
from core.models import EvidenceMetadata, UnifiedEvent
from core.security import (
    COREDATA_EPOCH_OFFSET,
    DEFAULT_PII_MASKING_ENABLED,
    apply_pii_mask,
    cleanup_temp_copy,
    compute_file_hashes,
    copy_to_temp_readonly,
    coredata_to_utc,
    mask_pii_data,
    mask_pii_text,
    open_sqlite_readonly,
    open_sqlite_readonly_safe,
    validate_evidence_path,
)


def test_coredata_to_utc_conversion() -> None:
    dt_zero = coredata_to_utc(0)
    assert dt_zero == datetime(2001, 1, 1, 0, 0, 0, tzinfo=timezone.utc)
    assert int(dt_zero.timestamp()) == COREDATA_EPOCH_OFFSET

    sample_ts = coredata_to_utc(818962800.0)
    assert sample_ts.tzinfo == timezone.utc
    assert int(sample_ts.timestamp()) == 818962800 + 978307200


def test_live_native_path_not_blocked_by_policy(tmp_path: Path) -> None:
    # Missing native-style path should raise FileNotFoundError (NOT forbidden-path PermissionError).
    fake_native = tmp_path / "var" / "db" / "CoreDuet" / "missing.db"
    with pytest.raises(FileNotFoundError):
        validate_evidence_path(fake_native)

    # Actual OS-level PermissionError must propagate with a clear permission message.
    existing = tmp_path / "restricted.db"
    existing.write_bytes(b"secret")
    with patch("pathlib.Path.stat", side_effect=PermissionError("Operation not permitted")):
        with pytest.raises(PermissionError, match="無權限存取路徑"):
            validate_evidence_path(existing)


def test_pii_masking_default_is_false() -> None:
    assert DEFAULT_PII_MASKING_ENABLED is False
    sample = "Opened /Users/alice.lin/Documents/report.pdf?token=abc123"
    # Default apply_pii_mask leaves text completely intact.
    assert apply_pii_mask(sample) == sample
    assert apply_pii_mask({"path": sample}) == {"path": sample}
    # Explicit opt-in masks sensitive values.
    assert apply_pii_mask(sample, enabled=True) == "Opened /Users/[REDACTED]/Documents/report.pdf?token=[REDACTED]"


def test_temp_copy_and_safe_readonly_sqlite(tmp_path: Path) -> None:
    db_file = tmp_path / "live_sample.db"
    rw_conn = sqlite3.connect(db_file)
    rw_conn.execute("CREATE TABLE items (id INTEGER PRIMARY KEY, label TEXT)")
    rw_conn.execute("INSERT INTO items (label) VALUES ('original')")
    rw_conn.commit()
    rw_conn.close()

    # Simulate sidecar WAL file present alongside main DB
    wal_file = tmp_path / "live_sample.db-wal"
    wal_file.write_bytes(b"")

    before = compute_file_hashes(db_file)

    # Direct temp-copy helper copies main file + sidecar and cleans up cleanly
    copy_info = copy_to_temp_readonly(db_file, include_sqlite_sidecars=True)
    try:
        assert Path(copy_info.temp_copy_path).is_file()
        assert "live_sample.db-wal" in copy_info.copied_sidecars
    finally:
        cleanup_temp_copy(copy_info)
    assert not Path(copy_info.temp_dir).exists()

    # open_sqlite_readonly_safe falls back to temp copy on SQLite lock error
    def _raise_locked(_path: str | Path) -> sqlite3.Connection:
        raise sqlite3.OperationalError("database is locked")

    with patch("core.security.open_sqlite_readonly", side_effect=_raise_locked):
        with open_sqlite_readonly_safe(db_file) as (conn, used_copy):
            assert used_copy is not None
            assert used_copy.copied_for_lock_bypass is True
            rows = conn.execute("SELECT label FROM items").fetchall()
            assert rows[0]["label"] == "original"
            with pytest.raises(sqlite3.OperationalError):
                conn.execute("INSERT INTO items (label) VALUES ('tamper')")
        assert not Path(used_copy.temp_dir).exists()

    # Original DB must be byte-for-byte unchanged
    after = compute_file_hashes(db_file)
    assert before["sha256"] == after["sha256"]
    assert before["md5"] == after["md5"]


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
