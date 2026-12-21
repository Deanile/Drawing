"""Tests for experimental macOS FSEvents (DLS) and Biome SEGB readers."""

from __future__ import annotations

import gzip
import json
import struct
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

from parsers.macos import fsevents_biome
from sample_data.generate_mock_db import (
    build_mock_biome_payload,
    build_mock_fsevents_log,
    build_mock_fsevents_page,
    build_mock_segb_v1,
    build_mock_segb_v2,
    generate_mock_fsevents_biome,
)


def test_fsevents_gzip_v2_native_columns(tmp_path: Path) -> None:
    log_file = tmp_path / "0000000000000001"
    log_file.write_bytes(
        build_mock_fsevents_log(
            [
                {
                    "path": "/Users/alice.lin/Documents/Q4_Financials.zip",
                    "event_id": 0x700001,
                    "flags": 0x00800000 | 0x00000001,
                    "node_id": 123456,
                },
                {
                    "path": "/Users/alice.lin/Library/Application Support/Telegram",
                    "event_id": 0x700002,
                    "flags": 0x01000000 | 0x00000002,
                    "node_id": 123457,
                },
            ],
            version=2,
            compress=True,
        )
    )

    res = fsevents_biome.read_fsevents_biome(log_file)
    assert res.status == "ok"
    assert res.row_count == 2
    assert "檔案路徑" in res.columns
    assert "事件動作" in res.columns
    assert "事件ID" in res.columns
    assert any("實驗性" in warning for warning in res.warnings)

    first = res.rows[0]
    assert first["來源類型"] == "FSEvents"
    assert first["日誌版本"] == "DLS v2"
    assert first["事件ID"] == 0x700001
    assert first["事件ID_Hex"] == "0000000000700001"
    assert first["事件動作"] == "Created"
    assert first["項目類型"] == "File"
    assert first["檔案路徑"] == "/Users/alice.lin/Documents/Q4_Financials.zip"
    assert first["檔案系統節點ID"] == 123456
    assert first["日誌檔修改時間_UTC"]

    second = res.rows[1]
    assert second["事件動作"] == "Removed"
    assert second["項目類型"] == "Folder"


def test_fsevents_multi_member_gzip_v1_v3_and_permissions(tmp_path: Path) -> None:
    v1_page = build_mock_fsevents_page(
        [
            {
                "path": "/tmp/old.txt",
                "event_id": 1,
                "flags": 0x00800000 | 0x00000010,
            }
        ],
        version=1,
    )
    v3_page = build_mock_fsevents_page(
        [
            {
                "path": "/tmp/new.txt",
                "event_id": 2,
                "flags": 0x00800000 | 0x00000001,
                "node_id": 999,
                "uid": 501,
            }
        ],
        version=3,
    )
    multi = tmp_path / "0000000000000002"
    multi.write_bytes(gzip.compress(v1_page, mtime=1765750000) + gzip.compress(v3_page, mtime=1765750001))

    res = fsevents_biome.read_fsevents_biome(multi)
    assert res.status == "ok"
    assert res.row_count == 2
    assert res.rows[0]["日誌版本"] == "DLS v1"
    assert res.rows[0]["檔案系統節點ID"] is None
    assert res.rows[0]["使用者ID"] is None
    assert res.rows[1]["日誌版本"] == "DLS v3"
    assert res.rows[1]["檔案系統節點ID"] == 999
    assert res.rows[1]["使用者ID"] == 501

    # Graceful permission handling on unreadable artifact
    with patch(
        "parsers.macos.fsevents_biome._read_file_bytes",
        side_effect=PermissionError("Operation not permitted"),
    ), patch(
        "parsers.macos.fsevents_biome.probe_path_access",
        return_value=("permission_denied", "Operation not permitted"),
    ):
        denied = fsevents_biome.read_fsevents_biome(multi)
    assert denied.status == "permission_denied"
    assert denied.row_count == 0
    assert "Full Disk Access" in (denied.error or "")


def test_segb_v1_written_and_deleted_records(tmp_path: Path) -> None:
    start = datetime(2026, 12, 14, 18, 30, 0, tzinfo=timezone.utc)
    end = datetime(2026, 12, 14, 18, 30, 16, tzinfo=timezone.utc)
    cocoa_start = start.timestamp() - 978307200
    cocoa_end = end.timestamp() - 978307200
    payload = build_mock_biome_payload(
        "/app/install",
        start,
        end,
        bundle_id="com.tinyspeck.chatlyio",
        title="Slack",
        written_dt=end,
    )
    segb_path = tmp_path / "725413380000000"
    # Put inside a Biome-like path for stream directory derivation
    stream_path = (
        tmp_path
        / "streams"
        / "restricted"
        / "_DKEvent.App.Install"
        / "local"
        / "725413380000000"
    )
    stream_path.parent.mkdir(parents=True)
    stream_path.write_bytes(
        build_mock_segb_v1(
            [
                (1, payload, cocoa_start, cocoa_end),
                (3, b"", cocoa_end + 30, cocoa_end + 30),
            ]
        )
    )
    assert segb_path != stream_path

    res = fsevents_biome.read_fsevents_biome(stream_path)
    assert res.status == "ok"
    assert res.row_count == 2
    first = res.rows[0]
    assert first["SEGB版本"] == "v1"
    assert first["來源類型"] == "Biome SEGB"
    assert first["狀態"] == "Written"
    assert first["CRC相符"] is True
    assert first["寫入時間1_UTC"] == "2026-12-14T18:30:00+00:00"
    assert first["寫入時間2_UTC"] == "2026-12-14T18:30:16+00:00"
    assert first["原始CoreData時間1"] == cocoa_start
    assert first["事件開始時間_UTC"] == "2026-12-14T18:30:00+00:00"
    assert first["事件結束時間_UTC"] == "2026-12-14T18:30:16+00:00"
    assert first["Stream"] == "/app/install"
    assert first["Stream目錄"] == "_DKEvent.App.Install"
    assert first["BundleID"] == "com.tinyspeck.chatlyio"
    assert first["Payload長度"] == len(payload)
    assert bytes.fromhex(first["Payload_Hex"]) == payload

    decoded_fields = json.loads(first["Protobuf欄位"])
    assert decoded_fields["1"] == "/app/install"

    deleted = res.rows[1]
    assert deleted["狀態"] == "Deleted"
    assert deleted["狀態原始值"] == 3
    assert deleted["Payload長度"] == 0
    assert "Deleted" in (deleted["備註"] or "")

    written_only = fsevents_biome.read_fsevents_biome(stream_path, include_deleted=False)
    assert written_only.row_count == 1
    assert written_only.rows[0]["狀態"] == "Written"


def test_segb_v2_and_crc_mismatch_and_directory_scan(tmp_path: Path) -> None:
    start = datetime(2026, 12, 15, 1, 45, 0, tzinfo=timezone.utc)
    end = datetime(2026, 12, 15, 1, 45, 1, tzinfo=timezone.utc)
    payload = build_mock_biome_payload(
        "/safari/history",
        start,
        end,
        bundle_id="com.apple.Safari",
        title="Quarterly Report",
        url="https://intranet.corp.local/Q4",
        written_dt=end,
    )
    v2_path = tmp_path / "725413390000000"
    v2_path.write_bytes(
        build_mock_segb_v2(
            [(1, payload, start.timestamp() - 978307200)],
            creation_ts=start.timestamp() - 978307200,
        )
    )

    res = fsevents_biome.read_fsevents_biome(v2_path)
    assert res.status == "ok"
    assert res.row_count == 1
    row = res.rows[0]
    assert row["SEGB版本"] == "v2"
    assert row["狀態"] == "Written"
    assert row["CRC相符"] is True
    assert row["寫入時間1_UTC"] == "2026-12-15T01:45:00+00:00"
    assert row["事件時間_UTC"] == "2026-12-15T01:45:00+00:00"
    assert row["BundleID"] == "com.apple.Safari"
    assert row["URL"] == "https://intranet.corp.local/Q4"

    # Corrupt payload byte -> CRC mismatch is surfaced, not crashing
    bad = bytearray(v2_path.read_bytes())
    # header(32) + entry prefix(8) + first payload byte
    bad[40] ^= 0xFF
    corrupt_path = tmp_path / "corrupt_segb"
    corrupt_path.write_bytes(bytes(bad))
    corrupt_res = fsevents_biome.read_fsevents_biome(corrupt_path)
    assert corrupt_res.status == "ok"
    assert corrupt_res.row_count == 1
    assert corrupt_res.rows[0]["CRC相符"] is False
    assert "CRC32" in (corrupt_res.rows[0]["備註"] or "")

    # Generated directory sample combines FSEvents + Biome files under one source
    generated = generate_mock_fsevents_biome(tmp_path / "generated")
    biome_res = fsevents_biome.read_fsevents_biome(generated["macos_biome_root"])
    assert biome_res.status == "ok"
    assert biome_res.row_count == 3
    assert {r["SEGB版本"] for r in biome_res.rows} == {"v1", "v2"}

    fse_res = fsevents_biome.read_fsevents_biome(generated["macos_fsevents_dir"])
    assert fse_res.status == "ok"
    assert fse_res.row_count == 2
    assert all(r["來源類型"] == "FSEvents" for r in fse_res.rows)


def test_fsevents_biome_invalid_and_truncated_inputs(tmp_path: Path) -> None:
    missing = fsevents_biome.read_fsevents_biome(tmp_path / "missing")
    assert missing.status == "not_found"

    junk = tmp_path / "junk.bin"
    junk.write_bytes(b"not a forensic artifact")
    unsupported = fsevents_biome.read_fsevents_biome(junk)
    assert unsupported.status == "unsupported"

    # Truncated SEGB v1 still returns graceful empty result
    truncated = tmp_path / "truncated.segb"
    header = bytearray(56)
    struct.pack_into("<I", header, 0, 1000)
    header[52:56] = b"SEGB"
    truncated.write_bytes(bytes(header) + b"\x00" * 4)
    trunc_res = fsevents_biome.read_fsevents_biome(truncated)
    assert trunc_res.status == "empty"
    assert trunc_res.row_count == 0
    assert any("超過檔案長度" in warning or "截斷" in warning for warning in trunc_res.warnings)

    # Empty directory with no recognizable artifacts is reported as unsupported
    empty_dir = tmp_path / "empty_dir"
    empty_dir.mkdir()
    (empty_dir / "notes.txt").write_text("hello", encoding="utf-8")
    dir_res = fsevents_biome.read_fsevents_biome(empty_dir)
    assert dir_res.status == "unsupported"

    # Descriptor stays flagged experimental with Full Disk Access requirement
    desc = fsevents_biome.get_source_descriptor()
    assert desc.source_id == "macos_fsevents_biome"
    assert desc.experimental is True
    assert desc.requires_full_disk_access is True
    assert desc.os_type == "macos"
