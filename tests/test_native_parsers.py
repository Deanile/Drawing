"""Tests for native OS artifact readers (macOS, Windows, Linux) and graceful degradation."""

from __future__ import annotations

import plistlib
import sqlite3
import struct
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

from core.scanner import list_native_sources, read_native_source, scan_and_read_local_os
from core.security import COREDATA_EPOCH_OFFSET, FILETIME_EPOCH_DIFF_100NS
from parsers.macos import knowledgec, quarantine, safari, shared_file_list, tcc
from parsers.windows import activities_cache, prefetch, recent_lnk, recycle_bin
from sample_data.generate_mock_db import generate_all_mock_evidence


def _utc_to_filetime(dt: datetime) -> int:
    return int(dt.timestamp() * 10_000_000) + FILETIME_EPOCH_DIFF_100NS


def test_macos_quarantine_native_columns(tmp_path: Path) -> None:
    db_path = tmp_path / "QuarantineEventsV2"
    core_ts = datetime(2026, 12, 14, 18, 0, 0, tzinfo=timezone.utc).timestamp() - COREDATA_EPOCH_OFFSET
    conn = sqlite3.connect(db_path)
    conn.execute(
        """
        CREATE TABLE LSQuarantineEvent (
            LSQuarantineEventIdentifier TEXT PRIMARY KEY,
            LSQuarantineTimeStamp REAL,
            LSQuarantineAgentBundleIdentifier TEXT,
            LSQuarantineAgentName TEXT,
            LSQuarantineDataURLString TEXT,
            LSQuarantineOriginURLString TEXT,
            LSQuarantineOriginTitle TEXT,
            LSQuarantineOriginAlias BLOB,
            LSQuarantineSenderName TEXT,
            LSQuarantineSenderAddress TEXT,
            LSQuarantineTypeNumber INTEGER
        )
        """
    )
    conn.execute(
        """
        INSERT INTO LSQuarantineEvent VALUES (?, ?, ?, ?, ?, ?, ?, NULL, ?, ?, ?)
        """,
        (
            "uuid-1234",
            core_ts,
            "com.apple.Safari",
            "Safari",
            "https://example.com/archive.zip",
            "https://example.com/downloads",
            "Quarterly Report",
            "Alice",
            "alice@example.com",
            0,
        ),
    )
    conn.commit()
    conn.close()

    res = quarantine.read_quarantine(db_path)
    assert res.status == "ok"
    assert res.row_count == 1
    row = res.rows[0]
    assert row["時間_UTC"] == "2026-12-14T18:00:00+00:00"
    assert row["來源網址"] == "https://example.com/downloads"
    assert row["來源App"] == "Safari"
    assert "Alice" in row["檔案或發送者"]
    assert row["原始CoreData時間"] == core_ts


def test_macos_knowledgec_and_windows_activities_native(tmp_path: Path) -> None:
    generated = generate_all_mock_evidence(tmp_path)

    k_res = knowledgec.read_knowledgec(generated["macos_knowledgeC"])
    assert k_res.status == "ok"
    assert k_res.row_count >= 15
    assert "開始時間_UTC" in k_res.columns
    assert "Stream" in k_res.columns
    assert "原始CoreData開始時間" in k_res.columns

    a_res = activities_cache.read_activities_cache(generated["windows_activities"])
    assert a_res.status == "ok"
    assert a_res.row_count >= 7
    assert "應用程式" in a_res.columns
    assert "原始Payload" in a_res.columns


def test_macos_safari_history_and_downloads_separate(tmp_path: Path) -> None:
    hist_db = tmp_path / "History.db"
    core_ts = datetime(2026, 12, 15, 2, 0, 0, tzinfo=timezone.utc).timestamp() - COREDATA_EPOCH_OFFSET
    conn = sqlite3.connect(hist_db)
    conn.executescript(
        """
        CREATE TABLE history_items (id INTEGER PRIMARY KEY, url TEXT, domain_expansion TEXT, visit_count INTEGER);
        CREATE TABLE history_visits (id INTEGER PRIMARY KEY, history_item INTEGER, visit_time REAL, title TEXT, load_successful INTEGER, http_non_get INTEGER);
        """
    )
    conn.execute("INSERT INTO history_items VALUES (1, 'https://docs.python.org/3/', 'docs.python.org', 5)")
    conn.execute("INSERT INTO history_visits VALUES (1, 1, ?, 'Python Docs', 1, 0)", (core_ts,))
    conn.commit()
    conn.close()

    h_res = safari.read_safari_history(hist_db)
    assert h_res.status == "ok"
    assert h_res.row_count == 1
    assert h_res.rows[0]["網址"] == "https://docs.python.org/3/"
    assert h_res.rows[0]["造訪時間_UTC"] == "2026-12-15T02:00:00+00:00"

    dl_plist = tmp_path / "Downloads.plist"
    dl_plist.write_bytes(
        plistlib.dumps(
            {
                "DownloadHistory": [
                    {
                        "DownloadEntryURL": "https://example.com/tool.dmg",
                        "DownloadEntryPath": "/Users/daniel/Downloads/tool.dmg",
                        "DownloadEntryDateFinishedKey": datetime(2026, 12, 15, 3, 0, tzinfo=timezone.utc),
                        "DownloadEntryProgressBytesSoFar": 1024,
                        "DownloadEntryProgressTotalToLoad": 1024,
                        "DownloadEntryIdentifier": "dl-1",
                    }
                ]
            }
        )
    )
    d_res = safari.read_safari_downloads(dl_plist)
    assert d_res.status == "ok"
    assert d_res.row_count == 1
    assert d_res.rows[0]["本機儲存路徑"] == "/Users/daniel/Downloads/tool.dmg"


def test_macos_tcc_and_recentitems_plist(tmp_path: Path) -> None:
    tcc_db = tmp_path / "TCC.db"
    conn = sqlite3.connect(tcc_db)
    conn.execute(
        """
        CREATE TABLE access (
            service TEXT, client TEXT, client_type INTEGER,
            auth_value INTEGER, auth_reason INTEGER,
            prompt_count INTEGER, last_modified INTEGER
        )
        """
    )
    conn.execute(
        "INSERT INTO access VALUES ('kTCCServiceSystemPolicyAllFiles', 'com.apple.Terminal', 0, 2, 4, 1, 1765734000)"
    )
    conn.commit()
    conn.close()

    t_res = tcc.read_tcc(tcc_db)
    assert t_res.status == "ok"
    assert t_res.row_count == 1
    assert t_res.rows[0]["授權狀態"] == "允許 (Allowed)"
    assert t_res.rows[0]["應用程式_Client"] == "com.apple.Terminal"

    recent_plist = tmp_path / "com.apple.recentitems.plist"
    recent_plist.write_bytes(
        plistlib.dumps(
            {
                "RecentDocuments": {
                    "CustomListItems": [
                        {
                            "Name": "notes.md",
                            "UUID": "abc-123",
                            "Bookmark": b"\x00\x00file:///Users/daniel/Documents/notes.md\x00\x00",
                        }
                    ]
                }
            }
        )
    )
    s_res = shared_file_list.read_shared_file_list(recent_plist)
    assert s_res.status == "ok"
    assert s_res.row_count == 1
    assert s_res.rows[0]["項目名稱"] == "notes.md"
    assert "notes.md" in s_res.rows[0]["推測路徑或URL"]


def test_windows_recent_lnk_binary_parser(tmp_path: Path) -> None:
    lnk_file = tmp_path / "secret.lnk"
    clsid = bytes.fromhex("0114020000000000c000000000000046")
    dt = datetime(2026, 12, 14, 18, 5, 0, tzinfo=timezone.utc)
    ft = _utc_to_filetime(dt)
    # Flags: HasLinkInfo (0x02) | HasWorkingDir (0x10) | HasArguments (0x20) | IsUnicode (0x80)
    flags = 0x02 | 0x10 | 0x20 | 0x80

    header = bytearray(0x4C)
    struct.pack_into("<I", header, 0x00, 0x4C)
    header[0x04:0x14] = clsid
    struct.pack_into("<I", header, 0x14, flags)
    struct.pack_into("<Q", header, 0x1C, ft)
    struct.pack_into("<Q", header, 0x24, ft)
    struct.pack_into("<Q", header, 0x2C, ft)
    struct.pack_into("<I", header, 0x34, 4096)

    target_bytes = b"C:\\Users\\bob\\secret.docx\x00"
    link_info_header_size = 0x1C
    local_base_offset = link_info_header_size
    link_info_size = link_info_header_size + len(target_bytes)
    link_info = struct.pack(
        "<IIIIIII",
        link_info_size,
        link_info_header_size,
        0x1,  # VolumeIDAndLocalBasePath
        0,
        local_base_offset,
        0,
        0,
    ) + target_bytes

    wd = "C:\\Users\\bob"
    args = "/readonly"
    string_data = (
        struct.pack("<H", len(wd))
        + wd.encode("utf-16-le")
        + struct.pack("<H", len(args))
        + args.encode("utf-16-le")
    )
    lnk_file.write_bytes(bytes(header) + link_info + string_data)

    res = recent_lnk.read_recent_lnk(lnk_file)
    assert res.status == "ok"
    assert res.row_count == 1
    row = res.rows[0]
    assert row["開啟時間_UTC"] == "2026-12-14T18:05:00+00:00"
    assert row["檔名"] == "secret.docx"
    assert row["原始路徑"] == "C:\\Users\\bob\\secret.docx"
    assert row["工作目錄"] == wd
    assert row["參數"] == args


def test_windows_recycle_bin_i_file_v2(tmp_path: Path) -> None:
    sid_dir = tmp_path / "S-1-5-21-1001"
    sid_dir.mkdir()
    i_file = sid_dir / "$IABC123.pdf"
    r_file = sid_dir / "$RABC123.pdf"
    r_file.write_bytes(b"payload")

    orig_path = "C:\\Users\\bob\\Documents\\leak.pdf"
    encoded = (orig_path + "\x00").encode("utf-16-le")
    char_len = len(orig_path) + 1
    dt = datetime(2026, 12, 14, 19, 0, 0, tzinfo=timezone.utc)
    ft = _utc_to_filetime(dt)
    buf = struct.pack("<QQQI", 2, 7, ft, char_len) + encoded
    i_file.write_bytes(buf)

    res = recycle_bin.read_recycle_bin(tmp_path)
    assert res.status == "ok"
    assert res.row_count == 1
    row = res.rows[0]
    assert row["刪除時間_UTC"] == "2026-12-14T19:00:00+00:00"
    assert row["原始路徑"] == orig_path
    assert row["SID"] == "S-1-5-21-1001"
    assert row["對應R檔存在"] is True


def test_windows_prefetch_scca_and_mam(tmp_path: Path) -> None:
    # Uncompressed SCCA v23
    pf_scca = tmp_path / "POWERSHELL.EXE-1234ABCD.pf"
    buf = bytearray(0xA0)
    struct.pack_into("<I", buf, 0x00, 23)
    buf[0x04:0x08] = b"SCCA"
    exe = "POWERSHELL.EXE".encode("utf-16-le")
    buf[0x10 : 0x10 + len(exe)] = exe
    struct.pack_into("<I", buf, 0x4C, 0x1234ABCD)
    dt = datetime(2026, 12, 14, 17, 55, 0, tzinfo=timezone.utc)
    struct.pack_into("<Q", buf, 0x80, _utc_to_filetime(dt))
    struct.pack_into("<I", buf, 0x98, 7)
    pf_scca.write_bytes(bytes(buf))

    res = prefetch.read_prefetch(pf_scca)
    assert res.status == "ok"
    row = res.rows[0]
    assert row["程式名稱"] == "POWERSHELL.EXE"
    assert row["執行次數"] == 7
    assert row["最後執行時間_UTC"] == "2026-12-14T17:55:00+00:00"
    assert row["Prefetch雜湊"] == "1234ABCD"

    # MAM compressed header (Win10/11)
    pf_mam = tmp_path / "CMD.EXE-DEADBEEF.pf"
    pf_mam.write_bytes(b"MAM\x04" + struct.pack("<I", 20480) + b"\x00" * 32)
    res_mam = prefetch.read_prefetch(pf_mam)
    assert res_mam.status == "ok"
    assert res_mam.rows[0]["程式名稱"] == "CMD.EXE"
    assert res_mam.rows[0]["Prefetch雜湊"] == "DEADBEEF"
    assert "MAM" in res_mam.rows[0]["格式版本"]


def test_graceful_degradation_on_permission_error_and_missing_file(tmp_path: Path) -> None:
    missing = tmp_path / "does_not_exist.db"
    res_missing = quarantine.read_quarantine(missing)
    assert res_missing.status == "not_found"
    assert res_missing.row_count == 0

    with patch(
        "parsers.macos.quarantine.open_sqlite_readonly_safe",
        side_effect=PermissionError("Full Disk Access required"),
    ):
        res_perm = quarantine.read_quarantine(tmp_path / "QuarantineEventsV2")
        assert res_perm.status == "permission_denied"
        assert res_perm.row_count == 0
        assert "Full Disk Access" in (res_perm.error or "")

    # Auto-detect scanner must never crash regardless of OS permissions
    detected_os, results = scan_and_read_local_os(source_ids=["macos_fsevents_biome"], os_type="macos")
    assert detected_os == "macos"
    assert len(results) == 1
    assert results[0].status == "unsupported"

    # Unknown source ID gracefully degrades
    unknown = read_native_source("nonexistent_source")
    assert unknown.status == "unsupported"
    assert len(list_native_sources("windows")) == 8
    assert len(list_native_sources("macos")) == 9
