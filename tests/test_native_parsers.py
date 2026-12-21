"""Tests for native OS artifact readers (macOS, Windows, Linux) and graceful degradation."""

from __future__ import annotations

import json
import plistlib
import sqlite3
import struct
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from core.scanner import list_native_sources, read_native_source, scan_and_read_local_os
from core.security import COREDATA_EPOCH_OFFSET, FILETIME_EPOCH_DIFF_100NS
from parsers.macos import (
    knowledgec,
    quarantine,
    safari,
    shared_file_list,
    spotlight,
    tcc,
    unified_logs,
)
from parsers.linux import fish_history
from parsers.windows import activities_cache, prefetch, recent_lnk, recycle_bin
from sample_data.generate_mock_db import generate_all_mock_evidence


def _utc_to_filetime(dt: datetime) -> int:
    return int(dt.timestamp() * 10_000_000) + FILETIME_EPOCH_DIFF_100NS


def _make_bookmark_blob() -> bytes:
    """Build a small valid ``book`` blob for exercising structured bookmark parsing."""
    header_len = 48
    toc_pos = 52
    bookmark = bytearray(512)
    bookmark[:4] = b"book"
    struct.pack_into("<I", bookmark, 12, header_len)
    struct.pack_into("<I", bookmark, header_len, toc_pos - header_len)

    cursor = 128

    def add_value(data_type: int, payload: bytes) -> int:
        nonlocal cursor
        relative_offset = cursor - header_len
        struct.pack_into("<II", bookmark, cursor, len(payload), data_type)
        bookmark[cursor + 8 : cursor + 8 + len(payload)] = payload
        cursor = (cursor + 8 + len(payload) + 3) & ~3
        return relative_offset

    path_segments = [
        add_value(0x0101, part.encode("utf-8"))
        for part in ("Users", "alice", "Documents", "notes.md")
    ]
    path_array = add_value(
        0x0601,
        struct.pack(f"<{len(path_segments)}I", *path_segments),
    )
    created_time = add_value(0x0400, struct.pack(">d", 0.0))
    volume = add_value(0x0101, b"Macintosh HD")
    username = add_value(0x0101, b"alice")

    entries = [
        (0x1004, path_array),
        (0x1040, created_time),
        (0x2012, volume),
        (0xC012, username),
    ]
    struct.pack_into(
        "<IIIII",
        bookmark,
        toc_pos,
        20 + 12 * len(entries),
        0xFFFFFFFE,
        0,
        0,
        len(entries),
    )
    for index, (key, value_offset) in enumerate(entries):
        struct.pack_into("<III", bookmark, toc_pos + 20 + 12 * index, key, value_offset, 0)
    return bytes(bookmark)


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
    assert row["類型"] == "網頁下載 (Web Download)"
    assert "Alice" in row["檔案或發送者"]
    assert row["原始CoreData時間"] == core_ts
    assert not res.warnings


def test_quarantine_missing_urls_recommends_existing_keyword_filter(tmp_path: Path) -> None:
    db_path = tmp_path / "QuarantineEventsV2"
    conn = sqlite3.connect(db_path)
    conn.executescript(
        """
        CREATE TABLE LSQuarantineEvent (
            LSQuarantineEventIdentifier TEXT,
            LSQuarantineTimeStamp REAL,
            LSQuarantineDataURLString TEXT,
            LSQuarantineOriginURLString TEXT
        );
        INSERT INTO LSQuarantineEvent VALUES ('uuid-1', 800000000, NULL, 'https://example.com/');
        INSERT INTO LSQuarantineEvent VALUES ('uuid-2', 800000001, NULL, NULL);
        INSERT INTO LSQuarantineEvent VALUES ('uuid-3', 800000002, NULL, NULL);
        INSERT INTO LSQuarantineEvent VALUES ('uuid-4', 800000003, NULL, NULL);
        INSERT INTO LSQuarantineEvent VALUES ('uuid-5', 800000004, NULL, NULL);
        INSERT INTO LSQuarantineEvent VALUES ('uuid-6', 800000005, NULL, NULL);
        """
    )
    conn.close()

    result = quarantine.read_quarantine(db_path)
    assert result.status == "ok"
    assert any("關鍵字篩選" in warning for warning in result.warnings)
    assert all("勾選" not in warning for warning in result.warnings)


def test_macos_knowledgec_and_windows_activities_native(tmp_path: Path) -> None:
    generated = generate_all_mock_evidence(tmp_path)

    k_res = knowledgec.read_knowledgec(generated["macos_knowledgeC"])
    assert k_res.status == "ok"
    assert k_res.row_count >= 15
    assert "開始時間_UTC" in k_res.columns
    assert "Stream" in k_res.columns
    assert "原始CoreData開始時間" in k_res.columns
    assert any(
        row["活動類型"] == "App 前景使用" and row["摘要"].startswith("使用 VSCode")
        for row in k_res.rows
    )

    a_res = activities_cache.read_activities_cache(generated["windows_activities"])
    assert a_res.status == "ok"
    assert a_res.row_count >= 7
    assert "應用程式" in a_res.columns
    assert "原始Payload" in a_res.columns


def test_knowledgec_can_include_internal_sync_streams(tmp_path: Path) -> None:
    generated = generate_all_mock_evidence(tmp_path)
    db_path = generated["macos_knowledgeC"]
    conn = sqlite3.connect(db_path)
    conn.execute(
        """
        INSERT INTO ZOBJECT (
            ZSTREAMNAME, ZVALUESTRING, ZVALUEINTEGER,
            ZSTARTDATE, ZENDDATE, ZCREATIONDATE, ZSTRUCTUREDMETADATA
        ) VALUES (?, NULL, NULL, ?, ?, ?, NULL)
        """,
        ("/knowledge-sync-test", 1.0, 2.0, 1.0),
    )
    conn.commit()
    conn.close()

    default_result = knowledgec.read_knowledgec(db_path)
    inclusive_result = knowledgec.read_knowledgec(db_path, include_sync_streams=True)
    assert all(not row["Stream"].startswith("/knowledge-sync-") for row in default_result.rows)
    assert any(row["Stream"] == "/knowledge-sync-test" for row in inclusive_result.rows)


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
    assert h_res.rows[0]["網址網域"] == "docs.python.org"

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
    assert d_res.rows[0]["下載來源網域"] == "example.com"
    assert d_res.rows[0]["已下載大小"] == "1.00 KB"
    assert d_res.rows[0]["總大小"] == "1.00 KB"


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
    assert t_res.rows[0]["服務名稱"] == "完全磁碟取用權 (Full Disk Access)"
    assert t_res.rows[0]["授權原因"] == "系統設定 (System Set)"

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


def test_shared_file_list_decodes_bookmark_metadata(tmp_path: Path) -> None:
    bookmark_path = tmp_path / "recentitems.plist"
    bookmark_path.write_bytes(
        plistlib.dumps(
            {
                "RecentDocuments": {
                    "CustomListItems": [
                        {
                            "UUID": "bookmark-1",
                            "Bookmark": _make_bookmark_blob(),
                        }
                    ]
                }
            }
        )
    )

    result = shared_file_list.read_shared_file_list(bookmark_path)
    assert result.status == "ok"
    assert result.row_count == 1
    row = result.rows[0]
    assert row["項目名稱"] == "notes.md"
    assert row["推測路徑或URL"] == "/Users/alice/Documents/notes.md"
    assert row["檔案建立時間_UTC"] == "2001-01-01T00:00:00+00:00"
    assert row["磁碟區"] == "Macintosh HD"
    assert row["Bookmark使用者"] == "alice"


def test_spotlight_normalizes_metadata_and_retains_raw_timestamps(tmp_path: Path) -> None:
    target = tmp_path / "downloaded-file.txt"
    target.write_text("fixture", encoding="utf-8")
    mdls_output = r'''kMDItemFSName = "caf\U00e9.txt"
kMDItemKind = "Document"
kMDItemContentType = "public.plain-text"
kMDItemFSSize = 1024
kMDItemLastUsedDate = "2026-12-19 17:10:02 +0800"
kMDItemContentCreationDate = (null)
kMDItemContentModificationDate = "2026-12-18 00:00:00 +0000"
kMDItemDateAdded = (null)
kMDItemWhereFroms = (
    "https://example.com/download"
    "https://mirror.example.net/file"
)
kMDItemAuthors = "Alice"
kMDItemCreator = "Safari"'''

    with (
        patch("parsers.macos.spotlight.shutil.which", return_value="/usr/bin/mdls"),
        patch(
            "parsers.macos.spotlight.subprocess.run",
            return_value=SimpleNamespace(returncode=0, stdout=mdls_output, stderr=""),
        ) as run_mock,
    ):
        result = spotlight.read_spotlight(target)

    assert result.status == "ok"
    row = result.rows[0]
    assert row["檔名"] == "café.txt"
    assert row["最後開啟時間_UTC"] == "2026-12-19T09:10:02+00:00"
    assert row["最後開啟時間_原始"] == '"2026-12-19 17:10:02 +0800"'
    assert row["建立時間_UTC"] is None
    assert row["大小_Bytes"] == "1024"
    assert row["大小_易讀"] == "1.00 KB"
    assert row["下載來源網域"] == "example.com"
    assert run_mock.call_args.args[0][0] == "mdls"
    assert run_mock.call_args.kwargs["shell"] is False


def test_unified_logs_apply_allowlisted_filters_and_normalize_time() -> None:
    stdout = "\n".join(
        json.dumps(entry)
        for entry in (
            {
                "timestamp": "2026-12-19 17:10:02.123456+0800",
                "messageType": "Error",
                "processImagePath": "/usr/bin/sshd",
                "processID": 42,
                "subsystem": "com.apple.securityd",
                "category": "auth",
                "eventMessage": "permission denied",
            },
            {
                "timestamp": "unparseable timestamp",
                "messageType": "Default",
                "processImagePath": "/usr/bin/sshd",
                "eventMessage": "raw timestamp retained",
            },
        )
    )

    with (
        patch("parsers.macos.unified_logs.shutil.which", return_value="/usr/bin/log"),
        patch(
            "parsers.macos.unified_logs.subprocess.run",
            return_value=SimpleNamespace(returncode=0, stdout=stdout, stderr=""),
        ) as run_mock,
    ):
        result = unified_logs.read_unified_logs(
            last_window="1h",
            process_filter="sshd",
            filter_mode="security",
        )

    assert result.status == "ok"
    assert len(result.rows) == 2
    assert result.rows[0]["時間_UTC"] == "2026-12-19T09:10:02.123456+00:00"
    assert result.rows[0]["原始時間"] == "2026-12-19 17:10:02.123456+0800"
    assert result.rows[0]["程序"] == "sshd"
    assert result.rows[1]["時間_UTC"] is None
    assert result.rows[1]["原始時間"] == "unparseable timestamp"
    assert any("無法轉換為 UTC" in warning for warning in result.warnings)

    command = run_mock.call_args.args[0]
    predicate = command[command.index("--predicate") + 1]
    assert "messageType == error" in predicate
    assert 'process == "sshd"' in predicate
    assert run_mock.call_args.kwargs["shell"] is False


def test_unified_logs_default_mode_and_rejects_unsafe_filters() -> None:
    with (
        patch("parsers.macos.unified_logs.shutil.which", return_value="/usr/bin/log"),
        patch(
            "parsers.macos.unified_logs.subprocess.run",
            return_value=SimpleNamespace(returncode=0, stdout="", stderr=""),
        ) as run_mock,
    ):
        default_result = unified_logs.read_unified_logs()
        default_command = run_mock.call_args.args[0]
        errors_result = unified_logs.read_unified_logs(filter_mode="errors")
        errors_command = run_mock.call_args.args[0]
        all_result = unified_logs.read_unified_logs(filter_mode="all")
        all_command = run_mock.call_args.args[0]
        invalid_mode = unified_logs.read_unified_logs(filter_mode="arbitrary")
        unsafe_process = unified_logs.read_unified_logs(process_filter='sshd" OR 1 == 1')

    assert default_result.status == "empty"
    default_predicate = default_command[default_command.index("--predicate") + 1]
    assert "com.apple.TCC" in default_predicate
    assert errors_result.status == "empty"
    errors_predicate = errors_command[errors_command.index("--predicate") + 1]
    assert "messageType == error" in errors_predicate
    assert "process IN" not in errors_predicate
    assert all_result.status == "empty"
    assert "--predicate" not in all_command
    assert invalid_mode.status == "error"
    assert unsafe_process.status == "error"
    assert run_mock.call_count == 3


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
    assert row["檔名"] == pf_scca.name
    assert row["讀取狀態"] == "成功"
    assert row["執行次數"] == 7
    assert row["最後執行時間_UTC"] == "2026-12-14T17:55:00+00:00"
    assert row["Prefetch雜湊"] == "1234ABCD"

    # MAM compressed header (Win10/11)
    pf_mam = tmp_path / "CMD.EXE-DEADBEEF.pf"
    pf_mam.write_bytes(b"MAM\x04" + struct.pack("<I", 20480) + b"\x00" * 32)
    res_mam = prefetch.read_prefetch(pf_mam)
    assert res_mam.status == "ok"
    assert res_mam.rows[0]["程式名稱"] == "CMD.EXE"
    assert res_mam.rows[0]["讀取狀態"] == "部分可讀"
    assert res_mam.rows[0]["Prefetch雜湊"] == "DEADBEEF"
    assert "MAM" in res_mam.rows[0]["格式版本"]


def test_prefetch_directory_returns_one_row_per_file_and_warns_on_limits(
    tmp_path: Path,
) -> None:
    prefetch_dir = tmp_path / "Prefetch"
    prefetch_dir.mkdir()

    scca = bytearray(0xA0)
    struct.pack_into("<I", scca, 0x00, 23)
    scca[0x04:0x08] = b"SCCA"
    exe_name = "BROWSER.EXE".encode("utf-16-le")
    scca[0x10 : 0x10 + len(exe_name)] = exe_name
    struct.pack_into("<I", scca, 0x4C, 0x11111111)
    last_run = datetime(2026, 12, 20, 10, 0, tzinfo=timezone.utc)
    struct.pack_into("<Q", scca, 0x80, _utc_to_filetime(last_run))
    struct.pack_into("<I", scca, 0x98, 12)
    (prefetch_dir / "BROWSER.EXE-11111111.pf").write_bytes(bytes(scca))
    (prefetch_dir / "CMD.EXE-22222222.PF").write_bytes(
        b"MAM\x04" + struct.pack("<I", 20480) + b"\x00" * 32
    )
    (prefetch_dir / "BROKEN.pf").write_bytes(b"bad")

    result = prefetch.read_prefetch(prefetch_dir)
    rows_by_name = {row["檔名"]: row for row in result.rows}

    assert result.status == "ok"
    assert result.row_count == 3
    assert set(rows_by_name) == {
        "BROWSER.EXE-11111111.pf",
        "CMD.EXE-22222222.PF",
        "BROKEN.pf",
    }
    assert rows_by_name["BROWSER.EXE-11111111.pf"]["讀取狀態"] == "成功"
    assert rows_by_name["BROWSER.EXE-11111111.pf"]["執行次數"] == 12
    assert rows_by_name["CMD.EXE-22222222.PF"]["讀取狀態"] == "部分可讀"
    assert rows_by_name["BROKEN.pf"]["讀取狀態"] == "解析失敗"
    assert any("解析失敗" in warning for warning in result.warnings)

    limited = prefetch.read_prefetch(prefetch_dir, max_files=2)
    assert limited.row_count == 2
    assert any("另有 1 個" in warning for warning in limited.warnings)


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
    detected_os, results = scan_and_read_local_os(
        source_ids=["macos_knowledgec"], os_type="macos"
    )
    assert detected_os == "macos"
    assert len(results) == 1

    # FSEvents / Biome SEGB is implemented as experimental; unsupported junk is handled gracefully
    from parsers.macos import fsevents_biome

    junk = tmp_path / "not_fsevents_or_segb.bin"
    junk.write_bytes(b"plain unsupported bytes")
    unsupported = fsevents_biome.read_fsevents_biome(junk)
    assert unsupported.status == "unsupported"
    assert unsupported.row_count == 0

    # Unknown source ID gracefully degrades
    unknown = read_native_source("nonexistent_source")
    assert unknown.status == "unsupported"
    assert len(list_native_sources("windows")) == 8
    assert len(list_native_sources("macos")) == 9
    assert len(list_native_sources("linux")) == 3


def test_linux_fish_history_reader_decodes_commands_and_metadata(tmp_path: Path) -> None:
    history_file = tmp_path / "fish_history"
    history_file.write_text(
        r"""- cmd: git status
  when: 1700000000
  added_when: 1699999990
  paths:
    - /home/test/project
  cwd: /home/test/project
- cmd: printf first\nsecond
  when: 1700000100
  paths:
    - /tmp/one\\two
""",
        encoding="utf-8",
    )

    result = read_native_source(
        "linux_fish_history",
        path=str(history_file),
        os_type="linux",
    )

    assert result.status == "ok"
    assert result.row_count == 2
    assert result.rows[0]["完整指令"] == "git status"
    assert result.rows[0]["時間_UTC"] == "2023-11-14T22:13:20+00:00"
    assert result.rows[0]["首次加入時間_UTC"] == "2023-11-14T22:13:10+00:00"
    assert result.rows[0]["關聯路徑"] == ["/home/test/project"]
    assert result.rows[0]["工作目錄"] == "/home/test/project"
    assert result.rows[1]["基礎指令"] == "printf"
    assert result.rows[1]["完整指令"] == "printf first\nsecond"
    assert result.rows[1]["關聯路徑"] == [r"/tmp/one\two"]


def test_linux_fish_history_limit_and_invalid_timestamp(tmp_path: Path) -> None:
    history_file = tmp_path / "fish_history"
    history_file.write_text(
        "- cmd: first\n  when: invalid\n- cmd: second\n  when: 1700000000\n",
        encoding="utf-8",
    )

    result = fish_history.read_fish_history(history_file, limit=1)

    assert result.status == "ok"
    assert result.row_count == 1
    assert result.rows[0]["完整指令"] == "second"
    assert any("時間戳無效" in warning for warning in result.warnings)
