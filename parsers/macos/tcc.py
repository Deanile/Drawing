"""macOS TCC.db native reader (privacy permissions with dynamic schema tolerance)."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from core.models import ReadResult, ScanResult, SourceDescriptor
from core.security import open_sqlite_readonly_safe
from parsers.common import (
    build_error_result,
    build_ok_result,
    format_utc_iso,
    scan_candidate_paths,
)

_AUTH_VALUE_MAP = {
    0: "拒絕 (Denied)",
    1: "未知 (Unknown)",
    2: "允許 (Allowed)",
    3: "有限授權 (Limited)",
}

_AUTH_REASON_MAP = {
    0: "無 (None)",
    1: "錯誤 (Error)",
    2: "使用者同意 (User Consent)",
    3: "使用者設定 (User Set)",
    4: "系統設定 (System Set)",
    5: "服務政策 (Service Policy)",
    6: "MDM 政策 (MDM Policy)",
    7: "服務覆寫政策 (Override Policy)",
    8: "缺少使用說明 (Missing Usage String)",
    9: "提示逾時 (Prompt Timeout)",
    10: "預先授權 (Preflight Unknown)",
    11: "授權預設允許 (Entitled)",
    12: "App 類型政策 (App Type Policy)",
}

_CLIENT_TYPE_MAP = {
    0: "App Bundle ID",
    1: "執行檔路徑",
}

_SERVICE_LABELS = {
    "kTCCServiceSystemPolicyAllFiles": "完全磁碟取用權 (Full Disk Access)",
    "kTCCServiceSystemPolicyDesktopFolder": "桌面資料夾",
    "kTCCServiceSystemPolicyDocumentsFolder": "文件資料夾",
    "kTCCServiceSystemPolicyDownloadsFolder": "下載項目資料夾",
    "kTCCServiceSystemPolicyRemovableVolumes": "卸除式磁碟區",
    "kTCCServiceSystemPolicyNetworkVolumes": "網路磁碟區",
    "kTCCServiceSystemPolicySysAdminFiles": "系統管理檔案",
    "kTCCServiceSystemPolicyAppBundles": "App 管理",
    "kTCCServiceSystemPolicyAppData": "其他 App 資料",
    "kTCCServiceAccessibility": "輔助使用 (Accessibility)",
    "kTCCServiceScreenCapture": "螢幕錄製 (Screen Recording)",
    "kTCCServiceListenEvent": "輸入監控 (Input Monitoring)",
    "kTCCServicePostEvent": "事件傳送 (Post Event)",
    "kTCCServiceCamera": "相機 (Camera)",
    "kTCCServiceMicrophone": "麥克風 (Microphone)",
    "kTCCServiceAddressBook": "聯絡人 (Contacts)",
    "kTCCServiceCalendar": "行事曆 (Calendar)",
    "kTCCServiceReminders": "提醒事項 (Reminders)",
    "kTCCServicePhotos": "照片 (Photos)",
    "kTCCServiceMediaLibrary": "媒體資料庫",
    "kTCCServiceBluetoothAlways": "藍牙",
    "kTCCServiceAppleEvents": "自動化控制 (AppleEvents)",
    "kTCCServiceDeveloperTool": "開發者工具",
    "kTCCServiceLiverpool": "iCloud 資料",
    "kTCCServiceUbiquity": "iCloud Drive",
    "kTCCServiceFileProviderDomain": "檔案提供者網域",
    "kTCCServiceFocusStatus": "專注模式狀態",
    "kTCCServiceLocalNetwork": "區域網路",
    "kTCCServiceEndpointSecurityClient": "端點安全用戶端",
    "kTCCServiceSpeechRecognition": "語音辨識",
}


def get_source_descriptor() -> SourceDescriptor:
    """Return descriptor metadata for macOS ``TCC.db``."""
    return SourceDescriptor(
        os_type="macos",
        source_id="macos_tcc",
        name="TCC.db (App 隱私權限授權)",
        description="讀取使用者層與系統層 TCC.db 中的服務授權（相機、麥克風、完全磁碟取用權等）。",
        default_paths=[
            str(Path("/Library/Application Support/com.apple.TCC/TCC.db")),
            str(Path.home() / "Library" / "Application Support" / "com.apple.TCC" / "TCC.db"),
        ],
        supported_formats=[".db"],
        requires_full_disk_access=True,
    )


def scan_default_paths() -> ScanResult:
    """Scan system and user ``TCC.db`` paths."""
    desc = get_source_descriptor()
    return scan_candidate_paths(desc, [Path(p) for p in desc.default_paths])


def _read_single_tcc(db_path: Path, scope_label: str, limit: int) -> tuple[list[dict[str, Any]], Any]:
    rows: list[dict[str, Any]] = []
    with open_sqlite_readonly_safe(db_path) as (conn, copy_info):
        tables = {
            r["name"]
            for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
        }
        if "access" not in tables:
            raise ValueError(f"TCC.db 不含 access 資料表（實際資料表：{sorted(tables)[:10]}）")

        cols = {r["name"] for r in conn.execute("PRAGMA table_info(access)").fetchall()}

        def _col(name: str) -> str:
            return name if name in cols else f"NULL AS {name}"

        order_col = "last_modified" if "last_modified" in cols else "rowid"
        sql = f"""
            SELECT
                {_col('service')},
                {_col('client')},
                {_col('client_type')},
                {_col('auth_value')},
                {_col('allowed')},
                {_col('auth_reason')},
                {_col('prompt_count')},
                {_col('last_modified')}
            FROM access
            ORDER BY {order_col} DESC
            LIMIT ?
        """
        for r in conn.execute(sql, (limit,)).fetchall():
            raw_mod = r["last_modified"]
            mod_utc: str | None = None
            if isinstance(raw_mod, (int, float)) and raw_mod > 0:
                try:
                    mod_utc = format_utc_iso(datetime.fromtimestamp(float(raw_mod), tz=timezone.utc))
                except (OverflowError, OSError, ValueError):
                    mod_utc = None

            auth_val = r["auth_value"] if r["auth_value"] is not None else r["allowed"]
            if auth_val is not None:
                status_text = _AUTH_VALUE_MAP.get(int(auth_val), f"代碼 {auth_val}")
            else:
                status_text = ""

            raw_service = r["service"] or ""
            raw_client_type = r["client_type"]
            raw_auth_reason = r["auth_reason"]
            client_type_label = (
                _CLIENT_TYPE_MAP.get(int(raw_client_type), f"代碼 {raw_client_type}")
                if raw_client_type is not None
                else ""
            )
            auth_reason_label = (
                _AUTH_REASON_MAP.get(int(raw_auth_reason), f"代碼 {raw_auth_reason}")
                if raw_auth_reason is not None
                else ""
            )

            rows.append(
                {
                    "層級": scope_label,
                    "最後修改時間_UTC": mod_utc,
                    "服務名稱": _SERVICE_LABELS.get(raw_service, raw_service),
                    "授權狀態": status_text,
                    "應用程式_Client": r["client"] or "",
                    "授權原因": auth_reason_label,
                    "Client類型說明": client_type_label,
                    "提示次數": r["prompt_count"],
                    "授權服務": raw_service,
                    "Client類型": raw_client_type,
                    "授權原因代碼": raw_auth_reason,
                    "原始Epoch時間": raw_mod,
                    "來源資料庫": str(db_path),
                }
            )
        return rows, copy_info


def read_tcc(path: str | Path | None = None, limit: int = 2000) -> ReadResult:
    """Read macOS system and/or user ``TCC.db`` strictly read-only."""
    desc = get_source_descriptor()
    safe_limit = max(1, min(int(limit), 20000))
    warnings: list[str] = []
    all_rows: list[dict[str, Any]] = []
    used_paths: list[str] = []
    last_copy_info = None

    targets: list[tuple[Path, str]]
    if path is not None:
        targets = [(Path(path), "指定檔案")]
    else:
        targets = [
            (Path(desc.default_paths[0]), "系統層 (System)"),
            (Path(desc.default_paths[1]), "使用者層 (User)"),
        ]

    first_perm_err: PermissionError | None = None
    first_other_err: Exception | None = None

    for db_path, scope in targets:
        try:
            rows, copy_info = _read_single_tcc(db_path, scope, safe_limit)
            all_rows.extend(rows)
            used_paths.append(str(db_path))
            if copy_info is not None:
                last_copy_info = copy_info
        except PermissionError as exc:
            if first_perm_err is None:
                first_perm_err = exc
            warnings.append(f"{scope} ({db_path}): 權限不足，已略過。")
        except FileNotFoundError:
            warnings.append(f"{scope} ({db_path}): 檔案不存在，已略過。")
        except Exception as exc:  # noqa: BLE001
            if first_other_err is None:
                first_other_err = exc
            warnings.append(f"{scope} ({db_path}): 讀取失敗 ({exc})")

    if all_rows or used_paths:
        return build_ok_result(
            desc,
            " | ".join(used_paths),
            all_rows,
            warnings=warnings,
            copy_info=last_copy_info,
        )
    if first_perm_err is not None:
        return build_error_result(desc, targets[0][0], first_perm_err, warnings=warnings)
    if first_other_err is not None:
        return build_error_result(desc, targets[0][0], first_other_err, warnings=warnings)
    return build_error_result(
        desc,
        " | ".join(str(p) for p, _ in targets),
        FileNotFoundError("找不到任何可讀取的 TCC.db"),
        warnings=warnings,
    )
