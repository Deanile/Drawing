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

            rows.append(
                {
                    "層級": scope_label,
                    "最後修改時間_UTC": mod_utc,
                    "授權服務": r["service"] or "",
                    "應用程式_Client": r["client"] or "",
                    "授權狀態": status_text,
                    "Client類型": r["client_type"],
                    "授權原因代碼": r["auth_reason"],
                    "提示次數": r["prompt_count"],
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
