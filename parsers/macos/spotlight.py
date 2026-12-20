"""macOS Spotlight / mdls read-only metadata reader."""

from __future__ import annotations

import re
import shutil
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from core.models import ReadResult, ScanResult, SourceDescriptor
from core.security import probe_path_access
from parsers.common import (
    build_error_result,
    build_ok_result,
    extract_domain,
    format_human_size,
    format_utc_iso,
)

_UNICODE_ESCAPE_RE = re.compile(r"\\U([0-9a-fA-F]{4})")

_KEY_LABELS: dict[str, str] = {
    "kMDItemFSName": "檔名",
    "kMDItemKind": "類型",
    "kMDItemContentType": "UTI類型",
    "kMDItemFSSize": "大小_Bytes",
    "kMDItemLastUsedDate": "最後開啟時間_UTC",
    "kMDItemContentCreationDate": "建立時間_UTC",
    "kMDItemContentModificationDate": "修改時間_UTC",
    "kMDItemDateAdded": "加入時間_UTC",
    "kMDItemWhereFroms": "下載來源URL",
    "kMDItemAuthors": "作者",
    "kMDItemCreator": "建立程式",
}

_DATE_KEYS = {
    "kMDItemLastUsedDate",
    "kMDItemContentCreationDate",
    "kMDItemContentModificationDate",
    "kMDItemDateAdded",
}


def _clean_mdls_value(key: str, raw_val: str) -> str:
    """Strip surrounding quotes, decode ``\\Uxxxx`` escapes, and normalize timestamps."""
    text = raw_val.strip()
    if not text:
        return ""
    if " | " in text and key == "kMDItemWhereFroms":
        parts = [_clean_mdls_value(key, part) for part in text.split(" | ")]
        return " | ".join(p for p in parts if p)
    if len(text) >= 2 and text[0] == '"' and text[-1] == '"':
        text = text[1:-1]
    text = _UNICODE_ESCAPE_RE.sub(lambda m: chr(int(m.group(1), 16)), text)
    if key in _DATE_KEYS:
        for fmt in ("%Y-%m-%d %H:%M:%S %z", "%Y-%m-%d %H:%M:%S"):
            try:
                dt = datetime.strptime(text, fmt)
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=timezone.utc)
                return format_utc_iso(dt) or text
            except ValueError:
                continue
        return ""
    return text


def get_source_descriptor() -> SourceDescriptor:
    """Return descriptor metadata for macOS Spotlight ``mdls``."""
    return SourceDescriptor(
        os_type="macos",
        source_id="macos_spotlight",
        name="Spotlight / mdls (檔案下載來源與中繼資料)",
        description="透過唯讀 mdls 指令讀取下載或桌面目錄檔案的最後開啟時間、建立/修改時間與 kMDItemWhereFroms。",
        default_paths=[
            str(Path.home() / "Downloads"),
            str(Path.home() / "Desktop"),
        ],
        supported_formats=["mdls"],
        requires_full_disk_access=False,
    )


def scan_default_paths() -> ScanResult:
    """Check whether ``mdls`` is available and default user folders can be read."""
    desc = get_source_descriptor()
    if shutil.which("mdls") is None:
        return ScanResult(
            source_id=desc.source_id,
            source_name=desc.name,
            os_type="macos",
            found_paths=[],
            readable=False,
            status="unsupported",
            error="此系統找不到 mdls 指令（僅支援 macOS）。",
        )

    readable: list[str] = []
    denied: list[str] = []
    for raw in desc.default_paths:
        status, err = probe_path_access(raw)
        if status == "readable":
            readable.append(raw)
        elif status == "permission_denied":
            denied.append(f"{raw}: {err or 'Permission denied'}")

    if readable:
        return ScanResult(
            source_id=desc.source_id,
            source_name=desc.name,
            os_type="macos",
            found_paths=readable,
            readable=True,
            status="available",
            error="; ".join(denied) if denied else None,
        )
    if denied:
        return ScanResult(
            source_id=desc.source_id,
            source_name=desc.name,
            os_type="macos",
            found_paths=[str(p) for p in desc.default_paths],
            readable=False,
            status="permission_denied",
            permission_note="請確認終端機具備存取「下載項目 / 桌面」或 Full Disk Access 權限。",
            error="; ".join(denied),
        )
    return ScanResult(
        source_id=desc.source_id,
        source_name=desc.name,
        os_type="macos",
        found_paths=[],
        readable=False,
        status="not_found",
    )


def _parse_mdls_output(raw_text: str) -> dict[str, str]:
    """Parse key/value pairs from ``mdls`` stdout."""
    parsed: dict[str, str] = {}
    current_key: str | None = None
    buffer: list[str] = []

    for line in raw_text.splitlines():
        if " = " in line and not line.startswith(" "):
            if current_key is not None:
                parsed[current_key] = " ".join(buffer).strip()
            key, val = line.split(" = ", 1)
            current_key = key.strip()
            val_clean = val.strip()
            if val_clean == "(null)":
                buffer = [""]
            elif val_clean == "(":
                buffer = []
            else:
                buffer = [val_clean]
        elif current_key is not None:
            stripped = line.strip().strip('",')
            if stripped == ")":
                parsed[current_key] = " | ".join(b for b in buffer if b)
                current_key = None
                buffer = []
            elif stripped:
                buffer.append(stripped)

    if current_key is not None:
        parsed[current_key] = " ".join(buffer).strip()
    return parsed


def read_spotlight(
    path: str | Path | None = None,
    max_files: int = 50,
) -> ReadResult:
    """Run read-only ``mdls`` on a file or top-level files inside a directory."""
    desc = get_source_descriptor()
    if shutil.which("mdls") is None:
        return build_error_result(
            desc,
            path,
            "此系統找不到 mdls 指令（僅支援 macOS）。",
            status_override="unsupported",
        )

    warnings: list[str] = []
    targets: list[Path] = []
    target_label = str(path) if path is not None else desc.default_paths[0]

    try:
        search_roots = [Path(path).expanduser()] if path is not None else [Path(p) for p in desc.default_paths]
        any_dir_readable = False
        first_perm_err: PermissionError | None = None

        for root in search_roots:
            access, err = probe_path_access(root)
            if access == "permission_denied":
                if first_perm_err is None:
                    first_perm_err = PermissionError(f"無權限存取目錄：{root} ({err})")
                warnings.append(f"{root}: 權限不足，已略過。")
                continue
            if access != "readable":
                continue
            any_dir_readable = True
            if root.is_file():
                targets.append(root)
            else:
                entries = sorted(
                    (p for p in root.iterdir() if p.is_file() and not p.name.startswith(".")),
                    key=lambda p: p.stat().st_mtime,
                    reverse=True,
                )
                targets.extend(entries[:max_files])

        if not any_dir_readable and first_perm_err is not None:
            return build_error_result(desc, target_label, first_perm_err, warnings=warnings)

        if not targets:
            return build_ok_result(desc, target_label, [], warnings=warnings)

        rows: list[dict[str, Any]] = []
        for file_path in targets[:max_files]:
            cmd = ["mdls", "-name", "kMDItemFSName", "-name", "kMDItemKind",
                   "-name", "kMDItemContentType", "-name", "kMDItemFSSize",
                   "-name", "kMDItemLastUsedDate", "-name", "kMDItemContentCreationDate",
                   "-name", "kMDItemContentModificationDate", "-name", "kMDItemDateAdded",
                   "-name", "kMDItemWhereFroms", "-name", "kMDItemAuthors",
                   "-name", "kMDItemCreator", str(file_path)]
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=10,
                shell=False,
                check=False,
            )
            if proc.returncode != 0:
                warnings.append(f"{file_path.name}: mdls 錯誤 ({proc.stderr.strip()})")
                continue
            parsed = _parse_mdls_output(proc.stdout)
            row: dict[str, Any] = {"檔案路徑": str(file_path)}
            for md_key, label in _KEY_LABELS.items():
                raw_value = parsed.get(md_key, "")
                cleaned_value = _clean_mdls_value(md_key, raw_value)
                if md_key in _DATE_KEYS:
                    raw_label = f"{label.removesuffix('_UTC')}_原始"
                    row[raw_label] = raw_value
                    row[label] = cleaned_value or None
                else:
                    row[label] = cleaned_value

            row["大小_易讀"] = format_human_size(row.get("大小_Bytes")) or None
            row["下載來源網域"] = extract_domain(row.get("下載來源URL"))
            rows.append(row)

        return build_ok_result(desc, target_label, rows, warnings=warnings)
    except subprocess.TimeoutExpired:
        return build_error_result(desc, target_label, "mdls 執行逾時", warnings=warnings)
    except Exception as exc:  # noqa: BLE001
        return build_error_result(desc, target_label, exc, warnings=warnings)
