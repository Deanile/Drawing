"""Windows Jump Lists (.automaticDestinations-ms) reader with graceful fallback."""

from __future__ import annotations

import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from core.models import ReadResult, ScanResult, SourceDescriptor
from core.security import open_file_readonly_safe
from parsers.common import (
    build_error_result,
    build_ok_result,
    format_utc_iso,
    scan_candidate_paths,
)


def _default_jumplist_dir() -> Path:
    appdata = os.environ.get("APPDATA")
    if appdata:
        return Path(appdata) / "Microsoft" / "Windows" / "Recent" / "AutomaticDestinations"
    return Path.home() / "AppData" / "Roaming" / "Microsoft" / "Windows" / "Recent" / "AutomaticDestinations"


def get_source_descriptor() -> SourceDescriptor:
    """Return descriptor metadata for Windows Jump Lists."""
    return SourceDescriptor(
        os_type="windows",
        source_id="windows_jumplists",
        name="Jump Lists (.automaticDestinations-ms)",
        description="Windows 工作列常用/近期開啟檔案清單（選用 olefile 可進一步展開串流）。",
        default_paths=[str(_default_jumplist_dir())],
        supported_formats=[".automaticDestinations-ms"],
        requires_admin=False,
    )


def _discover_files(root: Path) -> list[Path]:
    if not root.is_dir():
        return []
    return sorted(root.glob("*.automaticDestinations-ms"))


def scan_default_paths() -> ScanResult:
    """Scan default Windows AutomaticDestinations directory."""
    desc = get_source_descriptor()
    root = _default_jumplist_dir()
    return scan_candidate_paths(desc, [root], extra_glob_fn=lambda: _discover_files(root))


def read_jumplists(path: str | Path | None = None, max_files: int = 200) -> ReadResult:
    """Read Jump List OLE streams if ``olefile`` is installed; otherwise return file metadata."""
    desc = get_source_descriptor()
    target = Path(path) if path is not None else _default_jumplist_dir()
    warnings: list[str] = []

    try:
        files = _discover_files(target) if target.is_dir() else [target]
        if not files:
            return build_error_result(
                desc, target, FileNotFoundError(f"找不到 Jump Lists 檔案：{target}")
            )

        try:
            import olefile  # type: ignore[import-not-found]
        except ImportError:
            olefile = None
            warnings.append("未安裝選用套件 olefile；目前僅列出 Jump List 檔案層級中繼資料。")

        rows: list[dict[str, Any]] = []
        for jf in files[:max_files]:
            try:
                st = jf.stat()
                mtime_iso = format_utc_iso(datetime.fromtimestamp(st.st_mtime, tz=timezone.utc))
                app_id = jf.name.split(".", 1)[0]
                if olefile is None:
                    rows.append(
                        {
                            "AppID_雜湊": app_id,
                            "檔案名稱": jf.name,
                            "串流名稱": "",
                            "串流大小_Bytes": st.st_size,
                            "修改時間_UTC": mtime_iso,
                            "來源路徑": str(jf),
                        }
                    )
                else:
                    with open_file_readonly_safe(jf) as (readable_path, _copy_info):
                        with olefile.OleFileIO(str(readable_path)) as ole:
                            for stream in ole.listdir(streams=True, storages=False):
                                sname = "/".join(stream)
                                ssize = ole.get_size(stream)
                                rows.append(
                                    {
                                        "AppID_雜湊": app_id,
                                        "檔案名稱": jf.name,
                                        "串流名稱": sname,
                                        "串流大小_Bytes": ssize,
                                        "修改時間_UTC": mtime_iso,
                                        "來源路徑": str(jf),
                                    }
                                )
            except Exception as exc:  # noqa: BLE001
                warnings.append(f"{jf.name}: {exc}")

        return build_ok_result(desc, target, rows, warnings=warnings)
    except Exception as exc:  # noqa: BLE001
        return build_error_result(desc, target, exc, warnings=warnings)
