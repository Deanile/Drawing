"""Linux native artifact readers (auth.log & shell history) returning native ``ReadResult``."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from typing import Any

from core.models import ReadResult, ScanResult, SourceDescriptor
from core.security import open_file_readonly_safe
from parsers.common import build_error_result, build_ok_result, scan_candidate_paths
from parsers.linux.fish_history import (
    get_source_descriptor as get_fish_history_descriptor,
    read_fish_history,
    scan_default_paths as scan_fish_history_default_paths,
)
from parsers.linux_parser import parse_linux_auth_log, parse_linux_shell_history


def get_auth_log_descriptor() -> SourceDescriptor:
    """Return descriptor metadata for Linux ``auth.log`` / ``secure``."""
    return SourceDescriptor(
        os_type="linux",
        source_id="linux_auth_log",
        name="auth.log / secure (SSH 與 sudo 紀錄)",
        description="Linux 登入認證與 sudo 提權紀錄。",
        default_paths=[
            str(Path("/var/log/auth.log")),
            str(Path("/var/log/secure")),
        ],
        supported_formats=[".log"],
        requires_admin=True,
    )


def get_shell_history_descriptor() -> SourceDescriptor:
    """Return descriptor metadata for Linux shell history files."""
    home = Path.home()
    return SourceDescriptor(
        os_type="linux",
        source_id="linux_shell_history",
        name="Shell History (.zsh_history / .bash_history)",
        description="本機終端機歷史指令與時間戳。",
        default_paths=[
            str(home / ".zsh_history"),
            str(home / ".bash_history"),
        ],
        supported_formats=[".zsh_history", ".bash_history"],
        requires_admin=False,
    )


def scan_auth_log_default_paths() -> ScanResult:
    desc = get_auth_log_descriptor()
    return scan_candidate_paths(desc, [Path(p) for p in desc.default_paths])


def scan_shell_history_default_paths() -> ScanResult:
    desc = get_shell_history_descriptor()
    return scan_candidate_paths(desc, [Path(p) for p in desc.default_paths])


def read_auth_log(path: str | Path | None = None, limit: int = 2000) -> ReadResult:
    """Read Linux ``auth.log`` / ``secure`` into source-native rows."""
    desc = get_auth_log_descriptor()
    targets = [Path(path)] if path is not None else [Path(p) for p in desc.default_paths]
    first_err: Exception | None = None

    for candidate in targets:
        try:
            with open_file_readonly_safe(candidate) as (readable, copy_info):
                events = parse_linux_auth_log(readable)
            rows: list[dict[str, Any]] = []
            for ev in events[-limit:]:
                rows.append(
                    {
                        "時間_UTC": ev.timestamp_utc.isoformat(),
                        "主機": ev.details.get("host", ""),
                        "服務": ev.details.get("service", ""),
                        "事件類型": ev.action,
                        "使用者": ev.actor_or_app,
                        "來源IP": ev.details.get("source_ip", ""),
                        "連接埠": ev.details.get("port"),
                        "指令或訊息": ev.details.get("command_args") or ev.details.get("raw_message", ""),
                    }
                )
            return build_ok_result(desc, candidate, rows, copy_info=copy_info)
        except Exception as exc:  # noqa: BLE001
            if first_err is None:
                first_err = exc

    return build_error_result(desc, targets[0], first_err or FileNotFoundError("找不到 auth.log"))


def read_shell_history(path: str | Path | None = None, limit: int = 2000) -> ReadResult:
    """Read Linux/macOS ``.zsh_history`` or ``.bash_history`` into source-native rows."""
    desc = get_shell_history_descriptor()
    targets = [Path(path)] if path is not None else [Path(p) for p in desc.default_paths]
    rows: list[dict[str, Any]] = []
    warnings: list[str] = []
    first_err: Exception | None = None
    used_path: Path | None = None

    for candidate in targets:
        try:
            with open_file_readonly_safe(candidate) as (readable, _copy_info):
                events = parse_linux_shell_history(readable)
            used_path = candidate
            for ev in events[-limit:]:
                rows.append(
                    {
                        "執行時間_UTC": ev.timestamp_utc.isoformat(),
                        "Shell": ev.details.get("shell", ""),
                        "基礎指令": ev.actor_or_app,
                        "完整指令": ev.details.get("command_args", ""),
                        "耗時秒數": ev.details.get("elapsed_seconds"),
                        "來源檔案": str(candidate),
                    }
                )
        except PermissionError as exc:
            if first_err is None:
                first_err = exc
            warnings.append(f"{candidate}: 權限不足，已略過。")
        except FileNotFoundError:
            pass
        except Exception as exc:  # noqa: BLE001
            if first_err is None:
                first_err = exc
            warnings.append(f"{candidate}: {exc}")

    if rows or used_path is not None:
        return build_ok_result(desc, used_path or targets[0], rows, warnings=warnings)
    return build_error_result(
        desc,
        targets[0],
        first_err or FileNotFoundError("找不到 Shell 歷史檔"),
        warnings=warnings,
    )


LINUX_SOURCE_REGISTRY: dict[
    str,
    tuple[Callable[[], SourceDescriptor], Callable[[], ScanResult], Callable[..., ReadResult]],
] = {
    "linux_auth_log": (
        get_auth_log_descriptor,
        scan_auth_log_default_paths,
        read_auth_log,
    ),
    "linux_shell_history": (
        get_shell_history_descriptor,
        scan_shell_history_default_paths,
        read_shell_history,
    ),
    "linux_fish_history": (
        get_fish_history_descriptor,
        scan_fish_history_default_paths,
        read_fish_history,
    ),
}

__all__ = [
    "LINUX_SOURCE_REGISTRY",
    "read_fish_history",
    "read_auth_log",
    "read_shell_history",
]
