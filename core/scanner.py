"""OS-aware native artifact scanner using ``platform.system()``."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from core.models import OSType, ReadResult, ScanResult, SourceDescriptor
from core.security import get_current_os_type
from parsers.linux import LINUX_SOURCE_REGISTRY
from parsers.macos import MACOS_SOURCE_REGISTRY
from parsers.windows import WINDOWS_SOURCE_REGISTRY

SourceEntry = tuple[
    Callable[[], SourceDescriptor],
    Callable[[], ScanResult],
    Callable[..., ReadResult],
]

_ALL_REGISTRIES: dict[str, dict[str, SourceEntry]] = {
    "macos": MACOS_SOURCE_REGISTRY,
    "windows": WINDOWS_SOURCE_REGISTRY,
    "linux": LINUX_SOURCE_REGISTRY,
}


def get_source_registry(os_type: OSType | str | None = None) -> dict[str, SourceEntry]:
    """Return the native source registry for the given or auto-detected OS."""
    target_os = (os_type or get_current_os_type()).lower()
    if target_os == "darwin":
        target_os = "macos"
    return _ALL_REGISTRIES.get(target_os, {})


def list_native_sources(os_type: OSType | str | None = None) -> list[SourceDescriptor]:
    """Return ``SourceDescriptor`` entries for the specified or current OS."""
    if os_type == "all":
        descriptors: list[SourceDescriptor] = []
        for reg in _ALL_REGISTRIES.values():
            for get_desc, _, _ in reg.values():
                descriptors.append(get_desc())
        return descriptors
    reg = get_source_registry(os_type)
    return [get_desc() for get_desc, _, _ in reg.values()]


def scan_native_sources(
    os_type: OSType | str | None = None,
    source_ids: list[str] | None = None,
) -> list[ScanResult]:
    """Probe availability and permissions of native sources without raising errors."""
    reg = get_source_registry(os_type)
    selected_ids = source_ids if source_ids is not None else list(reg.keys())
    results: list[ScanResult] = []
    for sid in selected_ids:
        entry = reg.get(sid)
        if entry is None:
            continue
        get_desc, scan_fn, _ = entry
        desc = get_desc()
        try:
            results.append(scan_fn())
        except Exception as exc:  # noqa: BLE001
            results.append(
                ScanResult(
                    source_id=desc.source_id,
                    source_name=desc.name,
                    os_type=desc.os_type,
                    found_paths=[],
                    readable=False,
                    status="error",
                    error=str(exc),
                )
            )
    return results


def read_native_source(
    source_id: str,
    path: str | None = None,
    os_type: OSType | str | None = None,
    **kwargs: Any,
) -> ReadResult:
    """Read a single native source by ``source_id``, gracefully capturing all errors."""
    target_reg = get_source_registry(os_type)
    entry = target_reg.get(source_id)
    if entry is None:
        # Fallback: search across all OS registries so manual cross-OS files can be read.
        for reg in _ALL_REGISTRIES.values():
            if source_id in reg:
                entry = reg[source_id]
                break

    if entry is None:
        resolved_os: OSType = (
            os_type  # type: ignore[assignment]
            if os_type in ("macos", "windows", "linux")
            else get_current_os_type()  # type: ignore[assignment]
        )
        return ReadResult(
            source_id=source_id,
            source_name=source_id,
            os_type=resolved_os,
            source_path=path,
            status="unsupported",
            error=f"未知的資料來源 ID：{source_id}",
        )

    get_desc, _, read_fn = entry
    desc = get_desc()
    try:
        if path is not None:
            return read_fn(path=path, **kwargs)
        return read_fn(**kwargs)
    except Exception as exc:  # noqa: BLE001
        return ReadResult(
            source_id=desc.source_id,
            source_name=desc.name,
            os_type=desc.os_type,
            source_path=path,
            status="error",
            error=str(exc),
        )


def scan_and_read_local_os(
    source_ids: list[str] | None = None,
    os_type: OSType | str | None = None,
) -> tuple[str, list[ReadResult]]:
    """Auto-detect the current OS via ``platform.system()``, scan, and read selected native sources.

    Never crashes on missing files, permission errors, missing optional packages, or
    unsupported binary formats.

    Returns:
        Tuple of ``(detected_os, read_results)``.
    """
    detected_os = (os_type or get_current_os_type()).lower()
    if detected_os == "darwin":
        detected_os = "macos"

    reg = get_source_registry(detected_os)
    selected_ids = source_ids if source_ids is not None else list(reg.keys())
    results: list[ReadResult] = []
    for sid in selected_ids:
        if sid not in reg:
            continue
        results.append(read_native_source(sid, os_type=detected_os))
    return detected_os, results
