"""Windows native artifact readers package."""

from __future__ import annotations

from collections.abc import Callable

from core.models import ReadResult, ScanResult, SourceDescriptor
from parsers.windows import (
    activities_cache,
    evtx,
    jumplists,
    prefetch,
    recent_lnk,
    recycle_bin,
    registry_ntuser,
    srum,
)

WINDOWS_SOURCE_REGISTRY: dict[
    str,
    tuple[Callable[[], SourceDescriptor], Callable[[], ScanResult], Callable[..., ReadResult]],
] = {
    "windows_activities_cache": (
        activities_cache.get_source_descriptor,
        activities_cache.scan_default_paths,
        activities_cache.read_activities_cache,
    ),
    "windows_jumplists": (
        jumplists.get_source_descriptor,
        jumplists.scan_default_paths,
        jumplists.read_jumplists,
    ),
    "windows_recent_lnk": (
        recent_lnk.get_source_descriptor,
        recent_lnk.scan_default_paths,
        recent_lnk.read_recent_lnk,
    ),
    "windows_recycle_bin": (
        recycle_bin.get_source_descriptor,
        recycle_bin.scan_default_paths,
        recycle_bin.read_recycle_bin,
    ),
    "windows_prefetch": (
        prefetch.get_source_descriptor,
        prefetch.scan_default_paths,
        prefetch.read_prefetch,
    ),
    "windows_srum": (
        srum.get_source_descriptor,
        srum.scan_default_paths,
        srum.read_srum,
    ),
    "windows_evtx": (
        evtx.get_source_descriptor,
        evtx.scan_default_paths,
        evtx.read_evtx,
    ),
    "windows_ntuser_dat": (
        registry_ntuser.get_source_descriptor,
        registry_ntuser.scan_default_paths,
        registry_ntuser.read_ntuser_dat,
    ),
}

__all__ = [
    "WINDOWS_SOURCE_REGISTRY",
    "activities_cache",
    "evtx",
    "jumplists",
    "prefetch",
    "recent_lnk",
    "recycle_bin",
    "registry_ntuser",
    "srum",
]
