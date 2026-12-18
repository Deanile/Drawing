"""macOS native artifact readers package."""

from __future__ import annotations

from collections.abc import Callable

from core.models import ReadResult, ScanResult, SourceDescriptor
from parsers.macos import (
    fsevents_biome,
    knowledgec,
    quarantine,
    safari,
    shared_file_list,
    spotlight,
    tcc,
    unified_logs,
)

MACOS_SOURCE_REGISTRY: dict[
    str,
    tuple[Callable[[], SourceDescriptor], Callable[[], ScanResult], Callable[..., ReadResult]],
] = {
    "macos_knowledgec": (
        knowledgec.get_source_descriptor,
        knowledgec.scan_default_paths,
        knowledgec.read_knowledgec,
    ),
    "macos_quarantine": (
        quarantine.get_source_descriptor,
        quarantine.scan_default_paths,
        quarantine.read_quarantine,
    ),
    "macos_shared_file_list": (
        shared_file_list.get_source_descriptor,
        shared_file_list.scan_default_paths,
        shared_file_list.read_shared_file_list,
    ),
    "macos_spotlight": (
        spotlight.get_source_descriptor,
        spotlight.scan_default_paths,
        spotlight.read_spotlight,
    ),
    "macos_safari_history": (
        safari.get_history_descriptor,
        safari.scan_history_default_paths,
        safari.read_safari_history,
    ),
    "macos_safari_downloads": (
        safari.get_downloads_descriptor,
        safari.scan_downloads_default_paths,
        safari.read_safari_downloads,
    ),
    "macos_tcc": (
        tcc.get_source_descriptor,
        tcc.scan_default_paths,
        tcc.read_tcc,
    ),
    "macos_unified_logs": (
        unified_logs.get_source_descriptor,
        unified_logs.scan_default_paths,
        unified_logs.read_unified_logs,
    ),
    "macos_fsevents_biome": (
        fsevents_biome.get_source_descriptor,
        fsevents_biome.scan_default_paths,
        fsevents_biome.read_fsevents_biome,
    ),
}

__all__ = [
    "MACOS_SOURCE_REGISTRY",
    "fsevents_biome",
    "knowledgec",
    "quarantine",
    "safari",
    "shared_file_list",
    "spotlight",
    "tcc",
    "unified_logs",
]
