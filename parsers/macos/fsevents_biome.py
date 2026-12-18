"""macOS FSEvents / Biome SEGB placeholder reader (Phase 3 experimental)."""

from __future__ import annotations

from pathlib import Path

from core.models import ReadResult, ScanResult, SourceDescriptor
from parsers.common import build_error_result, scan_candidate_paths


def get_source_descriptor() -> SourceDescriptor:
    """Return descriptor metadata for macOS FSEvents / Biome (experimental/reserved)."""
    return SourceDescriptor(
        os_type="macos",
        source_id="macos_fsevents_biome",
        name="FSEvents / Biome SEGB (實驗性預留)",
        description="Phase 3 預留項目：目前僅偵測路徑與權限狀態，尚未實作二進位 SEGB / fseventsd 解碼。",
        default_paths=[
            str(Path("/.fseventsd")),
            str(Path.home() / "Library" / "Biome"),
        ],
        supported_formats=[".segb", "fseventsd"],
        requires_full_disk_access=True,
        experimental=True,
    )


def scan_default_paths() -> ScanResult:
    """Check presence and readability of FSEvents / Biome directories."""
    desc = get_source_descriptor()
    return scan_candidate_paths(desc, [Path(p) for p in desc.default_paths])


def read_fsevents_biome(path: str | Path | None = None) -> ReadResult:
    """Placeholder reader clearly flagging FSEvents / Biome as not yet implemented."""
    desc = get_source_descriptor()
    return build_error_result(
        desc,
        path or ", ".join(desc.default_paths),
        "尚未支援：FSEvents / Biome SEGB 為 Phase 3 實驗性預留來源。",
        status_override="unsupported",
    )
