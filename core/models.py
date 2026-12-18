"""Data models for ForensicMind native OS artifact viewer and optional unified tools."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator

OSType = Literal["macos", "windows", "linux"]
EventCategory = Literal[
    "app_usage",
    "device_state",
    "command_exec",
    "auth_event",
    "file_or_web",
]
ScanStatus = Literal[
    "available",
    "permission_denied",
    "not_found",
    "error",
    "unsupported",
]
ReadStatus = Literal[
    "ok",
    "empty",
    "permission_denied",
    "not_found",
    "missing_dependency",
    "unsupported",
    "error",
]


def _ensure_utc_datetime(value: datetime) -> datetime:
    """Normalize a datetime instance to timezone-aware UTC."""
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


class SourceDescriptor(BaseModel):
    """Static descriptor for a native OS artifact source."""

    os_type: OSType = Field(..., description="Target operating system.")
    source_id: str = Field(..., description="Stable unique source identifier.")
    name: str = Field(..., description="Human-readable source display name.")
    description: str = Field(default="", description="Short description of native contents.")
    default_paths: list[str] = Field(
        default_factory=list, description="Typical native file or directory paths."
    )
    supported_formats: list[str] = Field(
        default_factory=list, description="Supported file extensions or formats."
    )
    requires_admin: bool = Field(
        default=False, description="Whether Windows Administrator privilege is typically required."
    )
    requires_full_disk_access: bool = Field(
        default=False, description="Whether macOS Full Disk Access is typically required."
    )
    experimental: bool = Field(
        default=False, description="Whether this reader is experimental or reserved."
    )


class FileCopyInfo(BaseModel):
    """Metadata describing a temporary read-only copy created for lock bypass."""

    original_path: str
    temp_copy_path: str
    temp_dir: str = ""
    copied_for_lock_bypass: bool = True
    copied_sidecars: list[str] = Field(default_factory=list)


class ScanResult(BaseModel):
    """Availability and permission probe result for a native OS artifact source."""

    source_id: str
    source_name: str = ""
    os_type: OSType = "macos"
    found_paths: list[str] = Field(default_factory=list)
    readable: bool = False
    locked: bool = False
    status: ScanStatus = "not_found"
    permission_note: str = ""
    error: str | None = None


class ReadResult(BaseModel):
    """Structured native output from reading a single OS artifact source.

    Each source preserves its own native columns in ``rows`` and ``columns`` without
    forcing conversion into a single unified event schema.
    """

    source_id: str
    source_name: str = ""
    os_type: OSType = "macos"
    source_path: str | None = None
    status: ReadStatus = "ok"
    rows: list[dict[str, Any]] = Field(default_factory=list)
    columns: list[str] = Field(default_factory=list)
    row_count: int = Field(default=0, ge=0)
    warnings: list[str] = Field(default_factory=list)
    error: str | None = None
    copy_info: FileCopyInfo | None = None
    parsed_at_utc: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc),
        description="Timezone-aware UTC timestamp when reading finished.",
    )

    @field_validator("parsed_at_utc")
    @classmethod
    def _validate_parsed_at_utc(cls, value: datetime) -> datetime:
        return _ensure_utc_datetime(value)


class UnifiedEvent(BaseModel):
    """Legacy normalized forensic event retained for optional AI/MCP modules."""

    event_id: str = Field(..., description="Unique identifier for the forensic event.")
    timestamp_utc: datetime = Field(
        ..., description="Timezone-aware UTC timestamp of the event."
    )
    os_type: OSType = Field(..., description="Source operating system.")
    artifact_source: str = Field(..., description="Source artifact filename.")
    event_category: EventCategory = Field(..., description="Normalized event category.")
    actor_or_app: str = Field(
        ..., description="Application name, Bundle ID, command, or user account."
    )
    action: str = Field(..., description="Normalized action verb.")
    details: dict[str, Any] = Field(
        default_factory=dict,
        description="Additional contextual metadata extracted from the artifact.",
    )

    @field_validator("timestamp_utc")
    @classmethod
    def _validate_timestamp_utc(cls, value: datetime) -> datetime:
        return _ensure_utc_datetime(value)


class EvidenceMetadata(BaseModel):
    """Optional integrity metadata for an ingested forensic evidence file."""

    file_name: str
    file_path: str
    file_size_bytes: int = Field(..., ge=0)
    sha256: str
    md5: str
    detected_os: OSType
    artifact_type: str
    ingested_at_utc: datetime
    event_count: int = Field(..., ge=0)

    @field_validator("ingested_at_utc")
    @classmethod
    def _validate_ingested_at_utc(cls, value: datetime) -> datetime:
        return _ensure_utc_datetime(value)


class ForensicReport(BaseModel):
    """Structured forensic investigation report with optional hash records."""

    title: str
    generated_at_utc: datetime
    evidence_list: list[EvidenceMetadata] = Field(default_factory=list)
    executive_summary: str
    timeline_findings: str
    risk_assessment: str
    markdown_content: str
    html_content: str = ""

    @field_validator("generated_at_utc")
    @classmethod
    def _validate_generated_at_utc(cls, value: datetime) -> datetime:
        return _ensure_utc_datetime(value)
