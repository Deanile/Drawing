"""Pydantic data models for unified cross-platform forensic artifacts."""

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


def _ensure_utc_datetime(value: datetime) -> datetime:
    """Normalize a datetime instance to timezone-aware UTC."""
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


class UnifiedEvent(BaseModel):
    """Normalized forensic event shared across macOS, Windows, and Linux parsers."""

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
    """Chain-of-custody metadata for an ingested forensic evidence file."""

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
    """Structured forensic investigation report with chain-of-custody records."""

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
