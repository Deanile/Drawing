"""Forensic tools exposed to the AI Agent (OpenAI Function Calling & MCP)."""

from __future__ import annotations

import html
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from core.database import ForensicDatabase
from core.models import EvidenceMetadata, ForensicReport, UnifiedEvent
from core.security import DEFAULT_PII_MASKING_ENABLED, compute_file_hashes, mask_pii_data
from parsers import parse_evidence_file

_SENSITIVE_KEYWORDS: tuple[str, ...] = (
    "terminal",
    "iterm",
    "powershell",
    "pwsh",
    "cmd.exe",
    "sudo",
    "keychain",
    "tar",
    "zip",
    "7z",
    "7zfm",
    "scp",
    "rsync",
    "curl",
    "wget",
    "telegram",
    "slack",
    "slackmacgap",
    "discord",
    "history -c",
    "rm -rf",
    "compress-archive",
)

_EXFIL_COMMS_KEYWORDS: tuple[str, ...] = (
    "telegram",
    "slack",
    "slackmacgap",
    "discord",
    "scp",
    "rsync",
    "curl",
    "wget",
)

_ARCHIVE_KEYWORDS: tuple[str, ...] = ("tar", "zip", "7z", "7zfm", "compress-archive")
_TRANSFER_COMMAND_KEYWORDS: tuple[str, ...] = ("scp", "rsync", "curl", "wget")

_ARCHIVE_OR_SHELL_KEYWORDS: tuple[str, ...] = (
    "terminal",
    "iterm",
    "powershell",
    "pwsh",
    "cmd.exe",
    "finder",
    "7z",
    "7zfm",
    "tar",
    "zip",
    "compress-archive",
    "sudo",
)

_SSH_FAILURE_WINDOW = timedelta(minutes=15)
_POST_LOGIN_WINDOW = timedelta(minutes=30)


def _is_off_hours(local_hour: int, work_start: int, work_end: int) -> bool:
    if work_start <= work_end:
        return local_hour < work_start or local_hour >= work_end
    return work_end <= local_hour < work_start


def _event_searchable_text(event: UnifiedEvent) -> str:
    parts = [event.actor_or_app, event.action, str(event.details)]
    return " ".join(parts).lower()


def _contains_keyword(text: str, keyword: str) -> bool:
    """Match a keyword as a token, not as part of an unrelated word or field name."""
    return re.search(rf"(?<!\w){re.escape(keyword)}(?!\w)", text, re.IGNORECASE) is not None


def _event_to_dict(event: UnifiedEvent, tz_offset_hours: int = 8) -> dict[str, Any]:
    local_tz = timezone(timedelta(hours=tz_offset_hours))
    return {
        "event_id": event.event_id,
        "timestamp_utc": event.timestamp_utc.astimezone(timezone.utc).isoformat(),
        "timestamp_local": event.timestamp_utc.astimezone(local_tz).isoformat(),
        "os_type": event.os_type,
        "artifact_source": event.artifact_source,
        "event_category": event.event_category,
        "actor_or_app": event.actor_or_app,
        "action": event.action,
        "details": event.details,
    }


def _render_html_report(
    report: ForensicReport,
    anomaly_summary: dict[str, Any],
    activity_summary: dict[str, Any],
) -> str:
    """Render a polished, self-contained HTML forensic report with risk badges and hash tables."""
    risk_level = anomaly_summary.get("overall_risk_level", "LOW")
    badge_colors = {
        "CRITICAL": ("#991b1b", "#fee2e2"),
        "HIGH": ("#9a3412", "#ffedd5"),
        "MEDIUM": ("#854d0e", "#fef9c3"),
        "LOW": ("#166534", "#dcfce7"),
    }
    fg_color, bg_color = badge_colors.get(risk_level, ("#1e293b", "#f1f5f9"))

    evidence_rows_html = ""
    for ev in report.evidence_list:
        evidence_rows_html += f"""
        <tr>
            <td><strong>{html.escape(ev.file_name)}</strong></td>
            <td>{html.escape(ev.detected_os)}</td>
            <td>{html.escape(ev.artifact_type)}</td>
            <td>{ev.event_count}</td>
            <td>{ev.file_size_bytes:,} B</td>
            <td class="mono">{html.escape(ev.sha256)}</td>
            <td class="mono">{html.escape(ev.md5)}</td>
        </tr>
        """

    if not evidence_rows_html:
        evidence_rows_html = '<tr><td colspan="7">No evidence files ingested.</td></tr>'

    sequences = anomaly_summary.get("detected_attack_sequences", [])
    seq_html = ""
    for seq in sequences:
        seq_html += f"""
        <div class="seq-card">
            <div class="seq-header">
                <span class="seq-os">{html.escape(str(seq.get("os_type", "")).upper())}</span>
                <strong>{html.escape(str(seq.get("pattern", "")))}</strong>
                <span class="seq-sev">{html.escape(str(seq.get("severity", "")))}</span>
            </div>
            <p>{html.escape(str(seq.get("description", "")))}</p>
            <div class="seq-time">Window: {html.escape(str(seq.get("start_utc", "")))} → {html.escape(str(seq.get("end_utc", "")))}</div>
        </div>
        """
    if not seq_html:
        seq_html = "<p>No multi-stage suspicious sequences detected.</p>"

    highlight_rows = ""
    for item in anomaly_summary.get("off_hours_highlights", [])[:25]:
        highlight_rows += f"""
        <tr>
            <td class="mono">{html.escape(str(item.get("timestamp_utc", "")))}</td>
            <td class="mono">{html.escape(str(item.get("timestamp_local", "")))}</td>
            <td>{html.escape(str(item.get("os_type", "")).upper())}</td>
            <td>{html.escape(str(item.get("event_category", "")))}</td>
            <td><strong>{html.escape(str(item.get("actor_or_app", "")))}</strong></td>
            <td>{html.escape(str(item.get("action", "")))}</td>
        </tr>
        """
    if not highlight_rows:
        highlight_rows = '<tr><td colspan="6">No off-hours events recorded.</td></tr>'

    time_range = activity_summary.get("time_range_utc", {})

    def _nl2br(text: str) -> str:
        return "<br>".join(html.escape(line) for line in text.splitlines())

    return f"""<!DOCTYPE html>
<html lang="zh-Hant">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>{html.escape(report.title)}</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: #f8fafc; color: #0f172a; margin: 0; padding: 32px; line-height: 1.6; }}
  .container {{ max-width: 1080px; margin: 0 auto; background: #ffffff; border-radius: 12px; box-shadow: 0 4px 20px rgba(15, 23, 42, 0.08); padding: 36px 42px; }}
  .header {{ display: flex; justify-content: space-between; align-items: flex-start; border-bottom: 2px solid #e2e8f0; padding-bottom: 20px; margin-bottom: 24px; gap: 16px; }}
  h1 {{ margin: 0 0 6px 0; font-size: 26px; color: #0f172a; }}
  .meta {{ color: #475569; font-size: 13px; }}
  .badge {{ display: inline-block; padding: 8px 16px; border-radius: 999px; font-weight: 700; font-size: 14px; color: {fg_color}; background: {bg_color}; border: 1px solid {fg_color}40; white-space: nowrap; }}
  h2 {{ margin-top: 28px; margin-bottom: 12px; font-size: 19px; color: #1e293b; border-left: 4px solid #2563eb; padding-left: 10px; }}
  .kpi-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 14px; margin: 18px 0; }}
  .kpi {{ background: #f1f5f9; border-radius: 8px; padding: 14px 16px; }}
  .kpi-label {{ font-size: 12px; color: #475569; text-transform: uppercase; letter-spacing: 0.04em; }}
  .kpi-value {{ font-size: 20px; font-weight: 700; color: #0f172a; margin-top: 4px; }}
  table {{ width: 100%; border-collapse: collapse; margin-top: 10px; font-size: 13px; }}
  th, td {{ border: 1px solid #cbd5e1; padding: 10px 12px; text-align: left; vertical-align: top; }}
  th {{ background: #f1f5f9; color: #1e293b; font-weight: 600; }}
  .mono {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 11px; word-break: break-all; }}
  .box {{ background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 8px; padding: 16px 20px; }}
  .seq-card {{ border: 1px solid #fecaca; background: #fff5f5; border-radius: 8px; padding: 14px 16px; margin-bottom: 12px; }}
  .seq-header {{ display: flex; align-items: center; gap: 10px; margin-bottom: 6px; }}
  .seq-os {{ background: #1e293b; color: #fff; font-size: 11px; padding: 2px 8px; border-radius: 4px; font-weight: 700; }}
  .seq-sev {{ margin-left: auto; background: #dc2626; color: #fff; font-size: 11px; padding: 2px 8px; border-radius: 4px; font-weight: 700; }}
  .seq-time {{ font-size: 12px; color: #64748b; font-family: ui-monospace, monospace; }}
  .footer {{ margin-top: 32px; padding-top: 16px; border-top: 1px solid #e2e8f0; font-size: 12px; color: #64748b; }}
</style>
</head>
<body>
  <div class="container">
    <div class="header">
      <div>
        <h1>{html.escape(report.title)}</h1>
        <div class="meta">Generated At (UTC): {html.escape(report.generated_at_utc.isoformat())} | ForensicMind DFIR Investigator</div>
      </div>
      <div class="badge">RISK LEVEL: {html.escape(risk_level)}</div>
    </div>

    <div class="kpi-grid">
      <div class="kpi"><div class="kpi-label">Evidence Files</div><div class="kpi-value">{len(report.evidence_list)}</div></div>
      <div class="kpi"><div class="kpi-label">Total Events</div><div class="kpi-value">{activity_summary.get("total_events", 0)}</div></div>
      <div class="kpi"><div class="kpi-label">Off-Hours Events</div><div class="kpi-value">{anomaly_summary.get("off_hours_events_count", 0)}</div></div>
      <div class="kpi"><div class="kpi-label">Sensitive Tool Events</div><div class="kpi-value">{anomaly_summary.get("sensitive_tool_events_count", 0)}</div></div>
    </div>
    <div class="meta">Observation Window (UTC): {html.escape(str(time_range.get("earliest") or "N/A"))} — {html.escape(str(time_range.get("latest") or "N/A"))}</div>

    <h2>1. Chain of Custody (證據保全與雜湊校驗)</h2>
    <table>
      <thead>
        <tr>
          <th>File Name</th>
          <th>OS</th>
          <th>Artifact Type</th>
          <th>Events</th>
          <th>Size</th>
          <th>SHA-256</th>
          <th>MD5</th>
        </tr>
      </thead>
      <tbody>
        {evidence_rows_html}
      </tbody>
    </table>

    <h2>2. Executive Summary (調查摘要)</h2>
    <div class="box">{_nl2br(report.executive_summary)}</div>

    <h2>3. Detected Attack &amp; Exfiltration Sequences (異常行為序列)</h2>
    {seq_html}

    <h2>4. Timeline Findings (時間軸關鍵發現)</h2>
    <div class="box">{_nl2br(report.timeline_findings)}</div>

    <h3>Key Off-Hours Timeline Highlights (非工作時間關鍵事件摘要)</h3>
    <table>
      <thead>
        <tr>
          <th>UTC Timestamp</th>
          <th>Local Timestamp</th>
          <th>OS</th>
          <th>Category</th>
          <th>Actor / App</th>
          <th>Action</th>
        </tr>
      </thead>
      <tbody>
        {highlight_rows}
      </tbody>
    </table>

    <h2>5. Risk Assessment &amp; Recommendations (風險評估與應變建議)</h2>
    <div class="box">{_nl2br(report.risk_assessment)}</div>

    <div class="footer">
      ForensicMind Offline Read-Only Investigation System — Evidence mounted strictly in read-only mode (?mode=ro) with SHA-256/MD5 verification.
    </div>
  </div>
</body>
</html>
"""


class ForensicToolkit:
    """Stateful forensic investigation toolkit backed by a ``ForensicDatabase``."""

    def __init__(
        self,
        db: ForensicDatabase | None = None,
        pii_masking_enabled: bool = DEFAULT_PII_MASKING_ENABLED,
    ) -> None:
        self.db = db or ForensicDatabase()
        self.pii_masking_enabled = pii_masking_enabled
        self.latest_report: ForensicReport | None = None

    def _maybe_mask(self, payload: Any) -> Any:
        if self.pii_masking_enabled:
            return mask_pii_data(payload, mask_query_params=True)
        return payload

    def ingest_and_verify_evidence(self, file_paths: list[str]) -> dict[str, Any]:
        """Compute SHA-256/MD5 hashes, auto-detect OS/format, parse events, and load into DB.

        Args:
            file_paths: List of local file paths to offline forensic evidence copies.

        Returns:
            Dictionary summarizing ingested files, chain-of-custody hashes, and event counts.
        """
        ingested: list[dict[str, Any]] = []
        errors: list[dict[str, str]] = []
        total_events = 0

        for raw_path in file_paths:
            try:
                hashes = compute_file_hashes(raw_path)
                detected_os, artifact_type, events = parse_evidence_file(raw_path)
                metadata = EvidenceMetadata(
                    file_name=hashes["file_name"],
                    file_path=hashes["file_path"],
                    file_size_bytes=hashes["file_size_bytes"],
                    sha256=hashes["sha256"],
                    md5=hashes["md5"],
                    detected_os=detected_os,  # type: ignore[arg-type]
                    artifact_type=artifact_type,
                    ingested_at_utc=datetime.now(timezone.utc),
                    event_count=len(events),
                )
                stored_count = self.db.add_evidence(metadata, events)
                total_events += stored_count
                ingested.append(metadata.model_dump(mode="json"))
            except Exception as exc:  # noqa: BLE001
                errors.append({"file_path": str(raw_path), "error": str(exc)})

        return {
            "status": "ok" if ingested and not errors else ("partial" if ingested else "error"),
            "ingested_count": len(ingested),
            "total_events_ingested": total_events,
            "ingested_evidence": ingested,
            "errors": errors,
        }

    def get_activity_summary(self) -> dict[str, Any]:
        """Return overall event statistics, UTC time range, and Top 10 apps/commands.

        Returns:
            Dictionary containing total counts, OS/category breakdowns, time bounds, and Top 10 actors.
        """
        summary = self.db.get_activity_summary()
        evidence = [ev.model_dump(mode="json") for ev in self.db.list_evidence()]
        summary["loaded_evidence"] = evidence
        return summary

    def get_timeline_events(
        self,
        start_utc: str | None = None,
        end_utc: str | None = None,
        category: str | None = None,
        os_type: str | None = None,
        keyword: str | None = None,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        """Query normalized timeline events using parameterized filters.

        Args:
            start_utc: Optional inclusive start timestamp in ISO-8601 UTC (e.g. ``2026-12-14T17:00:00Z``).
            end_utc: Optional inclusive end timestamp in ISO-8601 UTC.
            category: Optional category filter (``app_usage``, ``device_state``, ``command_exec``, ``auth_event``, ``file_or_web``).
            os_type: Optional OS filter (``macos``, ``windows``, ``linux``).
            keyword: Optional case-insensitive substring matched against actor, action, details, or source.
            limit: Maximum number of events to return (default 100, max 500).

        Returns:
            List of normalized event dictionaries ordered chronologically in UTC.
        """
        capped_limit = max(1, min(int(limit), 500))
        events = self.db.query_events(
            start_utc=start_utc,
            end_utc=end_utc,
            category=category,
            os_type=os_type,
            keyword=keyword,
            limit=capped_limit,
        )
        return [_event_to_dict(ev) for ev in events]

    def detect_suspicious_anomalies(
        self,
        work_hour_start: int = 9,
        work_hour_end: int = 18,
        tz_offset_hours: int = 8,
    ) -> dict[str, Any]:
        """Detect off-hours activity and correlate signals into attack sequences.

        Off-hours or sensitive-tool use alone is contextual evidence, not a high-risk verdict.

        Args:
            work_hour_start: Start of normal working hours in local time (0-23, default 9).
            work_hour_end: End of normal working hours in local time (0-23, default 18).
            tz_offset_hours: Local timezone offset from UTC in hours (default 8 for UTC+8).

        Returns:
            Structured anomaly report with off-hours counts, sensitive tool hits,
            correlated multi-step attack sequences, and flagged event IDs.
        """
        events = self.db.query_events(limit=5000)
        local_tz = timezone(timedelta(hours=tz_offset_hours))

        off_hours_events: list[dict[str, Any]] = []
        sensitive_events: list[dict[str, Any]] = []
        off_hours_sensitive_events_count = 0
        flagged_event_ids: set[str] = set()

        for ev in events:
            local_dt = ev.timestamp_utc.astimezone(local_tz)
            searchable = _event_searchable_text(ev)
            is_off_hours = _is_off_hours(local_dt.hour, work_hour_start, work_hour_end)
            is_sensitive = any(_contains_keyword(searchable, kw) for kw in _SENSITIVE_KEYWORDS) or bool(
                ev.details.get("sensitive_command")
            )

            if is_off_hours:
                off_hours_events.append(_event_to_dict(ev, tz_offset_hours=tz_offset_hours))
                flagged_event_ids.add(ev.event_id)

            if is_sensitive:
                sensitive_events.append(_event_to_dict(ev, tz_offset_hours=tz_offset_hours))
            if is_off_hours and is_sensitive:
                off_hours_sensitive_events_count += 1

        sequences: list[dict[str, Any]] = []

        # 1. Detect desktop physical unlock/backlit -> shell/archive -> messaging/exfil sequence (macOS & Windows)
        for os_name in ("macos", "windows"):
            os_events = [ev for ev in events if ev.os_type == os_name]
            window = timedelta(minutes=35)
            for idx, ev in enumerate(os_events):
                local_dt = ev.timestamp_utc.astimezone(local_tz)
                if not _is_off_hours(local_dt.hour, work_hour_start, work_hour_end):
                    continue
                txt = _event_searchable_text(ev)
                is_trigger = (
                    ev.action in ("unlocked", "screen_backlit")
                    or any(_contains_keyword(txt, k) for k in _ARCHIVE_OR_SHELL_KEYWORDS)
                )
                if not is_trigger:
                    continue

                burst = [
                    cand
                    for cand in os_events[idx:]
                    if cand.timestamp_utc - ev.timestamp_utc <= window
                ]
                staging_events = [
                    cand
                    for cand in burst
                    if any(
                        _contains_keyword(_event_searchable_text(cand), keyword)
                        for keyword in _ARCHIVE_OR_SHELL_KEYWORDS
                    )
                ]
                if not staging_events:
                    continue

                first_staging = staging_events[0]
                first_comms = next(
                    (
                        cand
                        for cand in burst
                        if cand.event_id != first_staging.event_id
                        and cand.timestamp_utc >= first_staging.timestamp_utc
                        and any(
                            _contains_keyword(_event_searchable_text(cand), keyword)
                            for keyword in _EXFIL_COMMS_KEYWORDS
                        )
                    ),
                    None,
                )
                if first_comms is not None:
                    sequence_events = [
                        cand
                        for cand in burst
                        if cand.timestamp_utc <= first_comms.timestamp_utc
                    ]
                    has_wake = any(
                        cand.timestamp_utc <= first_staging.timestamp_utc
                        and cand.action in ("unlocked", "screen_backlit")
                        for cand in sequence_events
                    )
                    has_physical_unlock = any(
                        cand.timestamp_utc <= first_staging.timestamp_utc
                        and cand.action == "unlocked"
                        for cand in sequence_events
                    )
                    for c in sequence_events:
                        flagged_event_ids.add(c.event_id)
                    actors_seq = []
                    for c in sequence_events:
                        label = f"{c.actor_or_app} ({c.action})"
                        if not actors_seq or actors_seq[-1] != label:
                            actors_seq.append(label)
                    sequences.append(
                        {
                            "os_type": os_name,
                            "severity": "CRITICAL" if has_physical_unlock else "HIGH",
                            "pattern": "Off-Hours Interactive Staging & Exfiltration Sequence",
                            "start_utc": sequence_events[0].timestamp_utc.isoformat(),
                            "end_utc": sequence_events[-1].timestamp_utc.isoformat(),
                            "start_local": sequence_events[0].timestamp_utc.astimezone(local_tz).isoformat(),
                            "steps": actors_seq[:12],
                            "description": (
                                f"Detected rapid off-hours switching on {os_name} between "
                                f"{'physical unlock/display wake, ' if has_wake else ''}"
                                f"shell/archive tools and external messaging/transfer channels."
                            ),
                        }
                    )
                    break

        # 2. Correlate Linux SSH failures with a later login and same-host activity.
        linux_events = [ev for ev in events if ev.os_type == "linux"]
        failed_ssh = [ev for ev in linux_events if ev.action == "ssh_login_failed"]
        accepted_ssh = [ev for ev in linux_events if ev.action == "ssh_login_success"]
        sudo_events = [ev for ev in linux_events if ev.action == "sudo_exec"]
        anti_forensic = [
            ev
            for ev in linux_events
            if _contains_keyword(_event_searchable_text(ev), "history -c")
            or _contains_keyword(_event_searchable_text(ev), "rm -rf")
        ]

        linked_failure_ids: set[str] = set()
        for success in accepted_ssh:
            source_ip = str(success.details.get("source_ip") or "")
            host = str(success.details.get("host") or "").casefold()
            account = success.actor_or_app.casefold()
            if not source_ip or not host:
                continue

            recent_failures = [
                ev
                for ev in failed_ssh
                if str(ev.details.get("source_ip") or "") == source_ip
                and str(ev.details.get("host") or "").casefold() == host
                and ev.timestamp_utc <= success.timestamp_utc
                and success.timestamp_utc - ev.timestamp_utc <= _SSH_FAILURE_WINDOW
            ]
            if len(recent_failures) < 3 or not any(
                ev.actor_or_app.casefold() == account for ev in recent_failures
            ):
                continue
            if any(ev.event_id in linked_failure_ids for ev in recent_failures):
                continue

            post_login_sudo = [
                ev
                for ev in sudo_events
                if str(ev.details.get("host") or "").casefold() == host
                and ev.actor_or_app.casefold() == account
                and timedelta(0) <= ev.timestamp_utc - success.timestamp_utc <= _POST_LOGIN_WINDOW
            ]
            sensitive_sudo = [
                ev
                for ev in post_login_sudo
                if any(
                    _contains_keyword(
                        str(ev.details.get("command_args") or ""), keyword
                    )
                    for keyword in _ARCHIVE_OR_SHELL_KEYWORDS + _EXFIL_COMMS_KEYWORDS
                )
            ]
            post_login_command_text = [
                str(ev.details.get("command_args") or "").casefold()
                for ev in post_login_sudo
            ]
            archive_detected = any(
                _contains_keyword(command, keyword)
                for keyword in _ARCHIVE_KEYWORDS
                for command in post_login_command_text
            )
            transfer_detected = any(
                _contains_keyword(command, keyword)
                for keyword in _TRANSFER_COMMAND_KEYWORDS
                for command in post_login_command_text
            )
            nearby_anti_forensics = [
                ev
                for ev in anti_forensic
                if timedelta(0) <= ev.timestamp_utc - success.timestamp_utc <= _POST_LOGIN_WINDOW
                and (
                    not ev.details.get("host")
                    or str(ev.details.get("host")).casefold() == host
                )
            ]
            host_matched_anti_forensics = [
                ev
                for ev in nearby_anti_forensics
                if str(ev.details.get("host") or "").casefold() == host
            ]
            success_is_off_hours = _is_off_hours(
                success.timestamp_utc.astimezone(local_tz).hour,
                work_hour_start,
                work_hour_end,
            )

            if success_is_off_hours and archive_detected and transfer_detected:
                severity = "CRITICAL"
            elif success_is_off_hours or sensitive_sudo:
                severity = "HIGH"
            else:
                severity = "MEDIUM"

            if sensitive_sudo:
                pattern = "SSH Failures -> Successful Login -> Sensitive sudo Command"
            elif post_login_sudo:
                pattern = "SSH Failures -> Successful Login -> sudo Command"
            else:
                pattern = "SSH Failures -> Successful Login"

            correlated_events = (
                recent_failures + [success] + post_login_sudo + host_matched_anti_forensics
            )
            correlated_events.sort(key=lambda ev: ev.timestamp_utc)
            start_event = correlated_events[0]
            end_event = correlated_events[-1]
            event_ids = sorted({ev.event_id for ev in correlated_events})
            linked_failure_ids.update(ev.event_id for ev in recent_failures)
            flagged_event_ids.update(event_ids)

            steps = [f"{len(recent_failures)} failed SSH attempts from {source_ip}"]
            steps.append(f"SSH login accepted for {success.actor_or_app}")
            steps.extend(
                f"sudo: {ev.details.get('command_args', '')}" for ev in post_login_sudo
            )
            if host_matched_anti_forensics:
                steps.append("Nearby trace-clearing command in Linux evidence")

            sequences.append(
                {
                    "os_type": "linux",
                    "severity": severity,
                    "pattern": pattern,
                    "start_utc": start_event.timestamp_utc.isoformat(),
                    "end_utc": end_event.timestamp_utc.isoformat(),
                    "start_local": start_event.timestamp_utc.astimezone(local_tz).isoformat(),
                    "source_ips": [source_ip],
                    "host": success.details.get("host"),
                    "account": success.actor_or_app,
                    "failed_attempts": len(recent_failures),
                    "archive_stage_detected": archive_detected,
                    "transfer_stage_detected": transfer_detected,
                    "anti_forensics_detected": bool(host_matched_anti_forensics),
                    "anti_forensics_temporal_match": bool(nearby_anti_forensics),
                    "anti_forensics_attribution": (
                        "host_matched"
                        if host_matched_anti_forensics
                        else "temporal_only"
                        if nearby_anti_forensics
                        else "none"
                    ),
                    "steps": steps,
                    "event_ids": event_ids,
                    "description": (
                        f"Observed {len(recent_failures)} SSH failures from {source_ip} on {host} "
                        f"within 15 minutes before a successful login for {success.actor_or_app}. "
                        f"{len(post_login_sudo)} same-host sudo command(s) by that account followed "
                        f"within 30 minutes."
                        + (
                            " A trace-clearing command also appears nearby, but its host is not present "
                            "in the shell-history record."
                            if nearby_anti_forensics and not host_matched_anti_forensics
                            else ""
                        )
                    ),
                }
            )

        # Keep repeated failures visible without claiming a successful compromise.
        failure_groups: dict[tuple[str, str], list[UnifiedEvent]] = {}
        for ev in failed_ssh:
            host = str(ev.details.get("host") or "").casefold()
            source_ip = str(ev.details.get("source_ip") or "")
            if host and source_ip and ev.event_id not in linked_failure_ids:
                failure_groups.setdefault((host, source_ip), []).append(ev)

        for (host, source_ip), group in failure_groups.items():
            group.sort(key=lambda ev: ev.timestamp_utc)
            for idx, first in enumerate(group):
                cluster = [
                    ev
                    for ev in group[idx:]
                    if ev.timestamp_utc - first.timestamp_utc <= _SSH_FAILURE_WINDOW
                ]
                if len(cluster) < 3:
                    continue

                event_ids = sorted(ev.event_id for ev in cluster)
                flagged_event_ids.update(event_ids)
                sequences.append(
                    {
                        "os_type": "linux",
                        "severity": "MEDIUM",
                        "pattern": "Repeated SSH Authentication Failures",
                        "start_utc": cluster[0].timestamp_utc.isoformat(),
                        "end_utc": cluster[-1].timestamp_utc.isoformat(),
                        "start_local": cluster[0].timestamp_utc.astimezone(local_tz).isoformat(),
                        "source_ips": [source_ip],
                        "host": cluster[0].details.get("host"),
                        "failed_attempts": len(cluster),
                        "event_ids": event_ids,
                        "description": (
                            f"Observed {len(cluster)} failed SSH authentication attempts from "
                            f"{source_ip} on {host} within 15 minutes; no matching successful login "
                            "was correlated."
                        ),
                    }
                )
                break

        severity_rank = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}
        risk_level = max(
            (sequence["severity"] for sequence in sequences),
            key=severity_rank.__getitem__,
            default="LOW",
        )
        if off_hours_sensitive_events_count and severity_rank[risk_level] < severity_rank["MEDIUM"]:
            risk_level = "MEDIUM"

        return {
            "overall_risk_level": risk_level,
            "work_hours_policy": {
                "start_hour_local": work_hour_start,
                "end_hour_local": work_hour_end,
                "tz_offset_hours": tz_offset_hours,
            },
            "total_events_analyzed": len(events),
            "off_hours_events_count": len(off_hours_events),
            "sensitive_tool_events_count": len(sensitive_events),
            "off_hours_sensitive_events_count": off_hours_sensitive_events_count,
            "detected_attack_sequences": sequences,
            "off_hours_highlights": off_hours_events[:30],
            "sensitive_tool_highlights": sensitive_events[:30],
            "flagged_event_ids": sorted(flagged_event_ids),
        }

    def export_forensic_report(
        self,
        title: str,
        executive_summary: str,
        timeline_findings: str,
        risk_assessment: str,
    ) -> dict[str, Any]:
        """Generate structured Markdown & HTML forensic reports with chain-of-custody hashes.

        Args:
            title: Report title.
            executive_summary: High-level summary of the investigation and conclusion.
            timeline_findings: Chronological breakdown of key events in UTC and local time.
            risk_assessment: Risk level justification and remediation recommendations.

        Returns:
            Dictionary containing the report metadata, Markdown content, and HTML content.
        """
        evidence_list = self.db.list_evidence()
        activity_summary = self.db.get_activity_summary()
        anomaly_summary = self.detect_suspicious_anomalies()
        generated_at = datetime.now(timezone.utc)

        hash_lines = [
            "| File Name | OS | Artifact Type | Events | Size (Bytes) | SHA-256 | MD5 |",
            "|---|---|---|---|---:|---|---|",
        ]
        for ev in evidence_list:
            hash_lines.append(
                f"| `{ev.file_name}` | {ev.detected_os} | {ev.artifact_type} | "
                f"{ev.event_count} | {ev.file_size_bytes} | `{ev.sha256}` | `{ev.md5}` |"
            )
        if not evidence_list:
            hash_lines.append("| (none) | - | - | 0 | 0 | - | - |")

        seq_lines = []
        for idx, seq in enumerate(anomaly_summary.get("detected_attack_sequences", []), start=1):
            seq_lines.append(
                f"{idx}. **[{seq['severity']}] {seq['os_type'].upper()} — {seq['pattern']}**\n"
                f"   - Window (UTC): `{seq['start_utc']}` → `{seq['end_utc']}`\n"
                f"   - Detail: {seq['description']}"
            )
        if not seq_lines:
            seq_lines.append("- No multi-stage suspicious sequences detected.")

        md_parts = [
            f"# {title}",
            "",
            f"- **Generated At (UTC)**: `{generated_at.isoformat()}`",
            f"- **Overall Risk Level**: **{anomaly_summary['overall_risk_level']}**",
            f"- **Total Events Analyzed**: {activity_summary.get('total_events', 0)}",
            "",
            "## 1. Chain of Custody (證據保全與雜湊校驗)",
            *hash_lines,
            "",
            "## 2. Executive Summary (調查摘要)",
            executive_summary,
            "",
            "## 3. Detected Attack & Exfiltration Sequences (異常行為序列)",
            *seq_lines,
            "",
            "## 4. Timeline Findings (時間軸關鍵發現)",
            timeline_findings,
            "",
            "## 5. Risk Assessment & Recommendations (風險評估與應變建議)",
            risk_assessment,
            "",
        ]
        markdown_content = "\n".join(md_parts)

        report = ForensicReport(
            title=title,
            generated_at_utc=generated_at,
            evidence_list=evidence_list,
            executive_summary=executive_summary,
            timeline_findings=timeline_findings,
            risk_assessment=risk_assessment,
            markdown_content=markdown_content,
        )
        report.html_content = _render_html_report(report, anomaly_summary, activity_summary)
        self.latest_report = report

        return {
            "status": "exported",
            "title": report.title,
            "generated_at_utc": report.generated_at_utc.isoformat(),
            "overall_risk_level": anomaly_summary["overall_risk_level"],
            "evidence_count": len(evidence_list),
            "markdown_content": report.markdown_content,
            "html_content": report.html_content,
        }

    def dispatch_tool(
        self, name: str, arguments: dict[str, Any], apply_pii_mask: bool = True
    ) -> Any:
        """Execute a named forensic tool with optional PII masking on returned data."""
        tool_map = {
            "ingest_and_verify_evidence": self.ingest_and_verify_evidence,
            "get_activity_summary": self.get_activity_summary,
            "get_timeline_events": self.get_timeline_events,
            "detect_suspicious_anomalies": self.detect_suspicious_anomalies,
            "export_forensic_report": self.export_forensic_report,
        }
        if name not in tool_map:
            return {"error": f"Unknown forensic tool: {name}"}

        result = tool_map[name](**arguments)
        if apply_pii_mask and self.pii_masking_enabled:
            return mask_pii_data(result, mask_query_params=True)
        return result


def get_openai_tools_schema() -> list[dict[str, Any]]:
    """Return OpenAI Function Calling tool definitions for all 5 forensic tools."""
    return [
        {
            "type": "function",
            "function": {
                "name": "ingest_and_verify_evidence",
                "description": (
                    "Compute SHA-256 and MD5 chain-of-custody hashes for offline forensic files, "
                    "auto-detect OS (macOS knowledgeC.db, Windows ActivitiesCache.db, Linux auth.log/shell history), "
                    "mount SQLite strictly read-only, and load normalized events into the analysis database."
                ),
                "parameters": {
                    "type": "object",
                    "properties": {
                        "file_paths": {
                            "type": "array",
                            "items": {"type": "string"},
                            "description": "List of local file paths to offline forensic evidence copies.",
                        }
                    },
                    "required": ["file_paths"],
                },
            },
        },
        {
            "type": "function",
            "function": {
                "name": "get_activity_summary",
                "description": (
                    "Retrieve aggregate forensic statistics: total event count, loaded evidence metadata, "
                    "counts by OS and event category, earliest/latest UTC timestamps, and Top 10 actors/apps."
                ),
                "parameters": {"type": "object", "properties": {}, "required": []},
            },
        },
        {
            "type": "function",
            "function": {
                "name": "get_timeline_events",
                "description": (
                    "Query normalized timeline events with parameterized filters (UTC time range, category, "
                    "OS type, keyword) capped at limit (default 100) to avoid context overflow."
                ),
                "parameters": {
                    "type": "object",
                    "properties": {
                        "start_utc": {
                            "type": ["string", "null"],
                            "description": "Optional inclusive UTC start timestamp (ISO-8601, e.g. 2026-12-14T17:00:00Z).",
                        },
                        "end_utc": {
                            "type": ["string", "null"],
                            "description": "Optional inclusive UTC end timestamp (ISO-8601).",
                        },
                        "category": {
                            "type": ["string", "null"],
                            "enum": [
                                "app_usage",
                                "device_state",
                                "command_exec",
                                "auth_event",
                                "file_or_web",
                                None,
                            ],
                            "description": "Optional normalized event category filter.",
                        },
                        "os_type": {
                            "type": ["string", "null"],
                            "enum": ["macos", "windows", "linux", None],
                            "description": "Optional OS filter.",
                        },
                        "keyword": {
                            "type": ["string", "null"],
                            "description": "Optional keyword matched against app, action, or details.",
                        },
                        "limit": {
                            "type": "integer",
                            "default": 100,
                            "description": "Maximum number of events to return (default 100).",
                        },
                    },
                    "required": [],
                },
            },
        },
        {
            "type": "function",
            "function": {
                "name": "detect_suspicious_anomalies",
                "description": (
                    "Analyze all loaded events for off-hours activity, sensitive DFIR/exfiltration tools, "
                    "and correlated multi-stage attack sequences (unlock->terminal->Telegram, SSH brute-force->sudo->history -c)."
                ),
                "parameters": {
                    "type": "object",
                    "properties": {
                        "work_hour_start": {
                            "type": "integer",
                            "default": 9,
                            "description": "Normal working hour start in local time (0-23).",
                        },
                        "work_hour_end": {
                            "type": "integer",
                            "default": 18,
                            "description": "Normal working hour end in local time (0-23).",
                        },
                        "tz_offset_hours": {
                            "type": "integer",
                            "default": 8,
                            "description": "Local timezone UTC offset in hours (default 8 for UTC+8).",
                        },
                    },
                    "required": [],
                },
            },
        },
        {
            "type": "function",
            "function": {
                "name": "export_forensic_report",
                "description": (
                    "Compile ingested evidence chain-of-custody hashes, detected attack sequences, and the "
                    "investigator's narrative findings into downloadable Markdown and HTML forensic reports."
                ),
                "parameters": {
                    "type": "object",
                    "properties": {
                        "title": {"type": "string", "description": "Report title."},
                        "executive_summary": {
                            "type": "string",
                            "description": "Concise executive summary of findings.",
                        },
                        "timeline_findings": {
                            "type": "string",
                            "description": "Chronological timeline findings citing UTC and local timestamps.",
                        },
                        "risk_assessment": {
                            "type": "string",
                            "description": "Risk rating rationale and actionable containment/remediation steps.",
                        },
                    },
                    "required": [
                        "title",
                        "executive_summary",
                        "timeline_findings",
                        "risk_assessment",
                    ],
                },
            },
        },
    ]


_DEFAULT_TOOLKIT: ForensicToolkit | None = None


def get_default_toolkit() -> ForensicToolkit:
    """Return the process-wide default ``ForensicToolkit`` instance."""
    global _DEFAULT_TOOLKIT
    if _DEFAULT_TOOLKIT is None:
        _DEFAULT_TOOLKIT = ForensicToolkit()
    return _DEFAULT_TOOLKIT


def ingest_and_verify_evidence(file_paths: list[str]) -> dict[str, Any]:
    """Compute SHA-256/MD5 hashes, auto-detect OS/format, parse events, and load into DB."""
    return get_default_toolkit().ingest_and_verify_evidence(file_paths)


def get_activity_summary() -> dict[str, Any]:
    """Return overall event statistics, UTC time range, and Top 10 apps/commands."""
    return get_default_toolkit().get_activity_summary()


def get_timeline_events(
    start_utc: str | None = None,
    end_utc: str | None = None,
    category: str | None = None,
    os_type: str | None = None,
    keyword: str | None = None,
    limit: int = 100,
) -> list[dict[str, Any]]:
    """Query normalized timeline events using parameterized filters."""
    return get_default_toolkit().get_timeline_events(
        start_utc=start_utc,
        end_utc=end_utc,
        category=category,
        os_type=os_type,
        keyword=keyword,
        limit=limit,
    )


def detect_suspicious_anomalies(
    work_hour_start: int = 9,
    work_hour_end: int = 18,
    tz_offset_hours: int = 8,
) -> dict[str, Any]:
    """Detect off-hours activities, sensitive tools, and multi-stage attack sequences."""
    return get_default_toolkit().detect_suspicious_anomalies(
        work_hour_start=work_hour_start,
        work_hour_end=work_hour_end,
        tz_offset_hours=tz_offset_hours,
    )


def export_forensic_report(
    title: str,
    executive_summary: str,
    timeline_findings: str,
    risk_assessment: str,
) -> dict[str, Any]:
    """Generate structured Markdown & HTML forensic reports with chain-of-custody hashes."""
    return get_default_toolkit().export_forensic_report(
        title=title,
        executive_summary=executive_summary,
        timeline_findings=timeline_findings,
        risk_assessment=risk_assessment,
    )
