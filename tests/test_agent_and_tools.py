"""Tests for Phase 2 forensic tools, OpenAI Function Calling loop (mocked), and Streamlit app."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace

from streamlit.testing.v1 import AppTest

from agent.investigator import ForensicInvestigator
from agent.tools import ForensicToolkit, get_openai_tools_schema
from core.models import EvidenceMetadata, ReadResult, UnifiedEvent
from sample_data.generate_mock_db import generate_all_mock_evidence


def test_toolkit_end_to_end_anomaly_and_report(tmp_path: Path) -> None:
    generated = generate_all_mock_evidence(tmp_path)
    toolkit = ForensicToolkit(pii_masking_enabled=True)

    ingest_res = toolkit.ingest_and_verify_evidence([str(p) for p in generated.values()])
    assert ingest_res["status"] == "ok"
    assert ingest_res["ingested_count"] == 4
    assert ingest_res["total_events_ingested"] >= 35

    summary = toolkit.get_activity_summary()
    assert summary["evidence_count"] == 4
    assert set(summary["events_by_os"].keys()) == {"macos", "windows", "linux"}

    # Parameterized UTC window query for off-hours (2026-12-14 17:40Z - 18:20Z == UTC+8 01:40 - 02:20)
    night_events = toolkit.get_timeline_events(
        start_utc="2026-12-14T17:40:00Z",
        end_utc="2026-12-14T18:20:00Z",
        limit=100,
    )
    assert len(night_events) >= 15

    # PII masking via dispatch_tool must redact /Users/<name>/, C:\Users\<name>\, /home/<name>/, and URL tokens
    masked_all = toolkit.dispatch_tool("get_timeline_events", {"limit": 200}, apply_pii_mask=True)
    serialized = json.dumps(masked_all, ensure_ascii=False)
    assert "alice.lin" not in serialized
    assert "bob.chen" not in serialized
    assert "eyJhbGciOiJIUzI1NiJ9" not in serialized
    assert "[REDACTED]" in serialized

    anomalies = toolkit.detect_suspicious_anomalies(
        work_hour_start=9, work_hour_end=18, tz_offset_hours=8
    )
    assert anomalies["overall_risk_level"] == "CRITICAL"
    seq_os = {seq["os_type"] for seq in anomalies["detected_attack_sequences"]}
    assert seq_os == {"macos", "windows", "linux"}
    sequence_severity = {
        seq["os_type"]: seq["severity"]
        for seq in anomalies["detected_attack_sequences"]
        if seq["os_type"] in {"macos", "windows"}
    }
    assert sequence_severity == {"macos": "CRITICAL", "windows": "HIGH"}
    linux_sequence = next(
        seq for seq in anomalies["detected_attack_sequences"] if seq["os_type"] == "linux"
    )
    assert linux_sequence["failed_attempts"] == 5
    assert linux_sequence["severity"] == "CRITICAL"
    assert linux_sequence["archive_stage_detected"] is True
    assert linux_sequence["transfer_stage_detected"] is True
    assert linux_sequence["anti_forensics_temporal_match"] is True
    assert linux_sequence["anti_forensics_attribution"] == "temporal_only"

    report_res = toolkit.export_forensic_report(
        title="Cross-Platform Exfiltration Incident",
        executive_summary="Detected coordinated off-hours exfiltration across 3 OS platforms.",
        timeline_findings="01:42-02:09 UTC+8 suspicious activity observed.",
        risk_assessment="CRITICAL: Immediate credential rotation required.",
    )
    assert report_res["status"] == "exported"
    assert report_res["overall_risk_level"] == "CRITICAL"
    assert "SHA-256" in report_res["markdown_content"]
    assert "<!DOCTYPE html>" in report_res["html_content"]
    assert "RISK LEVEL: CRITICAL" in report_res["html_content"]


def test_off_hours_and_daytime_sensitive_events_do_not_escalate_together(
    tmp_path: Path,
) -> None:
    auth_log = tmp_path / "auth.log"
    auth_log.write_text(
        "2026-12-15T01:10:00+08:00 host-a sshd[100]: Failed password for alice "
        "from 203.0.113.10 port 50000 ssh2\n"
        "2026-12-15T10:00:00+08:00 host-a sudo: alice : TTY=pts/0 ; PWD=/home/alice ; "
        "USER=root ; COMMAND=/usr/bin/systemctl status ssh\n",
        encoding="utf-8",
    )
    toolkit = ForensicToolkit()

    result = toolkit.ingest_and_verify_evidence([str(auth_log)])
    assert result["status"] == "ok"

    anomalies = toolkit.detect_suspicious_anomalies(
        work_hour_start=9, work_hour_end=18, tz_offset_hours=8
    )
    assert anomalies["off_hours_events_count"] == 1
    assert anomalies["sensitive_tool_events_count"] == 1
    assert anomalies["off_hours_sensitive_events_count"] == 0
    assert anomalies["overall_risk_level"] == "LOW"
    assert anomalies["detected_attack_sequences"] == []


def test_linux_attack_chain_requires_matching_account_ip_and_time_window(
    tmp_path: Path,
) -> None:
    auth_log = tmp_path / "auth.log"
    auth_log.write_text(
        "2026-12-15T01:00:00+08:00 host-a sshd[100]: Failed password for alice "
        "from 203.0.113.10 port 50000 ssh2\n"
        "2026-12-15T01:01:00+08:00 host-a sshd[101]: Failed password for alice "
        "from 203.0.113.10 port 50001 ssh2\n"
        "2026-12-15T01:02:00+08:00 host-a sshd[102]: Failed password for alice "
        "from 203.0.113.10 port 50002 ssh2\n"
        "2026-12-15T01:05:00+08:00 host-a sshd[103]: Accepted password for bob "
        "from 203.0.113.10 port 51000 ssh2\n"
        "2026-12-15T01:06:00+08:00 host-a sshd[104]: Accepted password for alice "
        "from 203.0.113.11 port 51001 ssh2\n"
        "2026-12-15T01:07:00+08:00 host-a sudo: bob : TTY=pts/0 ; PWD=/home/bob ; "
        "USER=root ; COMMAND=/usr/bin/tar -czf /tmp/archive.tar /data\n"
        "2026-12-15T02:00:00+08:00 host-a sshd[105]: Accepted password for alice "
        "from 203.0.113.10 port 51002 ssh2\n"
        "2026-12-15T02:05:00+08:00 host-a sudo: alice : TTY=pts/0 ; PWD=/home/alice ; "
        "USER=root ; COMMAND=/usr/bin/tar -czf /tmp/archive.tar /data\n",
        encoding="utf-8",
    )
    toolkit = ForensicToolkit()

    result = toolkit.ingest_and_verify_evidence([str(auth_log)])
    assert result["status"] == "ok"

    anomalies = toolkit.detect_suspicious_anomalies(
        work_hour_start=9, work_hour_end=18, tz_offset_hours=8
    )
    linux_sequences = [
        seq for seq in anomalies["detected_attack_sequences"] if seq["os_type"] == "linux"
    ]
    assert [seq["pattern"] for seq in linux_sequences] == [
        "Repeated SSH Authentication Failures"
    ]
    assert linux_sequences[0]["failed_attempts"] == 3
    assert anomalies["overall_risk_level"] == "MEDIUM"


def test_linux_archive_without_transfer_is_not_critical(tmp_path: Path) -> None:
    auth_log = tmp_path / "auth.log"
    auth_log.write_text(
        "2026-12-15T01:00:00+08:00 host-a sshd[100]: Failed password for alice "
        "from 203.0.113.10 port 50000 ssh2\n"
        "2026-12-15T01:01:00+08:00 host-a sshd[101]: Failed password for alice "
        "from 203.0.113.10 port 50001 ssh2\n"
        "2026-12-15T01:02:00+08:00 host-a sshd[102]: Failed password for alice "
        "from 203.0.113.10 port 50002 ssh2\n"
        "2026-12-15T01:03:00+08:00 host-a sshd[103]: Accepted password for alice "
        "from 203.0.113.10 port 51000 ssh2\n"
        "2026-12-15T01:04:00+08:00 host-a sudo: alice : TTY=pts/0 ; PWD=/home/alice ; "
        "USER=root ; COMMAND=/usr/bin/tar -czf /tmp/archive.tar /data\n",
        encoding="utf-8",
    )
    toolkit = ForensicToolkit()

    result = toolkit.ingest_and_verify_evidence([str(auth_log)])
    assert result["status"] == "ok"

    anomalies = toolkit.detect_suspicious_anomalies(
        work_hour_start=9, work_hour_end=18, tz_offset_hours=8
    )
    linux_sequence = next(
        seq for seq in anomalies["detected_attack_sequences"] if seq["os_type"] == "linux"
    )
    assert linux_sequence["archive_stage_detected"] is True
    assert linux_sequence["transfer_stage_detected"] is False
    assert linux_sequence["severity"] == "HIGH"
    assert anomalies["overall_risk_level"] == "HIGH"


def test_desktop_unlock_after_transfer_does_not_make_sequence_critical() -> None:
    toolkit = ForensicToolkit()
    start = datetime(2026, 12, 14, 17, 50, tzinfo=timezone.utc)
    events = [
        UnifiedEvent(
            event_id="terminal",
            timestamp_utc=start,
            os_type="macos",
            artifact_source="mock_knowledgeC.db",
            event_category="app_usage",
            actor_or_app="com.apple.Terminal",
            action="foreground_usage",
        ),
        UnifiedEvent(
            event_id="telegram",
            timestamp_utc=start.replace(minute=51),
            os_type="macos",
            artifact_source="mock_knowledgeC.db",
            event_category="app_usage",
            actor_or_app="ru.keepcoder.Telegram",
            action="foreground_usage",
        ),
        UnifiedEvent(
            event_id="later-unlock",
            timestamp_utc=start.replace(minute=52),
            os_type="macos",
            artifact_source="mock_knowledgeC.db",
            event_category="device_state",
            actor_or_app="macOS Device",
            action="unlocked",
        ),
    ]
    metadata = EvidenceMetadata(
        file_name="mock_knowledgeC.db",
        file_path="mock_knowledgeC.db",
        file_size_bytes=1,
        sha256="a" * 64,
        md5="b" * 32,
        detected_os="macos",
        artifact_type="knowledgeC",
        ingested_at_utc=datetime.now(timezone.utc),
        event_count=len(events),
    )
    toolkit.db.add_evidence(metadata, events)

    anomalies = toolkit.detect_suspicious_anomalies(
        work_hour_start=9, work_hour_end=18, tz_offset_hours=8
    )
    mac_sequence = next(
        seq for seq in anomalies["detected_attack_sequences"] if seq["os_type"] == "macos"
    )
    assert mac_sequence["severity"] == "HIGH"
    assert mac_sequence["end_utc"] == events[1].timestamp_utc.isoformat()


def test_openai_tools_schema_completeness() -> None:
    schema = get_openai_tools_schema()
    names = {item["function"]["name"] for item in schema}
    assert names == {
        "ingest_and_verify_evidence",
        "get_activity_summary",
        "get_timeline_events",
        "detect_suspicious_anomalies",
        "export_forensic_report",
    }


def test_investigator_multi_turn_tool_calling_loop(tmp_path: Path) -> None:
    generated = generate_all_mock_evidence(tmp_path)
    toolkit = ForensicToolkit(pii_masking_enabled=True)
    toolkit.ingest_and_verify_evidence([str(p) for p in generated.values()])

    # Build a deterministic mocked OpenAI client that exercises 3 tool calls then returns a final answer
    turn_responses = [
        SimpleNamespace(
            choices=[
                SimpleNamespace(
                    message=SimpleNamespace(
                        content=None,
                        tool_calls=[
                            SimpleNamespace(
                                id="call_1",
                                function=SimpleNamespace(
                                    name="get_activity_summary",
                                    arguments="{}",
                                ),
                            )
                        ],
                    )
                )
            ]
        ),
        SimpleNamespace(
            choices=[
                SimpleNamespace(
                    message=SimpleNamespace(
                        content=None,
                        tool_calls=[
                            SimpleNamespace(
                                id="call_2",
                                function=SimpleNamespace(
                                    name="detect_suspicious_anomalies",
                                    arguments='{"work_hour_start": 9, "work_hour_end": 18, "tz_offset_hours": 8}',
                                ),
                            )
                        ],
                    )
                )
            ]
        ),
        SimpleNamespace(
            choices=[
                SimpleNamespace(
                    message=SimpleNamespace(
                        content=None,
                        tool_calls=[
                            SimpleNamespace(
                                id="call_3",
                                function=SimpleNamespace(
                                    name="export_forensic_report",
                                    arguments=json.dumps(
                                        {
                                            "title": "Mocked AI Investigation Report",
                                            "executive_summary": "Coordinated off-hours activity confirmed.",
                                            "timeline_findings": "macOS unlock + Terminal + Telegram; Linux SSH brute force.",
                                            "risk_assessment": "CRITICAL risk.",
                                        }
                                    ),
                                ),
                            )
                        ],
                    )
                )
            ]
        ),
        SimpleNamespace(
            choices=[
                SimpleNamespace(
                    message=SimpleNamespace(
                        content="調查完成：已確認凌晨時段在 macOS、Windows 與 Linux 皆存在高風險外洩行為，並已產出鑑識報告。",
                        tool_calls=[],
                    )
                )
            ]
        ),
    ]

    call_idx = {"value": 0}
    captured_messages: list[list[dict]] = []

    def fake_create(**kwargs):
        captured_messages.append(kwargs["messages"])
        idx = call_idx["value"]
        call_idx["value"] += 1
        return turn_responses[idx]

    fake_client = SimpleNamespace(
        chat=SimpleNamespace(completions=SimpleNamespace(create=fake_create))
    )

    investigator = ForensicInvestigator(
        toolkit=toolkit,
        api_key="test-key",
        model="gpt-4o-mini",
        client=fake_client,
    )

    observed_trace = []
    result = investigator.investigate(
        "請分析所有證據並產出報告",
        on_tool_call=observed_trace.append,
    )

    assert "調查完成" in result.answer
    assert [r.tool_name for r in result.tool_trace] == [
        "get_activity_summary",
        "detect_suspicious_anomalies",
        "export_forensic_report",
    ]
    assert len(observed_trace) == 3
    assert result.latest_report is not None
    assert result.latest_report.title == "Mocked AI Investigation Report"


def test_streamlit_app_smoke_render_and_local_scan(monkeypatch) -> None:
    def fake_scan_and_read(source_ids=None, os_type=None):
        detected_os = os_type or "linux"
        results = []
        for index, source_id in enumerate(source_ids or []):
            rows = (
                [
                    {
                        "時間_UTC": "2026-03-01T00:00:00+00:00",
                        "使用者": "alice",
                        "事件類型": "ssh_login_failed",
                        "連接埠": 22,
                    },
                    {
                        "時間_UTC": "2026-03-01T01:00:00+00:00",
                        "使用者": "bob",
                        "事件類型": "ssh_login_success",
                        "連接埠": 2222,
                    },
                ]
                if index == 0
                else []
            )
            results.append(
                ReadResult(
                    source_id=source_id,
                    source_name=source_id,
                    os_type=detected_os,
                    status="ok" if rows else "empty",
                    rows=rows,
                    columns=list(rows[0]) if rows else [],
                    row_count=len(rows),
                )
            )
        return detected_os, results

    monkeypatch.setattr("core.scanner.scan_and_read_local_os", fake_scan_and_read)
    app_path = Path(__file__).resolve().parent.parent / "app.py"
    at = AppTest.from_file(str(app_path), default_timeout=20)
    at.run()
    assert not at.exception

    # PII masking toggle must default to False per AGENTS.md / SPEC.md
    pii_toggle = next(t for t in at.toggle if "PII" in t.label)
    assert pii_toggle.value is False

    # Click the "one-click scan local native artifacts" sidebar button (must never crash even with PermissionError)
    scan_btn = next(b for b in at.button if "一鍵掃描本機原生紀錄" in b.label)
    scan_btn.click().run()
    assert not at.exception
    assert len(at.session_state["read_results"]) > 0
    assert any("快速搜尋" in text.label for text in at.text_input)
    assert any("選擇篩選欄位" in control.label for control in at.multiselect)

    field_control = next(
        control for control in at.multiselect if "選擇篩選欄位" in control.label
    )
    field_control.set_value(["使用者"]).run()
    value_control = next(text for text in at.text_input if text.label == "值")
    value_control.set_value("alice")
    apply_button = next(
        button for button in at.form_submit_button if button.label == "套用進階條件"
    )
    apply_button.click().run()
    assert not at.exception
    assert not at.error, [error.value for error in at.error]
    assert at.session_state["advanced_fields_linux_auth_log"] == ["使用者"]
    assert at.session_state["advanced_rules_linux_auth_log"]
    source_frame = next(table.value for table in at.dataframe if "使用者" in table.value.columns)
    assert source_frame["使用者"].tolist() == ["alice"]

    reset_button = next(button for button in at.button if button.label == "重設此來源篩選")
    reset_button.click().run()
    assert not at.exception
    source_frame = next(table.value for table in at.dataframe if "使用者" in table.value.columns)
    assert source_frame["使用者"].tolist() == ["alice", "bob"]

    field_control = next(
        control for control in at.multiselect if "選擇篩選欄位" in control.label
    )
    field_control.set_value(["時間_UTC"]).run()
    assert not at.exception
    assert any("日期（UTC）" in control.label for control in at.date_input)
    assert any("時間（UTC）" in control.label for control in at.time_input)
