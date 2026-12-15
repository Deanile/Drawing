"""Tests for Phase 2 forensic tools, OpenAI Function Calling loop (mocked), and Streamlit app."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

from streamlit.testing.v1 import AppTest

from agent.investigator import ForensicInvestigator
from agent.tools import ForensicToolkit, get_openai_tools_schema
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


def test_streamlit_app_smoke_render_and_mock_ingest() -> None:
    app_path = Path(__file__).resolve().parent.parent / "app.py"
    at = AppTest.from_file(str(app_path), default_timeout=20)
    at.run()
    assert not at.exception

    # Click the "one-click generate and load mock evidence" sidebar button
    mock_btn = next(b for b in at.button if "一鍵生成並載入模擬證據檔" in b.label)
    mock_btn.click().run()
    assert not at.exception
    assert at.session_state["toolkit"].db.get_activity_summary()["total_events"] >= 35

    # Generate offline forensic report inside the dashboard
    report_btn = next(b for b in at.button if "產生 / 更新離線鑑識報告" in b.label)
    report_btn.click().run()
    assert not at.exception
    assert at.session_state["toolkit"].latest_report is not None
