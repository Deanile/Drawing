"""End-to-end tests for the ForensicMind MCP Server."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

import mcp_server
from agent.tools import get_default_toolkit
from sample_data.generate_mock_db import generate_all_mock_evidence


def test_mcp_server_tool_registration_and_execution(tmp_path: Path) -> None:
    toolkit = get_default_toolkit()
    toolkit.db.clear()
    toolkit.latest_report = None

    async def _run_mcp_flow() -> None:
        tools = await mcp_server.mcp.list_tools()
        tool_names = {t.name for t in tools}
        assert tool_names == {
            "ingest_and_verify_evidence",
            "get_activity_summary",
            "get_timeline_events",
            "detect_suspicious_anomalies",
            "export_forensic_report",
        }

        generated = generate_all_mock_evidence(tmp_path)
        ingest_out = await mcp_server.mcp.call_tool(
            "ingest_and_verify_evidence",
            {"file_paths": [str(p) for p in generated.values()]},
        )
        summary_out = await mcp_server.mcp.call_tool("get_activity_summary", {})
        anomalies_out = await mcp_server.mcp.call_tool(
            "detect_suspicious_anomalies",
            {"work_hour_start": 9, "work_hour_end": 18, "tz_offset_hours": 8},
        )
        timeline_out = await mcp_server.mcp.call_tool(
            "get_timeline_events",
            {"os_type": "linux", "limit": 20},
        )
        report_out = await mcp_server.mcp.call_tool(
            "export_forensic_report",
            {
                "title": "MCP End-to-End Forensic Report",
                "executive_summary": "Verified via MCP Server.",
                "timeline_findings": "Off-hours anomalies detected across 3 platforms.",
                "risk_assessment": "CRITICAL",
            },
        )

        # Verify structured/text outputs returned cleanly without PII leaks
        def _extract_payload(call_result) -> str:
            if isinstance(call_result, tuple):
                return json.dumps(call_result[1], ensure_ascii=False)
            if hasattr(call_result, "structuredContent") and call_result.structuredContent is not None:
                return json.dumps(call_result.structuredContent, ensure_ascii=False)
            if hasattr(call_result, "content"):
                return "\n".join(getattr(c, "text", str(c)) for c in call_result.content)
            return json.dumps(call_result, ensure_ascii=False)

        assert "ok" in _extract_payload(ingest_out)
        assert "macos" in _extract_payload(summary_out)
        assert "CRITICAL" in _extract_payload(anomalies_out)
        timeline_text = _extract_payload(timeline_out)
        assert "ssh_login_failed" in timeline_text
        assert "alice.lin" not in timeline_text
        report_text = _extract_payload(report_out)
        assert "MCP End-to-End Forensic Report" in report_text
        assert "Key Off-Hours Timeline Highlights" in report_text

    asyncio.run(_run_mcp_flow())
    toolkit.db.clear()
