"""ForensicMind — Cross-Platform DFIR AI Investigator Streamlit Dashboard."""

from __future__ import annotations

import os
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pandas as pd
import plotly.express as px
import streamlit as st
from dotenv import load_dotenv

from agent.investigator import ForensicInvestigator, ToolCallRecord
from agent.tools import ForensicToolkit
from core.security import mask_pii_data
from sample_data.generate_mock_db import generate_all_mock_evidence

load_dotenv()

st.set_page_config(
    page_title="ForensicMind — Cross-Platform DFIR AI Investigator",
    page_icon="🕵️",
    layout="wide",
    initial_sidebar_state="expanded",
)


def _init_session_state() -> None:
    if "toolkit" not in st.session_state:
        st.session_state.toolkit = ForensicToolkit(pii_masking_enabled=True)
    if "upload_dir" not in st.session_state:
        st.session_state.upload_dir = tempfile.TemporaryDirectory(prefix="forensicmind_")
    if "chat_messages" not in st.session_state:
        st.session_state.chat_messages = []
    if "investigator" not in st.session_state:
        st.session_state.investigator = None
    if "pending_prompt" not in st.session_state:
        st.session_state.pending_prompt = None


def _build_offline_report(
    toolkit: ForensicToolkit,
    work_start: int,
    work_end: int,
    tz_offset: int,
) -> dict[str, Any]:
    """Generate a deterministic forensic report without requiring an external LLM API key."""
    summary = toolkit.get_activity_summary()
    anomalies = toolkit.detect_suspicious_anomalies(
        work_hour_start=work_start,
        work_hour_end=work_end,
        tz_offset_hours=tz_offset,
    )
    sequences = anomalies.get("detected_attack_sequences", [])
    time_range = summary.get("time_range_utc", {})

    exec_summary = (
        f"ForensicMind analyzed {summary.get('total_events', 0)} normalized events across "
        f"{summary.get('evidence_count', 0)} verified offline evidence file(s) "
        f"(OS coverage: {', '.join(summary.get('events_by_os', {}).keys()) or 'none'}). "
        f"Automated heuristic correlation identified {anomalies.get('off_hours_events_count', 0)} off-hours events, "
        f"{anomalies.get('sensitive_tool_events_count', 0)} sensitive tool/command events, and "
        f"{len(sequences)} multi-stage suspicious attack/exfiltration sequence(s). "
        f"Overall assessed risk level: {anomalies.get('overall_risk_level', 'LOW')}."
    )

    timeline_lines = [
        f"Observation window (UTC): {time_range.get('earliest')} to {time_range.get('latest')}",
        "",
    ]
    for seq in sequences:
        timeline_lines.append(
            f"- [{seq['severity']}] {seq['os_type'].upper()} | {seq['start_utc']} -> {seq['end_utc']} | "
            f"{seq['pattern']}: {seq['description']}"
        )
    if not sequences:
        timeline_lines.append("- No multi-stage off-hours attack sequences flagged under current policy.")

    risk_text = (
        f"Assessed Risk: {anomalies.get('overall_risk_level', 'LOW')}.\n"
        "Recommended immediate containment actions:\n"
        "1. Preserve original evidence images and verify SHA-256/MD5 chain-of-custody logs.\n"
        "2. Revoke compromised credentials (SSH/deploy accounts) and block suspicious external IPs.\n"
        "3. Audit endpoint archive staging folders and messaging apps (e.g., Telegram, 7-Zip, PowerShell scripts)."
    )

    return toolkit.export_forensic_report(
        title="ForensicMind Automated DFIR Investigation Report",
        executive_summary=exec_summary,
        timeline_findings="\n".join(timeline_lines),
        risk_assessment=risk_text,
    )


def _render_sidebar(toolkit: ForensicToolkit) -> tuple[str, str, str, bool, int, int, int]:
    with st.sidebar:
        st.title("🕵️ ForensicMind")
        st.caption("Cross-Platform DFIR AI Investigator (Read-Only Offline Analysis)")

        st.subheader("1. 證據載入 (Evidence Ingestion)")
        uploaded_files = st.file_uploader(
            "上傳離線證據檔 (knowledgeC.db / ActivitiesCache.db / auth.log / history)",
            accept_multiple_files=True,
        )
        if uploaded_files and st.button("📥 驗證雜湊並載入上傳檔案", width="stretch"):
            temp_dir = Path(st.session_state.upload_dir.name)
            saved_paths: list[str] = []
            for uf in uploaded_files:
                safe_name = Path(uf.name).name
                dest = temp_dir / safe_name
                dest.write_bytes(uf.getvalue())
                saved_paths.append(str(dest))
            result = toolkit.ingest_and_verify_evidence(saved_paths)
            st.success(
                f"已載入 {result['ingested_count']} 份證據，共 {result['total_events_ingested']} 筆標準化事件。"
            )
            if result["errors"]:
                for err in result["errors"]:
                    st.error(f"{err['file_path']}: {err['error']}")

        if st.button("⚡ 一鍵生成並載入模擬證據檔", width="stretch", type="primary"):
            generated = generate_all_mock_evidence()
            paths = [str(p) for p in generated.values()]
            result = toolkit.ingest_and_verify_evidence(paths)
            st.success(
                f"已生成並載入 {result['ingested_count']} 份跨平台模擬證據（共 {result['total_events_ingested']} 筆事件）！"
            )

        evidence_list = toolkit.db.list_evidence()
        if evidence_list:
            st.markdown("### 已載入證據與雜湊校驗")
            for ev in evidence_list:
                with st.expander(f"📄 {ev.file_name} ({ev.detected_os.upper()} · {ev.event_count} 筆)"):
                    st.caption(f"Artifact Type: `{ev.artifact_type}` | Size: {ev.file_size_bytes:,} B")
                    st.code(f"SHA-256: {ev.sha256}\nMD5:     {ev.md5}", language="text")

        st.divider()
        st.subheader("2. LLM 推理引擎設定")
        provider_preset = st.selectbox(
            "Endpoint 預設",
            ["OpenAI Cloud", "Local Ollama (http://localhost:11434/v1)", "Custom"],
            index=0,
        )
        default_base = os.getenv("OPENAI_BASE_URL", "")
        if provider_preset == "Local Ollama (http://localhost:11434/v1)":
            default_base = "http://localhost:11434/v1"

        api_key = st.text_input(
            "API Key",
            value=os.getenv("OPENAI_API_KEY", ""),
            type="password",
            help="使用本地 Ollama 時可填入任意字串（如 ollama）。未填寫仍可使用離線時間軸與異常偵測。",
        )
        base_url = st.text_input(
            "Base URL (選用)",
            value=default_base,
            placeholder="https://api.openai.com/v1",
        )
        model_name = st.text_input(
            "Model 名稱",
            value=os.getenv("OPENAI_MODEL", "gpt-4o-mini"),
            placeholder="gpt-4o-mini / qwen2.5:14b",
        )

        st.divider()
        st.subheader("3. 資安與工作時間政策")
        pii_masking = st.toggle(
            "啟用 PII 隱私去識別化遮罩",
            value=toolkit.pii_masking_enabled,
            help="送往 LLM 前遮罩 /Users/<name>/、C:\\Users\\<name>\\、/home/<name>/ 與敏感 URL Token。",
        )
        toolkit.pii_masking_enabled = pii_masking

        col_w1, col_w2 = st.columns(2)
        with col_w1:
            work_start = int(st.number_input("上班時間 (時)", min_value=0, max_value=23, value=9))
        with col_w2:
            work_end = int(st.number_input("下班時間 (時)", min_value=0, max_value=23, value=18))
        tz_offset = int(st.number_input("本地時區 (UTC±小時)", min_value=-12, max_value=14, value=8))

        if st.button("🗑️ 清空暫存證據與對話", width="stretch"):
            toolkit.db.clear()
            toolkit.latest_report = None
            st.session_state.chat_messages = []
            st.session_state.investigator = None
            st.rerun()

    return api_key, base_url, model_name, pii_masking, work_start, work_end, tz_offset


def _render_chat_column(
    toolkit: ForensicToolkit,
    api_key: str,
    base_url: str,
    model_name: str,
    work_start: int,
    work_end: int,
    tz_offset: int,
) -> None:
    st.subheader("🤖 AI 鑑識調查員對話 (Tool-Driven Investigation)")

    demo_cols = st.columns(3)
    if demo_cols[0].button("🔍 全面外洩調查並產出報告", width="stretch"):
        st.session_state.pending_prompt = (
            "請分析所有已載入的跨平台證據，找出非工作時間的異常活動與可疑攻擊序列，"
            "並呼叫 export_forensic_report 產出完整鑑識報告。"
        )
    if demo_cols[1].button("🌙 凌晨 01:00–03:00 跨平台軌跡", width="stretch"):
        st.session_state.pending_prompt = (
            "請比對 2026-12-14T17:00:00Z 到 2026-12-14T19:00:00Z（UTC+8 凌晨 01:00–03:00）之間，"
            "macOS、Windows 與 Linux 是否存在人為外洩或入侵關聯？"
        )
    if demo_cols[2].button("🐧 Linux SSH 暴力破解與提權", width="stretch"):
        st.session_state.pending_prompt = (
            "請專注調查 Linux 證據中的 SSH 登入失敗、成功登入來源 IP、sudo 提權指令以及是否有人為清除日誌軌跡。"
        )

    for msg in st.session_state.chat_messages:
        with st.chat_message(msg["role"]):
            if msg.get("trace"):
                with st.expander(f"🔧 工具呼叫軌跡 ({len(msg['trace'])} 次)", expanded=False):
                    for rec in msg["trace"]:
                        st.markdown(
                            f"- **`{rec['tool_name']}`** ({rec['duration_ms']} ms) — {rec['result_summary']}"
                        )
                        st.json(rec["arguments"])
            st.markdown(msg["content"])

    user_input = st.chat_input("輸入鑑識調查問題（例如：調查昨天凌晨的可疑外洩行為）...")
    prompt = st.session_state.pending_prompt or user_input
    if st.session_state.pending_prompt:
        st.session_state.pending_prompt = None

    if not prompt:
        if not api_key.strip():
            st.info(
                "💡 尚未填寫 LLM API Key：您仍可在右側進行離線時間軸探索、異常偵測與報告匯出；"
                "若要啟用自然語言對話推理，請於左側欄填入 OpenAI API Key 或本地 Ollama URL。"
            )
        return

    if toolkit.db.get_activity_summary()["total_events"] == 0:
        st.warning("請先於左側欄「上傳證據檔」或點擊「一鍵生成並載入模擬證據檔」。")
        return

    st.session_state.chat_messages.append({"role": "user", "content": prompt})
    with st.chat_message("user"):
        st.markdown(prompt)

    if not api_key.strip():
        with st.chat_message("assistant"):
            anomalies = toolkit.detect_suspicious_anomalies(
                work_hour_start=work_start,
                work_hour_end=work_end,
                tz_offset_hours=tz_offset,
            )
            offline_msg = (
                f"⚠️ 未設定 API Key，已切換為**離線自動異常摘要**：\n\n"
                f"- 總分析事件數：`{anomalies['total_events_analyzed']}`\n"
                f"- 非工作時間事件數：`{anomalies['off_hours_events_count']}`\n"
                f"- 整體風險評級：**{anomalies['overall_risk_level']}**\n"
                f"- 偵測到攻擊序列數：`{len(anomalies['detected_attack_sequences'])}`\n\n"
                "請於右側「鑑識報告預覽」點擊生成離線報告，或於左側填入 API Key 以啟用完整 LLM 對話。"
            )
            st.markdown(offline_msg)
            st.session_state.chat_messages.append({"role": "assistant", "content": offline_msg})
        return

    investigator = ForensicInvestigator(
        toolkit=toolkit,
        api_key=api_key,
        base_url=base_url,
        model=model_name,
    )
    if st.session_state.investigator is not None:
        investigator.history = st.session_state.investigator.history
    st.session_state.investigator = investigator

    with st.chat_message("assistant"):
        trace_records: list[dict[str, Any]] = []
        with st.status("🔎 Agent 正在查詢鑑識工具與推理...", expanded=True) as status_box:

            def _on_tool(record: ToolCallRecord) -> None:
                trace_records.append(
                    {
                        "tool_name": record.tool_name,
                        "arguments": record.arguments,
                        "result_summary": record.result_summary,
                        "duration_ms": record.duration_ms,
                    }
                )
                st.write(
                    f"呼叫 **`{record.tool_name}`** (`{record.duration_ms} ms`) → {record.result_summary}"
                )

            try:
                result = investigator.investigate(
                    user_query=prompt,
                    work_hour_start=work_start,
                    work_hour_end=work_end,
                    tz_offset_hours=tz_offset,
                    on_tool_call=_on_tool,
                )
                status_box.update(
                    label=f"✅ 調查完成（共執行 {len(trace_records)} 次工具查詢）",
                    state="complete",
                    expanded=False,
                )
                st.markdown(result.answer)
                st.session_state.chat_messages.append(
                    {
                        "role": "assistant",
                        "content": result.answer,
                        "trace": trace_records,
                    }
                )
            except Exception as exc:  # noqa: BLE001
                status_box.update(label="❌ Agent 呼叫失敗", state="error", expanded=True)
                err_msg = f"LLM 推理錯誤：{exc}"
                st.error(err_msg)
                st.session_state.chat_messages.append({"role": "assistant", "content": err_msg})


def _render_visualization_column(
    toolkit: ForensicToolkit,
    pii_masking: bool,
    work_start: int,
    work_end: int,
    tz_offset: int,
) -> None:
    st.subheader("📊 視覺化時間軸與鑑識報告")
    summary = toolkit.get_activity_summary()
    total_events = summary.get("total_events", 0)

    if total_events == 0:
        st.info("尚未載入任何證據檔案。請從左側欄上傳檔案或一鍵生成跨平台模擬證據。")
        return

    anomalies = toolkit.detect_suspicious_anomalies(
        work_hour_start=work_start,
        work_hour_end=work_end,
        tz_offset_hours=tz_offset,
    )
    flagged_ids = set(anomalies.get("flagged_event_ids", []))

    k1, k2, k3, k4 = st.columns(4)
    k1.metric("總事件數", total_events)
    k2.metric("非工作時間事件", anomalies["off_hours_events_count"])
    k3.metric("偵測攻擊序列", len(anomalies["detected_attack_sequences"]))
    k4.metric("整體風險評級", anomalies["overall_risk_level"])

    tab_timeline, tab_anomalies, tab_events, tab_report = st.tabs(
        ["📈 互動時間軸", "🚨 異常序列偵測", "📋 標準化事件表", "📑 鑑識報告匯出"]
    )

    raw_events = toolkit.db.query_events(limit=5000)
    local_tz = timezone(timedelta(hours=tz_offset))
    rows: list[dict[str, Any]] = []
    for ev in raw_events:
        details_view = mask_pii_data(ev.details) if pii_masking else ev.details
        is_flagged = ev.event_id in flagged_ids
        local_dt = ev.timestamp_utc.astimezone(local_tz)
        rows.append(
            {
                "event_id": ev.event_id,
                "timestamp_utc": ev.timestamp_utc.isoformat(),
                "timestamp_local": local_dt.replace(tzinfo=None),
                "timestamp_local_str": local_dt.strftime("%Y-%m-%d %H:%M:%S"),
                "os_type": ev.os_type.upper(),
                "artifact_source": ev.artifact_source,
                "event_category": ev.event_category,
                "actor_or_app": mask_pii_data(ev.actor_or_app) if pii_masking else ev.actor_or_app,
                "action": ev.action,
                "risk_flag": "異常 / 非工作時間" if is_flagged else "正常活動",
                "details": str(details_view)[:240],
            }
        )
    df = pd.DataFrame(rows)

    with tab_timeline:
        fig = px.scatter(
            df,
            x="timestamp_local",
            y="os_type",
            color="risk_flag",
            symbol="event_category",
            hover_data={
                "timestamp_local": False,
                "timestamp_local_str": True,
                "timestamp_utc": True,
                "actor_or_app": True,
                "action": True,
                "artifact_source": True,
                "details": True,
            },
            color_discrete_map={
                "異常 / 非工作時間": "#ef4444",
                "正常活動": "#2563eb",
            },
            title=f"跨平台數位鑑識活動時間軸 (UTC{tz_offset:+d})",
            height=420,
        )
        fig.update_traces(marker={"size": 11, "line": {"width": 1, "color": "#0f172a"}})
        fig.update_layout(xaxis_title="本地時間", yaxis_title="作業系統")
        st.plotly_chart(fig, width="stretch")

    with tab_anomalies:
        sequences = anomalies.get("detected_attack_sequences", [])
        if sequences:
            for seq in sequences:
                st.error(
                    f"**[{seq['severity']}] {seq['os_type'].upper()} — {seq['pattern']}**\n\n"
                    f"- 時間區間 (UTC): `{seq['start_utc']}` → `{seq['end_utc']}`\n"
                    f"- 說明: {seq['description']}"
                )
        else:
            st.success("未偵測到跨階段異常攻擊序列。")

        if anomalies.get("sensitive_tool_highlights"):
            st.markdown("#### 敏感工具 / 指令命中摘要")
            st.dataframe(
                pd.DataFrame(anomalies["sensitive_tool_highlights"])[
                    ["timestamp_utc", "os_type", "actor_or_app", "action", "artifact_source"]
                ],
                width="stretch",
            )

    with tab_events:
        os_filter = st.multiselect(
            "篩選作業系統",
            options=sorted(df["os_type"].unique()),
            default=sorted(df["os_type"].unique()),
        )
        only_flagged = st.checkbox("僅顯示異常 / 非工作時間事件", value=False)
        filtered = df[df["os_type"].isin(os_filter)]
        if only_flagged:
            filtered = filtered[filtered["risk_flag"] == "異常 / 非工作時間"]
        st.dataframe(
            filtered[
                [
                    "timestamp_local_str",
                    "timestamp_utc",
                    "os_type",
                    "event_category",
                    "actor_or_app",
                    "action",
                    "risk_flag",
                    "details",
                ]
            ],
            width="stretch",
            height=420,
        )

    with tab_report:
        if st.button("📝 立即產生 / 更新離線鑑識報告", width="stretch"):
            _build_offline_report(toolkit, work_start, work_end, tz_offset)
            st.success("已產生最新鑑識報告！")

        report = toolkit.latest_report
        if report is None:
            st.info("尚未產生報告。可點擊上方按鈕產生離線報告，或請 AI 調查員執行 `export_forensic_report`。")
        else:
            dl1, dl2 = st.columns(2)
            stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
            dl1.download_button(
                "⬇️ 下載 Markdown 報告 (.md)",
                data=report.markdown_content.encode("utf-8"),
                file_name=f"forensic_report_{stamp}.md",
                mime="text/markdown",
                width="stretch",
            )
            dl2.download_button(
                "⬇️ 下載 HTML 報告 (.html)",
                data=report.html_content.encode("utf-8"),
                file_name=f"forensic_report_{stamp}.html",
                mime="text/html",
                width="stretch",
            )
            st.markdown(report.markdown_content)


def main() -> None:
    _init_session_state()
    toolkit: ForensicToolkit = st.session_state.toolkit

    api_key, base_url, model_name, pii_masking, work_start, work_end, tz_offset = _render_sidebar(
        toolkit
    )

    left_col, right_col = st.columns([1.05, 1.15], gap="large")
    with left_col:
        _render_chat_column(
            toolkit, api_key, base_url, model_name, work_start, work_end, tz_offset
        )
    with right_col:
        _render_visualization_column(
            toolkit, pii_masking, work_start, work_end, tz_offset
        )


if __name__ == "__main__":
    main()
