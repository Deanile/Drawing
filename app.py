"""ForensicMind — Local OS Native Artifact Viewer (Streamlit)."""

from __future__ import annotations

import platform
import tempfile
from pathlib import Path
from typing import Any

import pandas as pd
import streamlit as st

from core.models import ReadResult, SourceDescriptor
from core.scanner import (
    list_native_sources,
    read_native_source,
    scan_and_read_local_os,
)
from core.security import (
    DEFAULT_PII_MASKING_ENABLED,
    apply_pii_mask,
    compute_file_hashes,
    get_current_os_type,
    get_permission_hint,
)

st.set_page_config(
    page_title="ForensicMind — 本機 OS 原生資料檢視器",
    page_icon="🔍",
    layout="wide",
    initial_sidebar_state="expanded",
)

_OS_DISPLAY_NAMES = {
    "macos": "macOS (Darwin)",
    "windows": "Windows",
    "linux": "Linux",
}

_STATUS_BADGES = {
    "ok": "✅ 成功",
    "empty": "⚪ 空資料",
    "permission_denied": "🔒 權限不足",
    "not_found": "➖ 不存在",
    "missing_dependency": "📦 缺少套件",
    "unsupported": "🚧 尚未支援",
    "error": "❌ 解析失敗",
}


def _init_session_state() -> None:
    if "read_results" not in st.session_state:
        st.session_state.read_results = {}  # dict[str, ReadResult]
    if "detected_os" not in st.session_state:
        st.session_state.detected_os = get_current_os_type()
    if "upload_dir" not in st.session_state:
        st.session_state.upload_dir = tempfile.TemporaryDirectory(prefix="forensicmind_ui_")


def _status_summary_rows(
    descriptors: list[SourceDescriptor],
    results: dict[str, ReadResult],
) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for desc in descriptors:
        res = results.get(desc.source_id)
        if res is None:
            rows.append(
                {
                    "資料來源": desc.name,
                    "狀態": "⏳ 尚未掃描",
                    "筆數": "-",
                    "備註 / 失敗原因": "",
                }
            )
            continue
        reason = res.error or ("；".join(res.warnings) if res.warnings else "")
        rows.append(
            {
                "資料來源": desc.name,
                "狀態": _STATUS_BADGES.get(res.status, res.status),
                "筆數": res.row_count,
                "備註 / 失敗原因": reason[:160],
            }
        )
    return rows


def _render_sidebar() -> tuple[bool, bool, list[SourceDescriptor]]:
    detected_os = st.session_state.detected_os
    os_label = _OS_DISPLAY_NAMES.get(detected_os, detected_os)
    descriptors = list_native_sources(detected_os)

    with st.sidebar:
        st.title("🔍 ForensicMind")
        st.caption("本機 OS 原生資料檢視器（唯讀 / 來源獨立呈現）")
        st.info(
            f"**偵測到的作業系統**：`{os_label}` (`{platform.platform(terse=True)}`)\n\n"
            f"{get_permission_hint(detected_os)}"
        )

        st.subheader("1. 本機原生紀錄掃描")
        selected_ids: list[str] = []
        with st.expander("勾選要掃描的資料來源", expanded=True):
            for desc in descriptors:
                default_checked = (not desc.experimental) and (
                    desc.source_id != "macos_unified_logs"
                )
                label = desc.name
                if desc.requires_full_disk_access:
                    label += " 🔒"
                elif desc.requires_admin:
                    label += " 🛡️"
                checked = st.checkbox(
                    label,
                    value=default_checked,
                    key=f"chk_{desc.source_id}",
                    help=desc.description,
                )
                if checked:
                    selected_ids.append(desc.source_id)

        scan_clicked = st.button(
            "🚀 一鍵掃描本機原生紀錄",
            type="primary",
            width="stretch",
            disabled=not selected_ids,
        )
        if scan_clicked:
            with st.spinner("正在以唯讀模式掃描勾選的本機原生來源..."):
                os_key, results = scan_and_read_local_os(
                    source_ids=selected_ids,
                    os_type=detected_os,
                )
                st.session_state.detected_os = os_key
                for res in results:
                    st.session_state.read_results[res.source_id] = res
            ok_count = sum(1 for r in results if r.status == "ok")
            total_rows = sum(r.row_count for r in results if r.status == "ok")
            st.success(f"掃描完成：{ok_count}/{len(results)} 個來源讀到資料（共 {total_rows:,} 筆）。")

        st.subheader("2. 顯示與隱私選項")
        pii_masking = st.toggle(
            "啟用 PII 遮罩（預設關閉）",
            value=DEFAULT_PII_MASKING_ENABLED,
            help="預設關閉，完整顯示原始路徑、URL 與帳號名稱。手動開啟後才會將使用者名稱與敏感 URL 參數替換為 [REDACTED]。",
        )
        show_hashes = st.toggle(
            "顯示檔案完整性雜湊（選用 SHA-256 / MD5）",
            value=False,
            help="預設關閉，不阻擋讀取速度；開啟後會於各分頁顯示檔案雜湊值。",
        )

        st.divider()
        st.subheader("3. 手動開啟指定檔案（跨 OS 支援）")
        all_sources = list_native_sources("all")
        source_options = {f"[{s.os_type.upper()}] {s.name}": s.source_id for s in all_sources}
        chosen_label = st.selectbox("選擇對應解析器", options=list(source_options.keys()))
        manual_path = st.text_input("本機檔案或目錄路徑（選填）", placeholder="/path/to/artifact")
        uploaded = st.file_uploader("或上傳單一檔案檢視", accept_multiple_files=False)

        if st.button("📂 讀取指定來源", width="stretch"):
            target_id = source_options[chosen_label]
            target_path: str | None = None
            if uploaded is not None:
                safe_name = Path(uploaded.name).name
                dest = Path(st.session_state.upload_dir.name) / safe_name
                dest.write_bytes(uploaded.getvalue())
                target_path = str(dest)
            elif manual_path.strip():
                target_path = manual_path.strip()

            if target_path is None:
                st.warning("請輸入本機路徑或上傳一個檔案。")
            else:
                res = read_native_source(target_id, path=target_path)
                st.session_state.read_results[res.source_id] = res
                if res.status == "ok":
                    st.success(f"成功讀取 {res.row_count:,} 筆：{res.source_name}")
                else:
                    st.warning(f"{_STATUS_BADGES.get(res.status, res.status)}：{res.error or '無資料'}")

        if st.session_state.read_results:
            st.divider()
            st.subheader("4. 來源讀取狀態表")
            status_df = pd.DataFrame(
                _status_summary_rows(descriptors, st.session_state.read_results)
            )
            st.dataframe(status_df, width="stretch", hide_index=True)

            # Show any manually loaded cross-OS sources outside the detected OS list
            local_ids = {d.source_id for d in descriptors}
            extra_results = [
                r for sid, r in st.session_state.read_results.items() if sid not in local_ids
            ]
            if extra_results:
                st.caption("已手動載入的其他 OS 來源：")
                extra_df = pd.DataFrame(
                    [
                        {
                            "來源": f"[{r.os_type.upper()}] {r.source_name}",
                            "狀態": _STATUS_BADGES.get(r.status, r.status),
                            "筆數": r.row_count,
                        }
                        for r in extra_results
                    ]
                )
                st.dataframe(extra_df, width="stretch", hide_index=True)

            if st.button("🗑️ 清空已載入結果", width="stretch"):
                st.session_state.read_results = {}
                st.rerun()

    return pii_masking, show_hashes, descriptors


def _render_source_tab(
    result: ReadResult,
    pii_masking: bool,
    show_hashes: bool,
) -> None:
    st.markdown(f"### {result.source_name}")
    st.caption(f"**OS**: `{result.os_type.upper()}` ｜ **筆數**: `{result.row_count:,}` ｜ **讀取時間 (UTC)**: `{result.parsed_at_utc.strftime('%Y-%m-%d %H:%M:%S')}`")

    if result.source_path:
        st.code(f"原始路徑：{result.source_path}", language="text")

    for warn in result.warnings:
        st.warning(warn)

    if result.copy_info and result.copy_info.copied_for_lock_bypass:
        sidecar_note = (
            f"（含 WAL/SHM：{', '.join(result.copy_info.copied_sidecars)}）"
            if result.copy_info.copied_sidecars
            else ""
        )
        st.info(f"🛡️ 已透過暫存唯讀副本讀取 {sidecar_note}，未修改原始檔案。")

    if show_hashes and result.source_path:
        first_path = Path(result.source_path.split(" | ")[0])
        if first_path.is_file():
            try:
                h = compute_file_hashes(first_path)
                st.caption(
                    f"檔案大小：`{h['file_size_bytes']:,}` Bytes ｜ "
                    f"SHA-256：`{h['sha256']}` ｜ MD5：`{h['md5']}`"
                )
            except Exception as exc:  # noqa: BLE001
                st.caption(f"雜湊計算略過：{exc}")

    rows = apply_pii_mask(result.rows, enabled=pii_masking)
    df = pd.DataFrame(rows)
    if result.columns:
        ordered_cols = [c for c in result.columns if c in df.columns]
        remaining = [c for c in df.columns if c not in ordered_cols]
        df = df[ordered_cols + remaining]

    col_search, col_limit = st.columns([3, 1])
    with col_search:
        keyword = st.text_input(
            "關鍵字篩選（比對所有欄位）",
            key=f"search_{result.source_id}",
            placeholder="輸入檔名、網址、App 名稱或時間...",
        ).strip()
    with col_limit:
        max_rows = int(
            st.number_input(
                "顯示筆數上限",
                min_value=10,
                max_value=20000,
                value=min(max(10, len(df)), 1000),
                step=100,
                key=f"limit_{result.source_id}",
            )
        )

    filtered_df = df
    if keyword and not df.empty:
        lowered = keyword.lower()
        mask = df.apply(
            lambda col: col.astype(str).str.lower().str.contains(lowered, regex=False, na=False)
        ).any(axis=1)
        filtered_df = df[mask]

    display_df = filtered_df.head(max_rows)
    st.dataframe(display_df, width="stretch", height=460, hide_index=True)

    c_info, c_dl = st.columns([3, 1])
    with c_info:
        st.caption(f"符合篩選：`{len(filtered_df):,}` 筆（目前顯示 `{len(display_df):,}` 筆）")
    with c_dl:
        csv_bytes = filtered_df.to_csv(index=False).encode("utf-8-sig")
        st.download_button(
            "⬇️ 匯出 CSV",
            data=csv_bytes,
            file_name=f"{result.source_id}.csv",
            mime="text/csv",
            key=f"dl_{result.source_id}",
            width="stretch",
        )


def main() -> None:
    _init_session_state()
    pii_masking, show_hashes, _descriptors = _render_sidebar()

    st.header("本機作業系統原生紀錄檢視")
    results: dict[str, ReadResult] = st.session_state.read_results

    if not results:
        st.info(
            "請於左側欄勾選要掃描的來源，點擊「**一鍵掃描本機原生紀錄**」，"
            "或在下方「手動開啟指定檔案」載入單一原生紀錄檔案。\n\n"
            "每個有成功讀到資料的來源會各自獨立開啟一個分頁，完整保留原生欄位，"
            "不會強制混進同一個統一時間軸。"
        )
        return

    successful_results = [r for r in results.values() if r.status == "ok" and r.row_count > 0]

    if not successful_results:
        st.warning("目前的掃描結果沒有任何包含資料的來源。請檢查左側欄的狀態表與權限提示。")
        summary_rows = [
            {
                "來源": f"[{r.os_type.upper()}] {r.source_name}",
                "狀態": _STATUS_BADGES.get(r.status, r.status),
                "筆數": r.row_count,
                "原因 / 備註": r.error or "；".join(r.warnings),
                "路徑": r.source_path or "",
            }
            for r in results.values()
        ]
        st.dataframe(pd.DataFrame(summary_rows), width="stretch", hide_index=True)
        return

    tab_labels = [f"{r.source_name} ({r.row_count:,})" for r in successful_results]
    tabs = st.tabs(tab_labels)
    for tab, res in zip(tabs, successful_results):
        with tab:
            _render_source_tab(res, pii_masking=pii_masking, show_hashes=show_hashes)


if __name__ == "__main__":
    main()
