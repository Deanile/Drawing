"""ForensicMind — Local OS Native Artifact Viewer (Streamlit)."""

from __future__ import annotations

import platform
import tempfile
from datetime import date, datetime, time, timezone
from pathlib import Path
from typing import Any

import pandas as pd
import streamlit as st

from core.filtering import (
    FILTER_KIND_LABELS,
    FILTER_OPERATORS,
    ColumnProfile,
    FilterRule,
    filter_dataframe,
    infer_column_profiles,
    parse_number,
    parse_utc_datetime,
)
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


def _get_source_filter_frame(
    result: ReadResult,
    pii_masking: bool,
) -> tuple[pd.DataFrame, dict[str, ColumnProfile]]:
    """Build a per-session frame/profile from exactly the values visible to the user."""
    cache_key = f"_filter_frame_{result.source_id}"
    signature = (
        result.parsed_at_utc,
        result.row_count,
        tuple(result.columns),
        pii_masking,
    )
    cached = st.session_state.get(cache_key)
    if cached is not None and cached["signature"] == signature:
        return cached["frame"], cached["profiles"]
    if cached is not None:
        st.session_state[f"filter_page_{result.source_id}"] = 1

    visible_rows = apply_pii_mask(result.rows, enabled=pii_masking)
    frame = pd.DataFrame(visible_rows)
    if result.columns:
        ordered = [column for column in result.columns if column in frame.columns]
        remaining = [column for column in frame.columns if column not in ordered]
        frame = frame[ordered + remaining]

    profiles = infer_column_profiles(visible_rows, list(frame.columns))
    st.session_state[cache_key] = {
        "signature": signature,
        "frame": frame,
        "profiles": profiles,
    }
    return frame, profiles


def _reset_source_filter_state(source_id: str, columns: list[str]) -> None:
    """Reset the quick and advanced filters for one source without clearing its data."""
    state_keys = (
        f"search_{source_id}",
        f"advanced_fields_{source_id}",
        f"advanced_rules_{source_id}",
        f"advanced_match_{source_id}",
        f"advanced_match_widget_{source_id}",
        f"filter_page_{source_id}",
        f"filter_page_size_{source_id}",
        f"last_keyword_{source_id}",
        f"_filter_frame_{source_id}",
    )
    for key in state_keys:
        if key in st.session_state:
            del st.session_state[key]

    for column in columns:
        for suffix in (
            "kind",
            "operator",
            "value",
            "value2",
            "choices",
            "date",
            "time",
            "date2",
            "time2",
        ):
            key = f"advanced_{source_id}_{column}_{suffix}"
            if key in st.session_state:
                del st.session_state[key]


def _build_filter_rule(draft: dict[str, Any]) -> tuple[FilterRule | None, str | None]:
    """Validate one submitted filter condition without exposing rejected values."""
    column = draft["column"]
    kind = draft["kind"]
    operator = draft["operator"]
    value = draft["value"]
    value2 = draft["value2"]

    if operator in {
        "is_missing",
        "is_not_missing",
        "is_blank",
        "is_not_blank",
        "is_true",
        "is_false",
    }:
        return FilterRule(column, kind, operator), None

    if kind == "number":
        parsed_value = parse_number(value)
        if parsed_value is None:
            return None, f"「{column}」需要有效的數值。"
        if operator == "between":
            parsed_value2 = parse_number(value2)
            if parsed_value2 is None:
                return None, f"「{column}」需要有效的數值上限。"
            if parsed_value > parsed_value2:
                return None, f"「{column}」的下限不可大於上限。"
            return FilterRule(column, kind, operator, parsed_value, parsed_value2), None
        return FilterRule(column, kind, operator, parsed_value), None

    if kind == "datetime":
        parsed_value = parse_utc_datetime(value)
        if parsed_value is None:
            return None, f"「{column}」需要有效的 UTC 日期與時間。"
        if operator == "between":
            parsed_value2 = parse_utc_datetime(value2)
            if parsed_value2 is None:
                return None, f"「{column}」需要有效的 UTC 日期時間結束值。"
            if parsed_value > parsed_value2:
                return None, f"「{column}」的起始時間不可晚於結束時間。"
            return FilterRule(column, kind, operator, parsed_value, parsed_value2), None
        return FilterRule(column, kind, operator, parsed_value), None

    if kind == "choice":
        if not value:
            return None, f"「{column}」至少要選擇一個選項。"
        return FilterRule(column, kind, operator, value), None

    if not isinstance(value, str) or not value.strip():
        return None, f"「{column}」需要輸入篩選值；若要找空白值，請使用空白運算子。"
    return FilterRule(column, kind, operator, value), None


def _combine_utc_input(date_value: Any, time_value: Any) -> datetime | None:
    """Combine Streamlit date/time controls as an explicit UTC datetime."""
    if isinstance(date_value, datetime):
        date_value = date_value.date()
    if not isinstance(date_value, date) or not isinstance(time_value, time):
        return None
    return datetime.combine(date_value, time_value.replace(tzinfo=None), tzinfo=timezone.utc)


def _render_advanced_filters(
    result: ReadResult,
    frame: pd.DataFrame,
    profiles: dict[str, ColumnProfile],
) -> None:
    """Render and apply per-source advanced filter controls."""
    source_id = result.source_id
    columns = list(frame.columns)
    fields_key = f"advanced_fields_{source_id}"
    rules_key = f"advanced_rules_{source_id}"
    applied_match_key = f"advanced_match_{source_id}"
    match_widget_key = f"advanced_match_widget_{source_id}"
    page_key = f"filter_page_{source_id}"

    if fields_key not in st.session_state:
        st.session_state[fields_key] = []
    if rules_key not in st.session_state:
        st.session_state[rules_key] = []
    if applied_match_key not in st.session_state:
        st.session_state[applied_match_key] = "all"
    if match_widget_key not in st.session_state:
        st.session_state[match_widget_key] = st.session_state[applied_match_key]

    current_fields = st.session_state[fields_key]
    valid_fields = [column for column in current_fields if column in columns]
    if valid_fields != current_fields:
        st.session_state[fields_key] = valid_fields

    with st.expander("進階篩選", expanded=False):
        if st.button("重設此來源篩選", key=f"reset_filters_{source_id}"):
            _reset_source_filter_state(source_id, columns)
            st.rerun()

        selected_fields = st.multiselect(
            "選擇篩選欄位（每個欄位一項條件；取消選取即可移除）",
            options=columns,
            key=fields_key,
            help="欄位和型別只依目前這個來源的資料建立，不會合併其他來源。",
        )
        selected_set = set(selected_fields)
        previous_rules: list[FilterRule] = st.session_state[rules_key]
        retained_rules = [rule for rule in previous_rules if rule.column in selected_set]
        if len(retained_rules) != len(previous_rules):
            st.session_state[rules_key] = retained_rules
            st.session_state[page_key] = 1

        if not selected_fields:
            st.caption("選取欄位後即可新增進階條件。")
            return

        drafts: list[dict[str, Any]] = []
        utc_now = datetime.now(timezone.utc)
        default_time = utc_now.time().replace(second=0, microsecond=0, tzinfo=None)
        with st.form(key=f"advanced_filter_form_{source_id}"):
            match_mode = st.radio(
                "進階條件符合方式",
                options=("all", "any"),
                format_func=lambda value: "全部條件（AND）" if value == "all" else "任一條件（OR）",
                horizontal=True,
                key=match_widget_key,
            )

            for column in selected_fields:
                profile = profiles.get(column, ColumnProfile("text"))
                widget_prefix = f"advanced_{source_id}_{column}"
                kind_key = f"{widget_prefix}_kind"
                kind_options = ("auto", "text", "number", "datetime", "boolean")
                if st.session_state.get(kind_key) not in kind_options:
                    st.session_state[kind_key] = "auto"

                st.caption(
                    f"欄位：{column} ｜ 自動型別：{FILTER_KIND_LABELS[profile.kind]}"
                )
                kind = st.selectbox(
                    "型別",
                    options=kind_options,
                    format_func=FILTER_KIND_LABELS.__getitem__,
                    key=kind_key,
                )
                effective_kind = profile.kind if kind == "auto" else kind
                operators = FILTER_OPERATORS[effective_kind]
                operator_options = [operator for operator, _ in operators]
                operator_labels = dict(operators)
                operator_key = f"{widget_prefix}_operator"
                if st.session_state.get(operator_key) not in operator_options:
                    st.session_state[operator_key] = operator_options[0]
                operator = st.selectbox(
                    "運算子",
                    options=operator_options,
                    format_func=operator_labels.__getitem__,
                    key=operator_key,
                )

                value: Any = None
                value2: Any = None
                value_key = f"{widget_prefix}_value"
                value2_key = f"{widget_prefix}_value2"
                choices_key = f"{widget_prefix}_choices"
                value_less_ops = {
                    "is_missing",
                    "is_not_missing",
                    "is_blank",
                    "is_not_blank",
                    "is_true",
                    "is_false",
                }

                if operator not in value_less_ops:
                    if effective_kind == "datetime":
                        if operator == "between":
                            start_date_col, start_time_col = st.columns([2, 1])
                            with start_date_col:
                                start_date = st.date_input(
                                    "開始日期（UTC）",
                                    value=utc_now.date(),
                                    key=f"{widget_prefix}_date",
                                )
                            with start_time_col:
                                start_time = st.time_input(
                                    "開始時間（UTC）",
                                    value=default_time,
                                    step=60,
                                    key=f"{widget_prefix}_time",
                                )
                            end_date_col, end_time_col = st.columns([2, 1])
                            with end_date_col:
                                end_date = st.date_input(
                                    "結束日期（UTC）",
                                    value=utc_now.date(),
                                    key=f"{widget_prefix}_date2",
                                )
                            with end_time_col:
                                end_time = st.time_input(
                                    "結束時間（UTC）",
                                    value=default_time,
                                    step=60,
                                    key=f"{widget_prefix}_time2",
                                )
                            value = _combine_utc_input(start_date, start_time)
                            value2 = _combine_utc_input(end_date, end_time)
                        else:
                            date_col, time_col = st.columns([2, 1])
                            with date_col:
                                selected_date = st.date_input(
                                    "日期（UTC）",
                                    value=utc_now.date(),
                                    key=f"{widget_prefix}_date",
                                )
                            with time_col:
                                selected_time = st.time_input(
                                    "時間（UTC）",
                                    value=default_time,
                                    step=60,
                                    key=f"{widget_prefix}_time",
                                )
                            value = _combine_utc_input(selected_date, selected_time)
                    elif effective_kind == "choice":
                        value = st.multiselect(
                            "選項",
                            options=list(profile.choices),
                            key=choices_key,
                        )
                    elif operator == "between":
                        low_col, high_col = st.columns(2)
                        with low_col:
                            value = st.text_input("下限", key=value_key)
                        with high_col:
                            value2 = st.text_input("上限", key=value2_key)
                    else:
                        value = st.text_input(
                            "值",
                            placeholder="輸入文字或數值",
                            key=value_key,
                        )
                else:
                    st.caption("此條件不需要輸入值。")

                drafts.append(
                    {
                        "column": column,
                        "kind": effective_kind,
                        "operator": operator,
                        "value": value,
                        "value2": value2,
                    }
                )

            submitted = st.form_submit_button("套用進階條件", type="primary")

        if submitted:
            new_rules: list[FilterRule] = []
            errors: list[str] = []
            for draft in drafts:
                rule, error = _build_filter_rule(draft)
                if error:
                    errors.append(error)
                elif rule is not None:
                    new_rules.append(rule)
            if errors:
                st.error("；".join(errors))
            else:
                st.session_state[rules_key] = new_rules
                st.session_state[applied_match_key] = match_mode
                st.session_state[page_key] = 1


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
                for key in list(st.session_state.keys()):
                    if key.startswith(
                        (
                            "search_",
                            "last_keyword_",
                            "advanced_",
                            "filter_page_",
                            "_filter_frame_",
                        )
                    ):
                        del st.session_state[key]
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

    df, profiles = _get_source_filter_frame(result, pii_masking=pii_masking)
    _render_advanced_filters(result, df, profiles)

    keyword = st.text_input(
        "快速搜尋（比對此來源所有可見欄位）",
        key=f"search_{result.source_id}",
        placeholder="輸入檔名、網址、App 名稱或時間...",
    ).strip()
    st.caption(
        "快速搜尋會與進階條件採 AND；啟用 PII 遮罩時，只比對遮罩後可見的值。"
    )
    last_keyword_key = f"last_keyword_{result.source_id}"
    if last_keyword_key not in st.session_state:
        st.session_state[last_keyword_key] = keyword
    elif st.session_state[last_keyword_key] != keyword:
        st.session_state[f"filter_page_{result.source_id}"] = 1
        st.session_state[last_keyword_key] = keyword

    filtered_df = filter_dataframe(
        df,
        keyword=keyword,
        rules=st.session_state.get(f"advanced_rules_{result.source_id}", []),
        match_mode=st.session_state.get(f"advanced_match_{result.source_id}", "all"),
    )

    page_size_key = f"filter_page_size_{result.source_id}"
    if page_size_key not in st.session_state:
        st.session_state[page_size_key] = 100
    page_size_col, page_col = st.columns([1, 1])
    with page_size_col:
        page_size = int(
            st.selectbox(
                "每頁筆數",
                options=[25, 50, 100, 250, 500],
                key=page_size_key,
            )
        )

    page_count = max(1, (len(filtered_df) + page_size - 1) // page_size)
    page_key = f"filter_page_{result.source_id}"
    current_page = int(st.session_state.get(page_key, 1))
    if current_page < 1 or current_page > page_count:
        st.session_state[page_key] = min(max(1, current_page), page_count)
    with page_col:
        page = int(
            st.number_input(
                "頁碼",
                min_value=1,
                max_value=page_count,
                step=1,
                key=page_key,
            )
        )

    start_index = (page - 1) * page_size
    display_df = filtered_df.iloc[start_index : start_index + page_size]
    st.dataframe(display_df, width="stretch", height=460, hide_index=True)

    c_info, c_dl = st.columns([3, 1])
    with c_info:
        if len(filtered_df):
            visible_start = start_index + 1
            visible_end = min(start_index + len(display_df), len(filtered_df))
            visible_range = f"{visible_start:,}–{visible_end:,}"
        else:
            visible_range = "0"
        rule_count = len(st.session_state.get(f"advanced_rules_{result.source_id}", []))
        st.caption(
            f"已載入 `{len(df):,}` 筆；符合 `{len(filtered_df):,}` 筆；"
            f"目前顯示 `{visible_range}`（進階條件 `{rule_count}` 項）"
        )
    with c_dl:
        csv_bytes = filtered_df.to_csv(index=False).encode("utf-8-sig")
        st.download_button(
            "⬇️ 匯出全部符合資料",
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
