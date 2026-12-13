# PROMPTS.md — Vibe Coding 分階段開發提示詞

將以下提示詞依序貼入 AI Coding Agent（Antigravity / Claude Code / Cursor），即可按階段自動建置 ForensicMind。

---

## Phase 1：基礎核心層、跨平台解析器與模擬測試資料

```text
請閱讀根目錄下的 `SPEC.md` 與 `AGENTS.md`，我們要從零開始建構「ForensicMind — 跨平台數位鑑識 AI 調查員」。

請嚴格遵守 `AGENTS.md` 中的資安與跨平台原則：
1. 跨平台相容性：所有檔案路徑處理必須使用 `pathlib.Path`，SQLite 證據連線必須使用 URI 唯讀模式 (`?mode=ro`)，確保程式碼在 macOS、Windows 與 Linux 皆可無縫運行。
2. 模組化開發：依照 `SPEC.md` 的目錄結構逐步建立檔案。

現在先完成【Phase 1】：
1. 建立 `pyproject.toml`（包含 `streamlit`, `openai`, `pydantic`, `pandas`, `plotly`，以及 dev 依賴 `pytest`），並執行 `uv sync` 初始化虛擬環境。
2. 建立 `core/models.py`、`core/security.py` 與 `core/database.py`（使用 in-memory SQLite 存放標準化 `UnifiedEvent`，提供參數化查詢）。
3. 建立 `parsers/` 下的所有解析器（`detector.py`, `macos_parser.py`, `windows_parser.py`, `linux_parser.py`），務必正確實作 macOS CoreData 時間戳 (`+ 978307200`) 轉換、Windows `ActivitiesCache.db` `AppId` JSON 解析，以及 Linux `auth.log` / `.zsh_history` / `.bash_history` 解析。
4. 建立 `sample_data/generate_mock_db.py`，執行它生成三種作業系統的模擬測試檔，並撰寫 `tests/` 單元測試（驗證雜湊校驗、唯讀掛載、PII 遮罩、時間轉換與三平台統一輸出格式）。

完成 Phase 1 並執行 `uv run pytest` 全部通過後，向我回報進度，我們再進入 Phase 2。
```

---

## Phase 2：AI Agent 工具集、推理核心與 Streamlit 儀表板

```text
請閱讀 `SPEC.md`、`AGENTS.md` 與現有的 Phase 1 程式碼，現在開始實作【Phase 2】：

1. 建立 `agent/tools.py`：實作 `SPEC.md` 第 6.1 節定義的 5 個鑑識工具（`ingest_and_verify_evidence`, `get_activity_summary`, `get_timeline_events`, `detect_suspicious_anomalies`, `export_forensic_report`），具備完整 Type Hints、Docstring 與 OpenAI Function Calling Tool Schema。
2. 建立 `agent/investigator.py`：使用官方 `openai` Python SDK（讀取環境變數或傳入的 `api_key`、`base_url`、`model`，支援 OpenAI 與本地 Ollama），實作支援多輪 Tool Calling 的調查迴圈，並在回傳/送出給 LLM 前整合 PII 遮罩選項與工具呼叫軌跡記錄。
3. 建立 `app.py`（Streamlit 雙欄鑑識儀表板）：
   - 側邊欄：上傳證據檔＋「一鍵生成並載入模擬證據檔」、顯示 SHA-256/MD5 與 OS 類型、LLM 設定（API Key / Base URL / Model）、PII 遮罩開關。
   - 主畫面左側：自然語言調查對話框、Demo 劇本快捷按鈕、即時顯示 Agent 呼叫的 Tool 與參數軌跡。
   - 主畫面右側：Plotly 互動式時間軸圖表與 Markdown/HTML 鑑識報告預覽及一鍵下載。
4. 補充 Agent 工具與推理迴圈的單元測試（Mock OpenAI 回應）並通過 `uv run pytest`，同時確認 `uv run streamlit run app.py` 可正常啟動。
```

---

## Phase 3：MCP Server 擴充與端到端驗收（加分項）

```text
請閱讀 `SPEC.md` 與現有專案程式碼，現在開始實作【Phase 3】：

1. 在 `pyproject.toml` 加入 `mcp` 套件並實作 `mcp_server.py`（使用 FastMCP 封裝 `agent/tools.py` 中的鑑識工具，提供獨立 MCP Server 介面供 Cursor / Claude Desktop / Antigravity 掛載）。
2. 美化 `export_forensic_report` 產出的 HTML 報告排版（包含證據雜湊表、關鍵時間軸摘要與風險評級徽章）。
3. 執行完整的端到端測試與 Demo 劇本驗證，並更新 `README.md` 補充 MCP 掛載範例與使用教學。
```
