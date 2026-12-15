# ForensicMind — 跨平台數位鑑識 AI 調查員 (Cross-Platform DFIR Agent)

**ForensicMind** 是一個結合 **AI Agent 工具介接（Function Calling / MCP）** 與 **數位鑑識（DFIR）** 的跨平台離線證據分析系統。透過統一事件架構（Unified Event Schema），支援解析 **macOS (`knowledgeC.db`)**、**Windows (`ActivitiesCache.db`)** 與 **Linux (`auth.log` / shell history)** 的使用者行為紀錄，並由 AI Agent 自主推理時間軸與異常軌跡、產出符合證據保全規範的鑑識報告。

## 核心特色
- **工具驅動推理**：Agent 透過 `ingest_and_verify_evidence`、`get_activity_summary`、`get_timeline_events`、`detect_suspicious_anomalies`、`export_forensic_report` 主動向暫存庫查詢，避免直接將大量日誌塞入 Context Window。
- **跨平台 Adapter 架構**：統一解析 macOS CoreData (`+ 978307200`)、Windows Timeline (`AppId` JSON / Payload) 與 Linux Syslog / Zsh / Bash History，並可運行於 macOS、Windows 與 Linux（Python 3.11+ + `uv` + Streamlit）。
- **資安與證據保全 (Chain of Custody)**：
  - 載入證據前計算 **SHA-256 / MD5** 雜湊值
  - SQLite 強制採用 **URI 唯讀模式 (`?mode=ro`)** 並阻擋存取即時受保護系統路徑
  - **PII 去識別化遮罩**（遮罩本機帳號路徑與敏感 URL Query Parameters）
  - 參數化 SQL 查詢防範 SQL Injection 與 Prompt Injection 防護
- **MCP Server 支援**：透過 `mcp_server.py`（`mcp` SDK `MCPServer`）將 5 個鑑識工具封裝為標準 MCP Server，供 Claude Desktop / Cursor / Antigravity 外部掛載。

## 快速開始
```bash
# 1. 複製環境變數範本並填入 API Key（或設定本地 Ollama）
cp .env.example .env

# 2. 使用 uv 安裝依賴
uv sync

# 3. 生成模擬測試證據檔 (macOS / Windows / Linux)
uv run python sample_data/generate_mock_db.py

# 4. 執行自動化測試
uv run pytest -v

# 5. 啟動 Streamlit 鑑識儀表板
uv run streamlit run app.py
```

> 即使尚未設定 `OPENAI_API_KEY`，儀表板仍可完整運作離線證據解析、雜湊校驗、Plotly 互動時間軸、多階段異常序列偵測，以及 Markdown / HTML 鑑識報告匯出。

## MCP Server 掛載範例 (`mcp_server.py`)
可將以下設定加入 Claude Desktop / Cursor / Antigravity 的 MCP 設定檔（請將 `/path/to/Drawing` 替換為專案實際絕對路徑）：

```json
{
  "mcpServers": {
    "forensic-mind": {
      "command": "uv",
      "args": [
        "--directory",
        "/path/to/Drawing",
        "run",
        "python",
        "mcp_server.py"
      ]
    }
  }
}
```

## 相關文件
- [SPEC.md](SPEC.md)：完整系統架構、資料模型、解析器與資安控制規格書
- [AGENTS.md](AGENTS.md)：AI Coding Agent 開發原則與資安不變量
- [PROMPTS.md](PROMPTS.md)：Phase 1 ~ Phase 3 分階段開發提示詞
