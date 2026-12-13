# ForensicMind — 跨平台數位鑑識 AI 調查員 (Cross-Platform DFIR Agent)

**ForensicMind** 是一個結合 **AI Agent 工具介接（Function Calling / MCP）** 與 **數位鑑識（DFIR）** 的跨平台離線證據分析系統。透過統一事件架構（Unified Event Schema），支援解析 **macOS (`knowledgeC.db`)**、**Windows (`ActivitiesCache.db`)** 與 **Linux (`auth.log` / shell history)** 的使用者行為紀錄，並由 AI Agent 自主推理時間軸與異常軌跡、產出符合證據保全規範的鑑識報告。

## 專案狀態
目前此儲存庫已完成**規劃與建置準備（Pre-Build Ready）**。請參閱：
- [SPEC.md](SPEC.md)：完整系統架構、資料模型、解析器與資安控制規格書
- [AGENTS.md](AGENTS.md)：AI Coding Agent 開發原則與資安不變量
- [PROMPTS.md](PROMPTS.md)：Phase 1 ~ Phase 3 分階段 Vibe Coding 開發提示詞

## 核心特色
- **工具驅動推理**：Agent 透過 `get_activity_summary`、`get_timeline_events`、`detect_suspicious_anomalies` 等工具主動向暫存庫查詢，避免直接將大量日誌塞入 Context Window。
- **跨平台 Adapter 架構**：統一解析 macOS CoreData (`+ 978307200`)、Windows Timeline 與 Linux Syslog / Shell History，並可運行於 macOS、Windows 與 Linux（Python 3.11+ + `uv` + Streamlit）。
- **資安與證據保全 (Chain of Custody)**：
  - 載入證據前計算 **SHA-256 / MD5** 雜湊值
  - SQLite 強制採用 **URI 唯讀模式 (`?mode=ro`)**
  - **PII 去識別化遮罩**（遮罩本機帳號路徑與敏感參數）
  - 參數化 SQL 查詢防範 SQL Injection

## 快速開始（建置完成後）
```bash
# 1. 複製環境變數範本並填入 API Key（或設定本地 Ollama）
cp .env.example .env

# 2. 使用 uv 安裝依賴
uv sync

# 3. 生成模擬測試證據檔
uv run python sample_data/generate_mock_db.py

# 4. 啟動 Streamlit 鑑識儀表板
uv run streamlit run app.py
```

## 開始開發
請開啟你偏好的 AI Coding Agent（Antigravity / Claude Code / Cursor），並直接貼上 [PROMPTS.md](PROMPTS.md) 中的 **Phase 1** 提示詞開始建置。
