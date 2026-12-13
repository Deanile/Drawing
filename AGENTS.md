# AGENTS.md — ForensicMind 開發規範與 Agent 指引

開始任何實作前，請先完整閱讀根目錄下的 `SPEC.md`。本檔案定義所有程式碼代理（Antigravity、Claude Code、Cursor 等）必須嚴格遵守的架構與資安不變量。

## 1. 專案與技術棧
- **專案名稱**：ForensicMind（跨平台數位鑑識 AI 調查員）
- **Python 版本**：`>= 3.11`
- **套件與環境管理**：`uv`（`uv sync`, `uv run ...`, `uv run pytest`）
- **核心依賴**：`streamlit`, `openai`, `pydantic`, `pandas`, `plotly`（Phase 3 選用 `mcp` / `fastmcp`，測試使用 `pytest`）

## 2. 不可違反的資安與跨平台規範 (Hard Invariants)
1. **證據唯讀掛載**：開啟任何 SQLite 證據檔（`knowledgeC.db`, `ActivitiesCache.db`）時，**必須**使用 URI 唯讀模式（跨平台建議 `sqlite3.connect(f"{Path(path).resolve().as_uri()}?mode=ro", uri=True)`），嚴禁以讀寫模式開啟證據。
2. **禁止直接存取系統原生路徑**：嚴禁在程式中預設讀取 `/private/var/db/CoreDuet/Knowledge/knowledgeC.db` 等受 SIP 保護的即時系統路徑，僅分析使用者提供或生成的離線複本。
3. **證據保全 (Chain of Custody)**：所有證據檔案載入前必須計算 `SHA-256` 與 `MD5` 雜湊並保留於 `EvidenceMetadata` 與最終報告。
4. **跨平台路徑處理**：全部檔案系統操作一律使用 `pathlib.Path`，嚴禁硬編碼 `/` 或 `\`（需同時支援 macOS、Windows、Linux）。
5. **SQL 與命令注入防護**：`core/database.py` 僅提供參數化 SQL 查詢介面；禁止允許 LLM 生成任意 SQL 寫入或透過 `shell=True` / `eval` 執行指令。
6. **PII 隱私去識別化**：送往雲端 LLM 的事件資料必須支援透過 `core/security.py` 遮罩本機路徑中的使用者名稱（`/Users/<name>/`、`C:\Users\<name>\`、`/home/<name>/`）。
7. **macOS CoreData 時間轉換**：`knowledgeC.db` 的時間基準為 `2001-01-01 00:00:00 UTC`，轉換為 Unix Timestamp 必須加上 `978307200` 秒，最終統一輸出為 timezone-aware UTC `datetime`。

## 3. 開發順序與驗證要求
- 請依 `SPEC.md` 第 8 節的 **Phase 1 → Phase 2 → Phase 3** 順序漸進建置，勿跳過基礎測試。
- 每個模組必須包含清楚的 Type Hints 與 Docstring（特別是 `agent/tools.py`）。
- 完成每個 Phase 後，務必執行對應測試（例如 `uv run python sample_data/generate_mock_db.py` 與 `uv run pytest`）並確認全部通過後才回報完成。
