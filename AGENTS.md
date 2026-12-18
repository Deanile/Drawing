# AGENTS.md — ForensicMind 開發規範與 Agent 指引

開始任何實作前，請先完整閱讀根目錄下的 `SPEC.md`。本檔案定義所有程式碼代理（Antigravity、Claude Code、Cursor 等）必須嚴格遵守的架構與資安不變量。

## 1. 專案與技術棧
- **專案名稱**：ForensicMind（本機 OS 原生資料檢視器）
- **專案定位**：依作業系統與資料來源分類，明確且完整地呈現本機 OS 原生檔案/紀錄中可讀取的資訊；不強制將不同來源轉成單一統一時間軸或單一事件格式。
- **Python 版本**：`>= 3.11`
- **套件與環境管理**：`uv`（`uv sync`, `uv run ...`, `uv run pytest`）
- **核心依賴**：`streamlit`, `pydantic`, `pandas`（可選 `plotly`、`openai`、`mcp`/`fastmcp`；測試使用 `pytest`）

## 2. 不可違反的規範 (Hard Invariants)
1. **SQLite 強制唯讀**：開啟任何 SQLite 證據/系統檔（如 `knowledgeC.db`、`ActivitiesCache.db`、`QuarantineEventsV2`、`TCC.db`、`History.db`、`srudb.dat` 等）時，**必須**使用 URI 唯讀模式（跨平台建議 `sqlite3.connect(f"{Path(path).resolve().as_uri()}?mode=ro", uri=True)`），嚴禁以讀寫模式開啟。
2. **允許本機唯讀掃描 OS 原生路徑**：可掃描本機 OS 原生路徑與使用者指定檔案，但僅限唯讀存取。掃描/讀取前應明確提示權限需求：
   - macOS：終端機或應用程式通常需授權 **Full Disk Access** 才能讀取 `~/Library/*`、`/private/var/db/*` 等路徑。
   - Windows：部分系統檔案（如 `C:\Windows\System32\sru\SRUDB.dat`、`C:\Windows\System32\winevt\Logs\*.evtx`、`C:\$Recycle.Bin\*`）可能需要**系統管理員權限**。
3. **鎖檔處理（唯讀副本）**：若遇到系統鎖定檔案（例如 `knowledgeC.db`、`srudb.dat`、`NTUSER.DAT`、正在寫入的日誌/資料庫），允許先將檔案複製到 `tempfile` 暫存目錄，再以唯讀模式讀取副本；不得直接修改原始檔案。
4. **跨平台路徑處理**：全部檔案系統操作一律使用 `pathlib.Path`，嚴禁硬編碼 `/` 或 `\`（需同時支援 macOS、Windows、Linux）。
5. **SQL 與命令注入防護**：
   - 資料庫查詢僅使用參數化 SQL；禁止拼接不可信輸入成 SQL。
   - 禁止 `eval` / `exec` 處理資料內容。
   - 呼叫外部命令（如 `mdls`、`log show`）時必須使用參數 list（不得 `shell=True`），固定命令範圍，並對使用者輸入做嚴格驗證/白名單限制。
6. **PII / 隱私顯示預設**：預設**關閉** PII 去識別化，完整顯示原始檔名、路徑、URL、使用者名稱等欄位。可保留可選遮罩開關（由使用者手動啟用），但不得作為預設行為。
7. **檔案完整性資訊（選用）**：`SHA-256` / `MD5` 雜湊計算為**選用**功能（例如匯出報告或使用者手動要求時），不作為載入前的強制阻擋流程。
8. **macOS CoreData 時間轉換**：`knowledgeC.db` 的時間基準為 `2001-01-01 00:00:00 UTC`；轉換為 Unix Timestamp 必須加上 `978307200` 秒，最終輸出為 timezone-aware UTC `datetime`（顯示層可額外提供本地時區顯示，但不得覆蓋原始欄位語意）。
9. **來源獨立呈現**：不強制將不同來源資料轉成單一 `UnifiedEvent` 或丟進同一張圖表。每個資料來源應保留其原生欄位，並以最適合的結構化格式輸出（`list[dict]` / `pandas.DataFrame`），由前端分頁獨立顯示。

## 3. 開發順序與驗證要求
- 請依 `SPEC.md` 第 8 節的 **Phase 1 → Phase 2 → Phase 3** 順序漸進建置，勿跳過基礎測試。
- 每個模組必須包含清楚的 Type Hints 與 Docstring（特別是資料來源讀取器與對外工具函式）。
- 完成每個 Phase 後，務必執行對應測試（例如 `uv run python sample_data/generate_mock_db.py` 與 `uv run pytest`）並確認全部通過後才回報完成。
