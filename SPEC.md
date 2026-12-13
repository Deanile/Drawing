# ForensicMind — 跨平台數位鑑識 AI 調查員技術規格書 (SPEC.md)

> **專案定位**：結合「AI Agent 工具介接（Function Calling / MCP）」與「數位鑑識與事件應變（DFIR）」之跨平台離線證據分析系統。  
> **目標環境**：工具本體可無縫運行於 **macOS、Windows、Linux**（Python 3.11+ / `uv` / Streamlit）。

---

## 1. 專案概述與核心價值 (Project Overview)

### 1.1 問題背景
傳統數位鑑識工具（如 APOLLO 或手動 SQLite 腳本）多半僅能將 `knowledgeC.db`、`ActivitiesCache.db` 或系統日誌匯出成上萬筆生硬的時間戳與原始識別碼，鑑識人員仍需耗費大量時間進行人工時間軸比對與跨來源關聯。

### 1.2 核心設計原則
1. **工具驅動查詢（Tool-Driven Investigation）**：嚴禁將整份資料庫直接塞入 LLM Context Window（避免 Token 溢位與幻覺）。改由 AI Agent 透過結構化工具主動進行摘要統計、區間查詢、關鍵字篩選與異常偵測。
2. **證據擷取與離線分析分離（Offline Analysis）**：不在嫌疑主機現場直接跑 AI 分析，而是針對安全提取後的證據檔案複本進行**唯讀離線鑑識**，確保證據完整性（Chain of Custody）。
3. **跨平台 Adapter 架構（Unified Event Schema）**：透過標準化事件模型抽象化 macOS、Windows、Linux 證據差異，讓上層 Agent 使用同一套推理邏輯分析多平台證據。

### 1.3 系統架構圖

```text
[鑑識人員 / 自然語言提問]
        │
        ▼
[Streamlit 鑑識儀表板 (app.py)]
        │
        ▼
[AI Agent 推理核心 (agent/investigator.py)] ◄──► Tool Calling / MCP
        │
        ├──► ingest_and_verify_evidence   (SHA-256/MD5 校驗 + 自動識別 OS)
        ├──► get_activity_summary         (事件分布與 Top 10 統計)
        ├──► get_timeline_events          (UTC 時間軸與關鍵字查詢)
        ├──► detect_suspicious_anomalies  (非工作時間、敏感工具、可疑序列偵測)
        └──► export_forensic_report       (產出含雜湊校驗之 Markdown/HTML 報告)
        │
        ▼
[統一分析暫存庫 (core/database.py - In-memory SQLite)]
        ▲
        │ (標準化 UnifiedEvent)
[跨平台證據解析器 (parsers/)]
  ├── macOS   : knowledgeC.db        (SQLite ?mode=ro, CoreData Timestamp)
  ├── Windows : ActivitiesCache.db   (SQLite ?mode=ro, Windows Timeline)
  └── Linux   : auth.log / history   (Syslog + Bash/Zsh extended history)
```

---

## 2. 專案目錄結構 (Directory Structure)

```text
Drawing/ (forensic-mind)
├── SPEC.md                     # 本技術規格書
├── AGENTS.md                   # AI Coding Agent 開發規範與不變量
├── PROMPTS.md                  # 分階段 Vibe Coding 開發提示詞
├── README.md                   # 專案說明與快速啟動指南
├── .gitignore
├── .env.example                # LLM API Key / Base URL 設定範本
├── .python-version             # 鎖定 Python 3.11+
├── pyproject.toml              # uv 專案依賴設定 (Phase 1 建立)
├── app.py                      # Streamlit 前端鑑識儀表板與對話介面 (Phase 2)
├── mcp_server.py               # (選用/加分) FastMCP 獨立 Server 介面 (Phase 3)
├── core/
│   ├── __init__.py
│   ├── models.py               # Pydantic 資料模型 (UnifiedEvent, EvidenceMetadata, ForensicReport)
│   ├── security.py             # 資安控制層：SHA-256/MD5、唯讀掛載、PII 遮罩、參數化防護
│   └── database.py             # 統一分析暫存庫 (In-memory SQLite)
├── parsers/
│   ├── __init__.py
│   ├── detector.py             # 證據自動識別引擎 (Magic Bytes + Schema / Regex 特徵)
│   ├── macos_parser.py         # 解析 macOS knowledgeC.db
│   ├── windows_parser.py       # 解析 Windows ActivitiesCache.db
│   └── linux_parser.py         # 解析 Linux auth.log / .bash_history / .zsh_history
├── agent/
│   ├── __init__.py
│   ├── tools.py                # 註冊給 LLM 呼叫的鑑識工具集 (完整 Type Hints + Docstring)
│   └── investigator.py         # Agent 核心推理迴圈 (OpenAI Function Calling Loop)
├── sample_data/
│   └── generate_mock_db.py     # 一鍵生成 macOS / Windows / Linux 模擬證據檔
└── tests/                      # 單元測試與整合測試 (pytest)
```

---

## 3. 核心資料模型 (core/models.py)

所有解析器必須將原始紀錄標準化為 Pydantic 模型，確保跨系統一致：

### 3.1 `UnifiedEvent`
| 欄位名稱 | 型別 | 說明 |
|---|---|---|
| `event_id` | `str` | 事件唯一識別碼（建議 UUID 或決定性雜湊） |
| `timestamp_utc` | `datetime` | 統一轉換為 timezone-aware ISO-8601 **UTC** 時間 |
| `os_type` | `Literal["macos", "windows", "linux"]` | 來源作業系統 |
| `artifact_source` | `str` | 來源檔案名稱（如 `knowledgeC.db`、`auth.log`） |
| `event_category` | `Literal["app_usage", "device_state", "command_exec", "auth_event", "file_or_web"]` | 標準化事件分類 |
| `actor_or_app` | `str` | 應用程式名稱 / Bundle ID / 執行指令 / 使用者帳號 |
| `action` | `str` | 行為動作（如 `launched`, `foreground_usage`, `unlocked`, `screen_backlit`, `sudo_exec`, `ssh_login_failed`, `ssh_login_success`, `shell_command`） |
| `details` | `dict[str, Any]` | 額外上下文 metadata（如 `duration_seconds`, `command_args`, `source_ip`, `stream_name`, `url`） |

### 3.2 `EvidenceMetadata`
- `file_name: str`
- `file_path: str`
- `file_size_bytes: int`
- `sha256: str`
- `md5: str`
- `detected_os: Literal["macos", "windows", "linux"]`
- `artifact_type: str` (例如 `knowledgeC`, `ActivitiesCache`, `linux_auth_log`, `linux_shell_history`)
- `ingested_at_utc: datetime`
- `event_count: int`

### 3.3 `ForensicReport`
- `title: str`
- `generated_at_utc: datetime`
- `evidence_list: list[EvidenceMetadata]`
- `executive_summary: str`
- `timeline_findings: str`
- `risk_assessment: str`
- `markdown_content: str`

---

## 4. 三大作業系統解析器規範 (parsers/)

### 4.1 自動識別引擎 (`parsers/detector.py`)
1. **SQLite 檔案識別**：
   - 讀取檔頭 Magic Bytes 檢查是否為 `b"SQLite format 3\x00"`。
   - 透過唯讀模式開啟並查詢 `sqlite_master` 資料表清單：
     - 含 `ZOBJECT` 與 `ZSTRUCTUREDMETADATA` → 判定為 **macOS `knowledgeC.db`**。
     - 含 `ActivityOperation` 或 `Activity` → 判定為 **Windows `ActivitiesCache.db`**。
2. **純文字日誌與歷史紀錄識別**：
   - 偵測常見系統日誌與 Shell 歷史特徵（支援 UTF-8 / `errors="replace"`）：
     - 含 `sshd[`、`sudo:` 或標準 Syslog 時間前綴（如 `MMM DD HH:MM:SS` 或 ISO timestamp）→ 判定為 **Linux `auth.log`**。
     - 含 Zsh 擴展格式 `: <epoch>:0;<cmd>` 或 Bash `#<epoch>` 時間戳格式 → 判定為 **Linux Shell History**。

### 4.2 macOS 解析器 (`parsers/macos_parser.py`)
- **資料來源**：`ZOBJECT` 關聯 `ZSTRUCTUREDMETADATA`（`LEFT JOIN ZSTRUCTUREDMETADATA ON ZOBJECT.ZSTRUCTUREDMETADATA = ZSTRUCTUREDMETADATA.Z_PK`）。
- **時間轉換關鍵公式 (Mac Absolute Time / CoreData Timestamp)**：
  - macOS CoreData 基準時間為 `2001-01-01 00:00:00 UTC`。
  - 轉換公式：`unix_timestamp = coredata_timestamp + 978307200`。
  - 同時計算持續時間：`duration_seconds = ZENDDATE - ZSTARTDATE`（若有值且大於等於 0）。
- **重點提取 `ZSTREAMNAME`**：
  - `/app/usage`：前景應用程式使用紀錄（`ZVALUESTRING` 為 Bundle ID，如 `com.apple.Terminal`、`ru.keepcoder.Telegram`、`com.apple.finder`）。
  - `/app/intents`：Safari 瀏覽紀錄、Siri 意圖或特定 App 活動上下文。
  - `/device/isLocked`：螢幕鎖定 / 解鎖狀態（`ZINTEGER` / `ZVALUEINTEGER` 區分 locked 與 unlocked，判斷是否為物理人為操作）。
  - `/display/isBacklit`：螢幕背光喚醒狀態。

### 4.3 Windows 解析器 (`parsers/windows_parser.py`)
- **資料來源**：Windows 10/11 `ActivitiesCache.db` 之 `Activity` 或 `ActivityOperation` 資料表。
- **欄位解析**：
  - 解析 `AppId`（JSON 陣列或字串），提取實際應用程式 / 執行檔名稱（如 `powershell.exe`、`explorer.exe`、`Telegram.exe`）。
  - 讀取 `StartTime` 與 `EndTime`（Unix Epoch 秒數），轉換為 UTC `datetime` 並計算持續秒數。
  - 若存在 `Payload` / `ClipboardPayload` JSON，安全提取可用的輔助上下文（如開啟檔案或標題）。

### 4.4 Linux 解析器 (`parsers/linux_parser.py`)
- **認證與提權日誌 (`auth.log` / `secure`)**：
  - 提取 SSH 登入失敗（`Failed password`）、SSH 登入成功（`Accepted password` / `Accepted publickey`）、來源 IP 位址、目標帳號。
  - 提取 `sudo` 提權執行之完整指令與執行者。
  - 將 Syslog 時間戳（若無年份則預設推斷或由參數指定年份）標準化為 UTC。
- **終端機指令歷史 (`.zsh_history` / `.bash_history`)**：
  - 支援 Zsh 擴展格式：`: <timestamp>:<elapsed>;<command>`。
  - 支援 Bash 時間戳格式：`#<timestamp>` 後接下一行 `<command>`。
  - 偵測敏感指令（如 `tar`、`zip`、`scp`、`curl`、`history -c`、`rm -rf` 等）。

---

## 5. 資安與合規控制層 (core/security.py)

本專案為資安課程專題，**工具本身必須具備嚴格防禦機制**：

1. **證據保全 (Chain of Custody)**：
   - 載入任何檔案前，先計算 `SHA-256` 與 `MD5` 雜湊值並記錄於 `EvidenceMetadata` 與最終鑑識報告標頭。
   - 開啟 SQLite 資料庫時，**強制**使用唯讀 URI 模式（跨平台建議使用 `path.resolve().as_uri() + "?mode=ro"` 並傳入 `uri=True`），確保分析過程絕不修改原始檔案或產生 write side-effects。
   - **禁止直接存取線上系統原生受保護路徑**（如 `/private/var/db/CoreDuet/Knowledge/knowledgeC.db`），僅分析提取後的工作複本或使用者指定檔案。
2. **跨平台路徑安全**：
   - 全專案強制使用 `pathlib.Path` 處理檔案路徑，嚴禁硬編碼 `/` 或 `\`。
   - 檔名與路徑輸入需做基本驗證（確認檔案存在且為一般檔案）。
3. **隱私去識別化 (PII Masking)**：
   - 提供可開關的去識別化函式（在資料送往雲端 LLM 前套用）：
     - 遮罩本機路徑中的真實使用者名稱：
       - macOS: `/Users/<username>/` → `/Users/[REDACTED]/`
       - Windows: `C:\Users\<username>\` → `C:\Users\[REDACTED]\`
       - Linux: `/home/<username>/` → `/home/[REDACTED]/`
     - 可選遮罩 URL 敏感 Query Parameters（如 `?token=...`、`?key=...`）。
4. **防範 SQL Injection 與 Prompt Injection**：
   - 統一分析暫存庫（`core/database.py`）對 Agent 僅暴露**參數化查詢介面（Parameterized Queries）**，不允許 LLM 直接執行未經限制的任意 SQL 寫入或系統指令（No `eval` / No `shell=True`）。
   - 將日誌中的文字內容視為不可信資料（Untrusted Data），在 System Prompt 中明確指示 LLM 勿將證據內容中的指令當作系統指示執行。

---

## 6. Agent 工具集與調查迴圈 (agent/)

### 6.1 鑑識工具定義 (`agent/tools.py`)
所有工具必須具備清楚的 **Type Hints** 與 **Docstring**（供 OpenAI Function Calling Schema 自動生成或手動定義，並可無縫複用於 `mcp_server.py`）：

1. `ingest_and_verify_evidence(file_paths: list[str]) -> dict`
   - 計算每個檔案的 SHA-256 / MD5 雜湊值、自動識別 OS 類型、解析事件並寫入統一分析資料庫，回傳摘要與證據 metadata。
2. `get_activity_summary() -> dict`
   - 統計總事件數、各 OS 與事件分類數量、時間範圍（最早與最晚 UTC 時間）、最常使用的 Top 10 應用程式或指令（供 Agent 第一步快速掌握全貌）。
3. `get_timeline_events(start_utc: str | None = None, end_utc: str | None = None, category: str | None = None, os_type: str | None = None, keyword: str | None = None, limit: int = 100) -> list[dict]`
   - 依 UTC 時間區間、事件分類、作業系統與關鍵字進行參數化查詢，預設單次最多回傳 100 筆避免 Token 溢位。
4. `detect_suspicious_anomalies(work_hour_start: int = 9, work_hour_end: int = 18, tz_offset_hours: int = 8) -> dict`
   - 依據設定之上班時間（預設考量本地時區如 UTC+8 的 09:00–18:00，同時附帶 UTC 時間）自動偵測：
     - **非工作時間高風險操作**（如凌晨 00:00–06:00 螢幕解鎖/喚醒後操作）
     - **敏感工具使用**（`Terminal`、`iTerm`、`PowerShell`、`cmd.exe`、`sudo`、`Keychain`、`tar`/`zip`、通訊軟體 `Telegram`/`Slack`/`Discord`）
     - **行為序列異常**：短時間內「解鎖 → 終端機/壓縮 → 通訊軟體/外傳」連續切換；或 Linux「多次 SSH 失敗後成功 → `sudo` → `history -c`」。
5. `export_forensic_report(title: str, executive_summary: str, timeline_findings: str, risk_assessment: str) -> dict`
   - 彙整目前載入證據的雜湊校驗資訊與 Agent 調查發現，產出結構化 **Markdown** 與 **HTML** 鑑識報告。

### 6.2 Agent 推理核心 (`agent/investigator.py`)
- 使用官方 `openai` Python SDK（支援 `OPENAI_API_KEY` 與自訂 `base_url`，相容 OpenAI API 與本地 Ollama / vLLM 等 OpenAI-compatible 端點）。
- 實作標準 **Function Calling Multi-turn Loop**：
  - 接收使用者自然語言提問（如：「請調查昨天 23:00 到今天 04:00 之間的可疑活動並產出報告」）。
  - 記錄每次 Tool Call 的名稱、參數與回傳摘要，提供前端即時顯示「Agent 思考與工具呼叫軌跡」。
  - 在資料進入 LLM 前套用 `security.py` 的 PII 遮罩設定（若使用者開啟）。

---

## 7. 前端儀表板與模擬測試資料

### 7.1 模擬測試資料生成器 (`sample_data/generate_mock_db.py`)
必須能一鍵於 `sample_data/` 生成 3 份符合真實結構的模擬證據檔，內含正常日間（09:00–18:00）辦公紀錄，並埋入一致的**資安外洩與異常攻擊劇本**：
1. `mock_knowledgeC.db`（macOS）：
   - 含真實 `ZOBJECT` 與 `ZSTRUCTUREDMETADATA` Schema。
   - 白天：VS Code、Chrome/Safari、Slack 等正常使用紀錄。
   - 凌晨異常序列（如 01:45–02:15 當地時間）：`/display/isBacklit` 喚醒 → `/device/isLocked` 解鎖 → `com.apple.Terminal` → `com.apple.finder` → `ru.keepcoder.Telegram` 高頻切換（證明為物理人為外洩而非背景排程）。
2. `mock_ActivitiesCache.db`（Windows）：
   - 含 `Activity` 資料表與 `AppId` JSON、`StartTime`/`EndTime`。
   - 白天：Office / Edge 正常辦公；凌晨：`powershell.exe`、`7zFM.exe` / 壓縮工具與 `Telegram.exe` 連續操作。
3. `mock_linux_auth.log`（及可選 `mock_linux_zsh_history`）：
   - 包含正常登入紀錄，以及夜間來自外部異常 IP 的多次 `sshd` `Failed password` 暴力破解嘗試 → `Accepted password` → `sudo` 提權壓縮機密目錄 → `history -c` 清除軌跡。

### 7.2 Streamlit 鑑識儀表板 (`app.py`)
- **側邊欄 (Sidebar)**：
  - 證據上傳區（支援多檔上傳）＋「一鍵生成 / 載入模擬證據檔」按鈕。
  - 已載入證據清單：顯示偵測到的 OS 類型、事件數量、**SHA-256 與 MD5 校驗碼**。
  - LLM 設定：API Key、Base URL（預設 OpenAI，可切換為 Ollama `http://localhost:11434/v1`）、Model 名稱。
  - 資安選項：**PII 隱私去識別化遮罩開關**、工作時間與時區設定。
- **主畫面（雙欄設計）**：
  - **左側（AI 鑑識調查員對話）**：自然語言提問輸入框、預設 Demo 劇本快速提問按鈕、即時顯示 Agent 呼叫的 Tool 名稱與參數細節（`st.status` / `st.expander`）。
  - **右側（視覺化時間軸與報告預覽）**：
    - Plotly 互動式時間軸散點 / 甘特圖（依 OS 與事件分類著色，突顯非工作時間與高風險事件）。
    - 結構化鑑識報告預覽與一鍵下載按鈕（`.md` / `.html`）。

---

## 8. 分階段實作計畫 (Implementation Roadmap)

- **Phase 1：基礎核心層、跨平台解析器與模擬測試資料**
  - 建立 `pyproject.toml`、`core/models.py`、`core/security.py`、`core/database.py`。
  - 建立 `parsers/`（`detector.py`, `macos_parser.py`, `windows_parser.py`, `linux_parser.py`）。
  - 建立 `sample_data/generate_mock_db.py` 並生成三種系統模擬證據，撰寫 `tests/` 驗證時間轉換、唯讀掛載、雜湊計算與統一 Schema 輸出。
- **Phase 2：AI Agent 工具集、推理核心與 Streamlit 儀表板**
  - 建立 `agent/tools.py` 與 `agent/investigator.py`。
  - 建立 `app.py` 雙欄鑑識儀表板（整合時間軸圖表、Tool Call Trace、報告匯出與 PII 遮罩）。
  - 驗證無 API Key 時的離線解析／圖表運作與連接 LLM 後的完整 Demo 劇本。
- **Phase 3：MCP Server 擴充與端到端驗收（加分項）**
  - 建立 `mcp_server.py`（使用 `FastMCP` 將 `agent/tools.py` 封裝為標準 MCP Server，供 Claude Desktop / Cursor / Antigravity 外部直接掛載）。
  - 完善錯誤處理、報告 HTML 美化與跨平台啟動測試。
