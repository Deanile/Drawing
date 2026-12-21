# ForensicMind — 本機 OS 原生資料檢視器技術規格書 (SPEC.md)

> **專案定位**：本機 OS 原生資料檢視器（Local OS Native Artifact Viewer）。  
> **目標**：依作業系統與資料來源分類，明確且完整地呈現本機原生檔案/紀錄中可讀取的資訊。  
> **非目標**：不強制將不同來源資料轉成單一統一時間軸、不強制合併為單一事件 schema、不追求跨來源強關聯視覺化。  
> **目標環境**：Python 3.11+ / `uv` / Streamlit，可在 macOS、Windows、Linux 開發與執行（各 OS 僅能讀取該 OS 可用的原生來源）。

---

## 1. 專案概述與核心價值 (Project Overview)

### 1.1 問題背景
macOS / Windows 內建許多原生紀錄（App 使用、下載來源、最近開啟檔案、回收筒、Prefetch、SRUM、Event Logs、Registry 等），格式分散（SQLite、plist、lnk、EVTX、DAT、log、tracev3）。使用者常需要逐一手動開啟不同工具才能檢視，且不易快速確認「這個來源原始到底記了什麼欄位」。

### 1.2 核心設計原則
1. **來源獨立、原生優先（Source-first）**：每個資料來源各自解析、各自顯示，保留原生欄位與原始語意，不強制轉成單一 `UnifiedEvent`。
2. **唯讀安全（Read-only by Default）**：所有來源檔案以唯讀方式存取；SQLite 必須使用 `?mode=ro`。遇到系統鎖檔時，先複製到 `tempfile` 暫存目錄再讀取副本，絕不修改原始檔案。
3. **本機掃描可用（Local Scan Enabled）**：允許掃描 OS 原生路徑（含使用者目錄與系統路徑），但需清楚提示權限需求（macOS Full Disk Access / Windows 管理員權限）。
4. **可觀測與可匯出（Inspectable & Exportable）**：每個來源以表格呈現完整可讀欄位，支援關鍵字搜尋、排序與 CSV 下載，方便人工檢視與留存。
5. **跨平台實作一致（Path/Encoding Safe）**：檔案操作一律使用 `pathlib.Path`；文字/二進位解析需容錯（編碼錯誤、欄位缺失、版本差異）。

### 1.3 系統架構圖

```text
[使用者 / 本機檔案檢視需求]
        │
        ▼
[Streamlit UI (app.py)]
  - OS / 來源 Tabs 分頁
  - 關鍵字搜尋 / 排序 / CSV 下載
  - 本機掃描 / 手動選檔 / 載入暫存副本
        │
        ▼
[來源掃描與讀取層 (core/ + parsers/)]
  - 路徑偵測（已知原生路徑）
  - 權限/鎖檔檢查
  - 必要時複製到 tempfile（唯讀副本）
  - 依來源解析為 list[dict] / DataFrame
        │
        ├── macOS readers
        │     ├─ knowledgeC.db
        │     ├─ QuarantineEventsV2
        │     ├─ SharedFileList .sfl2 / recentitems plist
        │     ├─ Spotlight / mdls
        │     ├─ Safari History.db / Downloads.plist
        │     ├─ TCC.db
        │     ├─ Unified Logs (log show)
        │     └─ FSEvents / Biome SEGB (optional)
        │
        └── Windows readers
              ├─ ActivitiesCache.db
              ├─ Jump Lists (.automaticDestinations-ms)
              ├─ Recent .lnk
              ├─ Recycle Bin $I/$R
              ├─ Prefetch .pf
              ├─ SRUM srudb.dat
              ├─ Event Logs .evtx
              └─ Registry NTUSER.DAT
```

---

## 2. 專案目錄結構 (Directory Structure)

```text
Drawing/ (forensic-mind)
├── SPEC.md
├── AGENTS.md
├── PROMPTS.md
├── README.md
├── .gitignore
├── .env.example                # 可選（若啟用 AI 輔助摘要）
├── .python-version
├── pyproject.toml
├── app.py                      # Streamlit 主介面（依 OS/來源分頁）
├── mcp_server.py               # (選用) MCP 介面，暴露來源掃描/讀取工具
├── core/
│   ├── __init__.py
│   ├── models.py               # 共用資料模型（來源描述、掃描結果、讀取錯誤等）
│   ├── security.py             # 唯讀開檔、temp copy、路徑驗證、可選 PII 遮罩/雜湊
│   ├── scanner.py              # 依 OS 掃描已知原生路徑與權限狀態
│   └── database.py             # (選用) 查詢輔助；不作為強制統一事件倉儲
├── parsers/
│   ├── __init__.py
│   ├── detector.py             # 檔案/來源型別識別（magic bytes / schema / 副檔名）
│   ├── macos/
│   │   ├── __init__.py
│   │   ├── knowledgec.py
│   │   ├── quarantine.py
│   │   ├── shared_file_list.py
│   │   ├── spotlight.py
│   │   ├── safari.py
│   │   ├── tcc.py
│   │   ├── unified_logs.py
│   │   └── fsevents_biome.py   # 選用預留
│   └── windows/
│       ├── __init__.py
│       ├── activities_cache.py
│       ├── jumplists.py
│       ├── recent_lnk.py
│       ├── recycle_bin.py
│       ├── prefetch.py
│       ├── srum.py
│       ├── evtx.py
│       └── registry_ntuser.py
├── agent/                      # (選用) AI 輔助摘要/問答，不取代原始表格檢視
│   ├── __init__.py
│   ├── tools.py
│   └── investigator.py
├── sample_data/
│   └── generate_mock_db.py     # 產生可測試的 mock SQLite/文字/檔案樣本
└── tests/
```

> 註：目錄可依實作微調，但必須維持「來源獨立 reader/parser」與「UI 分頁獨立顯示」的架構原則。

---

## 3. 資料模型與輸出原則 (Data Model & Output)

### 3.1 來源獨立輸出（主要原則）
- 不再強制所有來源轉成單一 `UnifiedEvent`。
- 每個來源 reader 回傳最適合該來源的結構化資料：
  - `list[dict[str, Any]]`，或
  - `pandas.DataFrame`（欄位保留原生命名/語意）
- 每筆記錄應盡量保留來源原生欄位；若有必要的正規化欄位（如 UTC 時間），應以**新增欄位**方式補充，不取代原始欄位。

### 3.2 共用輔助模型（建議）
可在 `core/models.py` 定義輕量模型（非強制統一事件）：
- `SourceDescriptor`：`os`, `source_id`, `name`, `default_paths`, `supported_formats`, `requires_admin`, `requires_full_disk_access`
- `ScanResult`：`source_id`, `found_paths`, `readable`, `locked`, `permission_note`, `error`
- `ReadResult`：`source_id`, `source_path`, `rows`, `row_count`, `columns`, `warnings`, `parsed_at_utc`
- `FileCopyInfo`（選用）：`original_path`, `temp_copy_path`, `copied_for_lock_bypass`

### 3.3 時間欄位處理原則
- 能解析的時間欄位應額外提供 timezone-aware UTC 欄位（例如 `*_utc`）。
- 保留原始時間欄位（如 CoreData 秒數、Unix epoch、FILETIME、ISO 字串、log 原文字串）以利對照。
- `knowledgeC.db` 必須套用 CoreData 轉換：`unix_ts = coredata_ts + 978307200`。

### 3.4 完整性與隱私
- `SHA-256` / `MD5`：選用（例如匯出時或手動觸發），不阻擋讀取。
- PII 遮罩：預設關閉；開啟時才對路徑/URL/使用者名稱做遮罩。

---

## 4. OS 原生來源規格 (Native Sources)

## 4.1 Windows 原生來源（8）

| # | 來源 | 預設路徑（典型） | 主要內容（原生欄位重點） | 解析/讀取重點 |
|---|---|---|---|---|
| 1 | `ActivitiesCache.db` | `%LOCALAPPDATA%\ConnectedDevicesPlatform\<帳號>\ActivitiesCache.db` | 應用程式/檔案活動時間軸（ActivityId、AppId、Payload、StartTime/EndTime、LastModifiedTime 等） | SQLite 唯讀；列出帳號目錄下可用 DB；保留 JSON 原文欄位與解析後欄位 |
| 2 | Jump Lists (`.automaticDestinations-ms`) | `%APPDATA%\Microsoft\Windows\Recent\AutomaticDestinations\` | 常用/近期存取檔案、對應 AppId、項目序列與存取資訊 | 以二進位結構解析（可用 OleFile/專用 parser）；無法完整解析時保留 raw metadata 與錯誤註記 |
| 3 | Recent 捷徑 (`.lnk`) | `%APPDATA%\Microsoft\Windows\Recent\` | 最近開啟檔案捷徑、原始目標路徑、工作目錄、參數、時間戳 | 解析 LNK 結構（target path、timestamps、volume/share info）；保留來源 lnk 路徑 |
| 4 | 資源回收筒 `$I` / `$R` | `C:\$Recycle.Bin\<SID>\` | 刪除檔案原始路徑、大小、刪除時間（$I metadata；$R 實體內容） | 配對 `$I`/`$R`；解析 `$I` 版本格式；顯示 SID 與原始路徑 |
| 5 | Prefetch (`.pf`) | `C:\Windows\Prefetch\` | 每個 `.pf` 各列一筆，保留檔名/路徑並顯示可解析的程式名稱、執行次數、最後執行時間與雜湊 | 解析 SCCA header/version；MAM 壓縮檔目前標示部分可讀並保留基本中繼資料；掃描上限與逐檔失敗需明確警告 |
| 6 | SRUM `srudb.dat` | `C:\Windows\System32\sru\SRUDB.dat` | 應用程式網路流量/資源使用（ESE DB） | 檔案常被鎖定；必要時複製到 tempdir 再讀；優先讀取可解析表格並保留原始欄位 |
| 7 | Event Logs (`.evtx`) | `C:\Windows\System32\winevt\Logs\` | 開關機、登入/登出、系統/安全事件 | 可依常見 log（System/Security）優先；解析事件 ID、時間、Provider、Level、Message/XML 摘要 |
| 8 | Registry Hive `NTUSER.DAT` | `%USERPROFILE%\NTUSER.DAT` | 使用者層級 MRU、UserAssist 等執行/開啟痕跡 | 系統鎖檔常見；必要時 temp copy。先提供 raw key/value 檢視與已知路徑（如 RecentDocs、UserAssist）解碼 |

## 4.2 macOS 原生來源（8）

| # | 來源 | 預設路徑（典型） | 主要內容（原生欄位重點） | 解析/讀取重點 |
|---|---|---|---|---|
| 1 | `knowledgeC.db` | `~/Library/Application Support/Knowledge/knowledgeC.db` | 前景 App 使用、時長、裝置/螢幕狀態（ZOBJECT/ZSTRUCTUREDMETADATA） | SQLite 唯讀；CoreData 時間 `+978307200` 轉 UTC；保留 stream、bundle id、start/end/duration 等原生欄位 |
| 2 | `QuarantineEventsV2` | `~/Library/Preferences/com.apple.LaunchServices.QuarantineEventsV2` | 下載來源 URL、來源應用、Agent、時間、UUID 等 | SQLite 唯讀；保留原始 URL 與時間欄位；可補充 UTC 轉換欄位 |
| 3 | Shared File List (`.sfl2`) / `com.apple.recentitems.plist` | `~/Library/Application Support/com.apple.sharedfilelist/` | 最近開啟文件/應用程式/伺服器 | 依檔案型別分派（plist / sfl*）；解析 bookmark/data 中可讀欄位，保留無法解碼的原始片段資訊 |
| 4 | Spotlight / `mdls` | 目標檔案路徑（使用者指定或掃描常見目錄） | 檔案最後開啟時間、建立/修改時間、內容類型、作者等 metadata | 透過 `mdls`（參數 list）讀取；無 `mdls` 或無權限時顯示錯誤；保留原始 key/value |
| 5 | Safari 原生紀錄 | `~/Library/Safari/History.db`、`~/Library/Safari/Downloads.plist` | 瀏覽紀錄（URL/title/visit time）與下載清單（URL/path/time） | `History.db` 用 SQLite 唯讀；Downloads 用 plist 解析；兩者分開顯示，不強制合併 |
| 6 | `TCC.db` | `~/Library/Application Support/com.apple.TCC/TCC.db`（必要時也可檢視系統層 DB） | App 隱私權限授權（服務、client、auth_value、last_modified 等） | SQLite 唯讀；不同 macOS 版本 schema 差異大，需動態偵測欄位並容錯 |
| 7 | Unified Logs (`.tracev3` / `log show`) | `/var/db/diagnostics/`（原始檔）；查詢透過 `log show` | 系統日誌事件（時間、subsystem、process、message 等） | 預設使用 `log show` 唯讀查詢（固定參數 + 使用者可選時間範圍/關鍵字白名單化處理）；不直接修改 tracev3 |
| 8 | FSEvents / Biome `SEGB` | `/.fseventsd/`、`~/Library/Biome/`（依版本/權限） | 檔案系統事件 / Biome 記錄（選用預留） | Phase 3 預留；若未實作需在 UI 明確標示「尚未支援/實驗性」與權限限制 |

---

## 5. 資安與合規控制層 (core/security.py)

本專案定位為本機檢視工具，但仍需具備基本防禦與安全預設：

1. **唯讀優先與鎖檔處理**
   - SQLite 一律 `?mode=ro` 開啟。
   - 遇鎖檔（`knowledgeC.db` / `srudb.dat` / `NTUSER.DAT` / 其他）可複製到 `tempfile` 暫存目錄後再讀取副本。
   - 複製與讀取過程不修改原始檔案權限與內容。

2. **本機原生路徑掃描（允許）**
   - 可掃描 OS 預設路徑與使用者指定路徑。
   - UI 必須顯示權限提示：macOS Full Disk Access、Windows 管理員權限。
   - 對不可讀檔案提供明確錯誤原因（不存在 / 權限不足 / 被鎖定 / 格式不支援）。

3. **路徑與命令安全**
   - 全部使用 `pathlib.Path`。
   - 外部命令（`mdls`, `log show`）使用參數 list、禁止 `shell=True`。
   - 僅允許預先定義的命令與參數模板；使用者輸入（時間範圍、關鍵字、路徑）需驗證。

4. **SQL 安全**
   - 所有 SQLite 查詢使用參數化查詢。
   - 不接受使用者輸入的原始 SQL 直接執行。

5. **隱私顯示策略（預設完整）**
   - 預設不遮罩：完整顯示檔名、路徑、URL、使用者名稱。
   - 保留可選 PII 遮罩開關（手動開啟後才遮罩）。

6. **完整性資訊（選用）**
   - `SHA-256` / `MD5` 改為選用功能（例如匯出、手動驗證）。
   - 不將雜湊計算設為讀取流程硬性前置條件。

---

## 6. 讀取器 / 工具介面 (parsers/ + agent/tools.py，可選)

### 6.1 來源讀取器介面（建議）
每個來源模組提供一致介面（名稱可微調）：
- `get_source_descriptor() -> SourceDescriptor`
- `scan_default_paths() -> ScanResult`
- `read_<source>(path: Path | None = None, **filters) -> ReadResult`（回傳 rows/DataFrame + warnings）

### 6.2 AI / MCP 工具（選用，Phase 3）
若啟用 Agent/MCP，工具應以「來源查詢與摘要」為主，不取代原始表格：
1. `list_sources(os_type: str | None = None) -> list[dict]`
2. `scan_source(source_id: str) -> dict`
3. `read_source(source_id: str, path: str | None = None, keyword: str | None = None, limit: int = 500) -> dict`
4. `export_source_csv(source_id: str, output_path: str | None = None) -> dict`
5. `summarize_source(source_id: str, keyword: str | None = None) -> dict`（選用，需 LLM）

> 注意：若啟用 LLM 摘要，應在送出前遵守「PII 預設不遮罩但可手動開啟遮罩」的設定。

---

## 7. 前端儀表板與測試資料

### 7.1 Streamlit 前端 (`app.py`)
- **側邊欄（Sidebar）**
  - OS 選擇（macOS / Windows / 自動偵測目前系統）
  - 來源掃描按鈕（掃描已知原生路徑）
  - 手動選檔 / 輸入路徑
  - 權限狀態提示（Full Disk Access / Administrator）
  - 選項：PII 遮罩（預設關閉）、是否顯示原始欄位、是否計算雜湊（選用）

- **主畫面（依來源分頁 Tabs）**
  - 每個資料來源一個 Tab（不做單一混合時間軸）
  - 每個 Tab 使用 `st.dataframe` 顯示該來源最完整可讀欄位
  - 提供全欄位快速搜尋與依該來源實際欄位建立的進階篩選；每欄可設一項條件，支援文字、UTC 日期時間、數值、選項、布林、空值/空白條件與型別覆寫
  - 進階篩選支援全部條件（AND）或任一條件（OR）；快速搜尋結果再與進階條件採 AND
  - 提供分頁與 CSV 下載；CSV 匯出全部符合的已載入資料列，而非僅目前頁
  - 篩選型別依每個來源的欄位值保守推斷，原始欄位與來源語意不得因篩選而改寫；`*_UTC` 使用 UTC 比較，原始 epoch 數值不自動解讀為日期
  - 啟用 PII 遮罩時，篩選與匯出皆只使用遮罩後顯示的值
  - 顯示來源路徑、讀取狀態、警告（鎖檔已改讀 temp copy / 權限不足 / 部分欄位無法解析）

- **可選輔助區塊**
  - 原始 JSON/欄位詳情展開（單列）
  - 來源統計摘要（列數、時間範圍、常見 App/路徑）

### 7.2 測試資料 (`sample_data/generate_mock_db.py`)
- 產生可用於本機測試的 mock 資料（至少覆蓋 SQLite 類來源與部分文字/plist/lnk 結構樣本或 fixture）。
- 至少包含：`knowledgeC.db`、`ActivitiesCache.db`、`QuarantineEventsV2`、`History.db` 等可重現樣本。
- 測試重點：唯讀開啟、CoreData 時間轉換、來源欄位保留、鎖檔複製後讀取流程（可用 mock 模擬）。

---

## 8. 分階段實作計畫 (Implementation Roadmap)

- **Phase 1：核心框架與高價值 SQLite 來源**
  - 建立 `core/`（路徑處理、唯讀開檔、temp copy、掃描結果模型）。
  - 優先實作 macOS：`knowledgeC.db`、`QuarantineEventsV2`、Safari `History.db` / `Downloads.plist`。
  - 優先實作 Windows：`ActivitiesCache.db`（可先支援手動匯入檔案）。
  - 建立基本 Streamlit Tabs 與 `st.dataframe` 顯示、CSV 下載。

- **Phase 2：擴充 Windows/macOS 常用來源與掃描體驗**
  - Windows：Recent `.lnk`、Recycle Bin `$I/$R`、Jump Lists、Prefetch、SRUM、EVTX、`NTUSER.DAT`（分批落地）。
  - macOS：Shared File List / recentitems、`TCC.db`、Spotlight `mdls`、Unified Logs（`log show` 查詢介面）。
  - 補強權限提示、鎖檔 temp copy、錯誤處理與欄位容錯。

- **Phase 3：選用進階來源與 AI/MCP 輔助**
  - macOS：FSEvents / Biome `SEGB`（選用預留，視格式研究與權限可行性）。
  - 選用：MCP server / AI 摘要工具（僅輔助理解，不取代原始表格）。
  - 完善跨平台測試、匯出體驗與文件（權限設定、來源覆蓋範圍）。
