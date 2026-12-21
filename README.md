# ForensicMind — 本機 OS 原生資料檢視器 (Local OS Native Artifact Viewer)

**ForensicMind** 是一個跨平台的**本機 OS 原生紀錄唯讀檢視器**（Python 3.11+ / `uv` / Streamlit）。系統會依 `platform.system()` 自動偵測目前作業系統，各自解析原生檔案並保留原始欄位，於獨立分頁中完整呈現、篩選與匯出 CSV，**不強制將不同來源混進單一統一時間軸或事件格式**。

## 核心設計原則

- **來源獨立、原生優先**：每個資料來源各自輸出專屬結構化欄位（例如 `QuarantineEventsV2` 直接呈現 `時間_UTC / 來源網址 / 來源App / 檔案或發送者`；`Recent .lnk` 直接呈現 `開啟時間_UTC / 檔名 / 原始路徑`；`Prefetch` 直接呈現 `程式名稱 / 執行次數 / 最後執行時間_UTC`）。
- **唯讀安全與鎖檔處理**：
  - SQLite 檔案一律透過 URI 唯讀模式（`?mode=ro`）與 `PRAGMA query_only = ON` 開啟。
  - 遇到使用中鎖檔或唯讀目錄 WAL 時，自動複製主檔與 `-wal`/`-shm` 至 `tempfile` 暫存目錄，再以唯讀模式讀取副本，讀取結束後自動清理，絕不修改原始檔案。
- **允許本機唯讀掃描與優雅降級**：支援直接掃描本機 OS 原生路徑；若遇權限不足、檔案不存在、缺少選用套件或格式不相容，會記錄於狀態表並略過該來源，絕不崩潰。
- **隱私與完整性預設**：
  - **PII 遮罩預設關閉（`False`）**，完整顯示原始路徑、URL 與帳號名稱；側邊欄提供手動開關可選擇性啟用。
  - **SHA-256 / MD5 雜湊為選用功能**（側邊欄開關控制），不阻擋讀取流程。
- **跨平台與注入防護**：檔案操作全面使用 `pathlib.Path`；SQL 查詢全面參數化；外部指令（`mdls`、`log show`）僅使用固定參數 list，禁止 `shell=True`、`eval` 與 `exec`。

## 支援的原生資料來源

### macOS（`parsers/macos/`）

| 資料來源 | 預設路徑 / 工具 | 權限需求 | 解析方式 |
| --- | --- | --- | --- |
| `knowledgeC.db` | `~/Library/Application Support/Knowledge/knowledgeC.db` | Full Disk Access | 內建 `sqlite3`（CoreData `+978307200` 轉 UTC） |
| `QuarantineEventsV2` | `~/Library/Preferences/com.apple.LaunchServices.QuarantineEventsV2` | Full Disk Access | 內建 `sqlite3`（CoreData `+978307200` 轉 UTC） |
| SharedFileList / Recent Items | `~/Library/Application Support/com.apple.sharedfilelist/`、`~/Library/Preferences/com.apple.recentitems.plist` | Full Disk Access | 內建 `plistlib` + NSKeyedArchiver / Bookmark 文字提取 |
| Spotlight / `mdls` | `~/Downloads`、`~/Desktop`（或指定路徑） | 依目錄權限 | 唯讀系統指令 `mdls`（參數 list） |
| Safari `History.db` | `~/Library/Safari/History.db` | Full Disk Access | 內建 `sqlite3`（與 Downloads 分開獨立分頁） |
| Safari `Downloads.plist` | `~/Library/Safari/Downloads.plist` | Full Disk Access | 內建 `plistlib` |
| `TCC.db` | `/Library/Application Support/com.apple.TCC/TCC.db`、`~/Library/Application Support/com.apple.TCC/TCC.db` | Full Disk Access | 內建 `sqlite3`（動態偵測欄位，相容多版 macOS） |
| Unified Logs | `/var/db/diagnostics`（透過 `log show` 查詢） | 一般 / 視系統設定 | 唯讀系統指令 `log show --style ndjson` |
| FSEvents / Biome SEGB | `/.fseventsd`、`/System/Volumes/Data/.fseventsd`、`~/Library/Biome`、`/private/var/db/biome` | Full Disk Access | 實驗性唯讀解析（標準庫）：FSEvents DLS 1SLD/2SLD/3SLD（多成員 GZIP）與 Biome SEGB v1/v2（CRC32 + 無 schema Protobuf 動態解碼，保留 `Payload_Hex`） |

### Windows（`parsers/windows/`）

| 資料來源 | 預設路徑 | 權限需求 | 解析方式 |
| --- | --- | --- | --- |
| `ActivitiesCache.db` | `%LOCALAPPDATA%\ConnectedDevicesPlatform\<帳號>\ActivitiesCache.db` | 一般 | 內建 `sqlite3`（保留原始 AppId JSON 與 Payload） |
| Recent 捷徑 (`.lnk`) | `%APPDATA%\Microsoft\Windows\Recent\` | 一般 | 純標準庫 `struct` 解析 MS-SHLLINK |
| 資源回收筒 (`$I` / `$R`) | `C:\$Recycle.Bin\` | 系統管理員 | 純標準庫 `struct` 解析 `$I` v1/v2 並配對 `$R` |
| Prefetch (`.pf`) | `C:\Windows\Prefetch\` | 系統管理員 | 每個檔案各列一筆；解析 SCCA v17/23/26/30。MAM 壓縮檔僅保留基本中繼資料；預設最多讀取 5000 個，超出會警告 |
| Jump Lists | `%APPDATA%\Microsoft\Windows\Recent\AutomaticDestinations\` | 一般 | 選用 `olefile` 展開串流；未安裝時列出檔案中繼資料 |
| SRUM (`SRUDB.dat`) | `C:\Windows\System32\sru\SRUDB.dat` | 系統管理員 | 選用 `pyesedb`；未安裝時安全降級並回報標頭資訊 |
| Event Logs (`.evtx`) | `C:\Windows\System32\winevt\Logs\` | 系統管理員 | 選用 `python-evtx`；未安裝時安全降級並提示安裝 |
| Registry Hive (`NTUSER.DAT`) | `%USERPROFILE%\NTUSER.DAT` | 一般 | 選用 `python-registry`；未安裝時讀取 `regf` 標頭資訊 |

### Linux（`parsers/linux/`）

| 資料來源 | 預設路徑 | 解析方式 |
| --- | --- | --- |
| `auth.log` / `secure` | `/var/log/auth.log`、`/var/log/secure` | SSH 登入與 sudo 紀錄解析 |
| Shell History | `~/.zsh_history`、`~/.bash_history` | Zsh / Bash 歷史指令與時間戳解析 |
| Fish History | `$XDG_DATA_HOME/fish/fish_history`（預設 `~/.local/share/fish/fish_history`） | 唯讀解析指令、時間戳、關聯路徑與 Fish 跳脫格式 |

Fish history 會保留完整命令，可能包含密碼、Token 或其他敏感參數；資料只在本機讀取，PII 遮罩不保證能識別命令內的所有秘密。

## 快速開始

```bash
# 1. 使用 uv 安裝依賴
uv sync

# 2. 啟動 Streamlit 本機 OS 原生資料檢視器
uv run streamlit run app.py
```

### 權限設定提示
- **macOS**：請在「系統設定 → 隱私權與安全性 → 完全磁碟取用權 (Full Disk Access)」授權您執行指令的終端機（如 Terminal / iTerm / VS Code），才能讀取 `~/Library/*` 與 Safari / `knowledgeC.db` / `QuarantineEventsV2` 等紀錄。
- **Windows**：讀取 `SRUDB.dat`、`Prefetch`、`*.evtx`、`$Recycle.Bin` 等系統路徑時，建議以「系統管理員身分」開啟終端機執行。

### 介面操作重點
- **側邊欄**：自動顯示偵測到的作業系統與權限提示；可勾選要掃描的來源後點擊「**一鍵掃描本機原生紀錄**」，並即時檢視各來源讀取狀態表（成功筆數 / 失敗原因）。亦支援手動輸入路徑或上傳單一檔案（可跨 OS 檢視）。
- **主畫面**：依「有成功讀到資料的來源」動態建立 `st.tabs` 分頁；每個分頁顯示原始路徑、可排序的 `st.dataframe`、快速搜尋與來源欄位專屬的進階篩選。
- **進階篩選**：每個來源可選多個欄位各設一項條件，支援文字、UTC 日期時間、數值、低基數選項、布林、空值與空白；區間由單一條件設定。可選全部條件（AND）或任一條件（OR），快速搜尋會再與進階條件採 AND。日期只使用 UTC；數字字串預設仍視為文字，可在條件中覆寫型別。
- **分頁與匯出**：顯示已載入筆數、符合筆數和目前頁範圍。CSV 匯出所有符合的「已載入」資料列（UTF-8 with BOM），不是只匯出目前頁；若 reader 有讀取上限，篩選不會涵蓋尚未載入的紀錄。
- **遮罩一致性**：啟用 PII 遮罩時，表格、快速搜尋、進階篩選與 CSV 都使用遮罩後的值；完整命令或巢狀欄位中的秘密仍可能無法自動辨識。

## 測試與模擬資料

```bash
# 生成 mock 測試樣本（knowledgeC.db / ActivitiesCache.db / auth.log / zsh_history）
uv run python sample_data/generate_mock_db.py

# 執行完整 pytest 測試套件
uv run pytest -v
```

## 目錄結構

```text
Drawing/
├── app.py                   # Streamlit 本機 OS 原生資料檢視介面
├── core/
│   ├── models.py            # SourceDescriptor / ScanResult / ReadResult / FileCopyInfo
│   ├── security.py          # 唯讀 SQLite、暫存副本鎖檔處理、選用雜湊與 PII 遮罩（預設 False）
│   ├── scanner.py           # 依 platform.system() 自動偵測與掃描原生來源
│   └── database.py          # (選用) 既有 AI/MCP 工具使用的記憶體資料庫
├── parsers/
│   ├── common.py            # 共用 ReadResult / ScanResult 建構輔助
│   ├── macos/               # macOS 原生來源讀取器
│   ├── windows/             # Windows 原生來源讀取器
│   └── linux/               # Linux 原生來源讀取器
├── sample_data/             # 模擬測試資料生成器
├── tests/                   # 自動化測試（安全性、暫存副本、原生解析器、UI Smoke Test）
├── agent/                   # (選用) 既有 AI 輔助分析工具模組
└── mcp_server.py            # (選用) 既有 MCP Server 入口
```

## 選用：MCP Server (`mcp_server.py`)

專案仍保留既有的 `agent/` 與 `mcp_server.py` 供進階 AI/MCP 輔助整合（非檢視原生表格之必要條件）：

```json
{
  "mcpServers": {
    "forensic-mind": {
      "command": "uv",
      "args": ["--directory", "/path/to/Drawing", "run", "python", "mcp_server.py"]
    }
  }
}
```

### 使用 OpenCode Go 測試 MCP（不需 OpenAI API Key）

專案根目錄的 `opencode.json` 會讓 OpenCode 啟動本機 `mcp_server.py`。在此目錄執行 `opencode --model opencode-go/gpt-6-luna`，即可讓 OpenCode Go 作為 MCP client 呼叫 ForensicMind 工具；本路徑不使用 `OPENAI_API_KEY`。亦可先用 `opencode mcp list` 確認 `forensic-mind` 顯示為 `connected`。

可先用 mock evidence 驗證工具鏈：請 OpenCode 使用 `ingest_and_verify_evidence` 載入 `sample_data/mock_linux_auth.log`，再呼叫 `get_activity_summary` 檢查結果。Streamlit 的 `agent/investigator.py` 仍是獨立的 OpenAI Function Calling 路徑；這個設定是讓 OpenCode Go 作為 MCP host，不會把 Streamlit Agent 改接到 OpenCode Go。

**隱私提醒**：MCP 工具回傳的證據內容會提供給所選模型；PII 遮罩預設關閉，OpenCode Go 可能會把內容送往其模型服務。請先用 mock evidence 測試，只對有權送往該服務的資料執行調查。

## 相關文件
- [SPEC.md](SPEC.md)：技術規格書與原生來源欄位定義
- [AGENTS.md](AGENTS.md)：開發規範與資安不變量
- [PROMPTS.md](PROMPTS.md)：分階段開發提示詞
