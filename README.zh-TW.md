[English](README.md) | [繁體中文](README.zh-TW.md)

# Local Article Vault（本機文章收藏庫）

> 零執行期依賴的本機文章永久保存庫：純 Markdown 原文快照＋結構化繁體中文深度解析＋本機光柵附圖＋SQLite FTS5 中英文全文檢索＋原生雙欄對照 WebUI＋跨平台 AI Agent `/save` Skill。

## 專案簡介

網路文章、X 長文、技術指南與 YouTube 教學影片隨時可能失效、改版或移至付費牆後方。**Local Article Vault** 採用 **Local-First（純檔案優先）** 設計，將每篇收藏以可長期保存的純文字格式（`meta.json`、`source.md`、`zh-tw.md`、選填 `raw.html` 與本機附圖）落地於自己的硬碟中，並透過純 **Python 3 標準庫＋SQLite FTS5＋原生 HTML/CSS/JS** 提供秒級中英文全文檢索與雙欄閱讀介面。

## 介面預覽

### 淺色礦物配色與並排雙欄閱讀（中文解析 × 原文快照）
![淺色礦物配色並排雙欄閱讀介面](docs/screenshots/webui-light-dual-pane.png)

### 深色礦物配色與 SQLite FTS5 即時全文檢索
![深色礦物配色與 FTS5 即時全文檢索](docs/screenshots/webui-dark-search.png)

### 新增收錄對話框（貼網址安全擷取 / 手動建立筆記）
![新增收錄與安全網址擷取對話框](docs/screenshots/webui-capture-modal.png)

## 核心特色

- **零外部依賴即可開箱運行**：核心 CLI、SQLite FTS5 索引建置器與本機 WebUI 伺服器全數基於 Python 3 標準庫與原生前端，不需 Node 打包工具或資料庫服務。
- **中英文精準 FTS5 全文檢索**：英文保留完整詞彙與前綴匹配；中文自動切出單字（unigram）與重疊雙字（bigram），搭配 BM25 欄位權重排序（繁中標題 > 原文標題 > 標籤 > 落地備註 > 內文）與安全子字串後備比對。
- **雙欄對照閱讀與 Pigment 礦物配色**：內建去 AI 味、符合 WCAG AA/AAA 對比的深／淺雙模式介面，支援「並排雙欄 / 只看解析 / 只看原文」切換、鍵盤快捷搜尋（`/`）與附圖燈箱。
- **WebUI 直接收錄與線上編輯**：
  - **貼網址自動抓原文（`POST /api/articles/fetch-url`）**：先通過內建 SSRF 安全檢查，一般公開網頁可免依賴直接以標準庫安全擷取（若本機有安裝可選的 `scrapling` 則自動優先使用）；YouTube 公開影片自動分流呼叫可選的 `yt-dlp` 擷取章節、字幕（人工字幕優先，退回自動字幕時鎖定 `*-orig` 原文軌避免機器翻譯軌）與縮圖。
  - **手動新增筆記（`POST /api/articles`）與線上編輯（`POST /api/articles/<slug>/edit`）**：支援拖放上傳安全光柵附圖、編輯前自動備份至 `backups/`、寫入失敗自動回滾。
- **多層安全防護**：
  - HTTP 伺服器僅綁定 `127.0.0.1`，檢查 `Host` 與 `Origin` 防止 DNS Rebinding 與跨站寫入。
  - 內建 SSRF 網址檢查封鎖 `file://`、本機位址、內網 IP、雲端 metadata 端點與重導向繞過。
  - 附圖強制驗證副檔名白名單＋檔案開頭魔數（僅允許 PNG/JPG/WebP/GIF），阻擋 SVG/HTML/JS；`/raw/<slug>` 強制套用嚴格 CSP（`default-src 'none'`）。
  - 自訂防 XSS 原生 Markdown 渲染器（含 Node 自動化 XSS 向量回歸測試）。
- **無縫銜接 AI Agent 工作流**：支援「一鍵複製 AI 引用」與「一鍵複製補解析指令」，並附帶跨宿主 `/save` Skill 範本（[skill/save/SKILL.md](skill/save/SKILL.md)）。

## 系統架構與資料流

```text
[公開網頁 / YouTube / 手動筆記 / AI Agent (/save)]
                         │
                         ▼
        安全檢查（SSRF 防護 + 光柵魔數驗證）
                         │
         ┌───────────────┴───────────────┐
         ▼                               ▼
   CLI (ingest.py)              WebUI API (server.py + web_capture.py)
         │                               │
         └───────────────┬───────────────┘
                         ▼
        純檔案事實來源：articles/<slug>/
        ├── meta.json   (中繼資料、狀態、標籤、附圖清單)
        ├── source.md   (乾淨原文 / YouTube 章節逐字稿)
        ├── zh-tw.md    (結構化繁體中文深度解析)
        ├── raw.html    (選填：原頁 HTML 快照)
        └── assets/     (選填：本機光柵附圖)
                         │
                         ▼  (build_index.py 單一交易原子重建)
        衍生索引層：data/
        ├── index.sqlite (articles 主表 + articles_fts FTS5 虛擬表)
        └── catalog.json (確定性統計與篩選目錄)
                         │
                         ▼  (唯讀查詢 mode=ro)
        原生本機 WebUI (http://127.0.0.1:5136/) & CLI search
```

### 模組職責分工

| 模組 | 職責 |
| --- | --- |
| `library_core.py` | 權威核心：路徑解析（`ARTICLE_VAULT_HOME`）、Schema 驗證、安全路徑與 symlink 邊界檢查、事前備份、原子寫入、中英文 FTS5 分詞與唯讀查詢 |
| `build_index.py` | 掃描 `articles/*` 並於單一 SQLite 交易內原子重建 `data/index.sqlite`（FTS5）與確定性 `data/catalog.json` |
| `ingest.py` | CLI 工具：提供 `add`（含 `--update` 自動備份）、`status`、`search`、`stats` 完整性檢查 |
| `web_capture.py` | WebUI 收錄與編輯後端：內建 SSRF 檢查、可選 Scrapling／標準庫 urllib 網頁與附圖擷取、可選 `yt-dlp` YouTube 章節字幕轉換、手動建檔與編輯回滾 |
| `server.py` | `127.0.0.1` 本機 HTTP 伺服器：提供靜態前端、JSON API、`/assets/` 安全圖片服務與 `/raw/` 嚴格 CSP 快照 |
| `web/` | 原生前端（`index.html`、`app.css`、`app.js`）：Pigment 礦物配色、雙欄閱讀器、防 XSS Markdown 渲染器、收錄與編輯對話框 |
| `skill/save/SKILL.md` | 跨宿主 AI Agent `/save` 技能範本，引導代理完成安全抓取、撰寫繁中解析與自動入庫 |

## 目錄結構

```text
local-article-vault/
├── articles/                   # 個人收藏文章目錄（每篇一個 <slug>/ 資料夾）
├── docs/
│   └── screenshots/            # 去敏示範介面截圖
├── examples/
│   └── sample-article/         # 內建純教學示範文章（meta.json / source.md / zh-tw.md）
├── web/                        # 原生前端介面（index.html / app.css / app.js）
├── skill/
│   └── save/SKILL.md           # 跨宿主 AI Agent /save 技能範本
├── tests/
│   └── test_library.py         # 完整自動化測試套件（全隔離 tempfile，不污染工作區）
├── library_core.py             # 核心共用模組
├── build_index.py              # SQLite FTS5 與 catalog.json 建置器
├── ingest.py                   # CLI 收錄、搜尋、狀態管理與統計工具
├── web_capture.py              # 網址安全擷取、YouTube 字幕、手動收錄與線上編輯模組
├── server.py                   # 本機 WebUI 與 JSON API 伺服器
├── start.command               # 跨終端／macOS 雙擊背景啟動腳本
├── LICENSE                     # MIT License
├── README.md                   # 英文說明文件
└── README.zh-TW.md             # 繁體中文說明文件
```

## 快速開始

### 環境需求
- **必要**：Python 3.10 以上（僅使用標準庫）
- **選用**：
  - `yt-dlp`：如需自動擷取 YouTube 公開影片章節與字幕（例如 `brew install yt-dlp` 或 `pip install yt-dlp`）
  - `scrapling`：如需更強的公開網頁反爬／動態擷取能力（未安裝時會自動回退使用 Python 標準庫安全擷取）
  - `node`：僅在執行 `tests/test_library.py` 內的前端 Markdown XSS 回歸測試時需要

### 1. 一鍵匯入範例文章並建置索引

方式 A（透過 CLI 完整走一遍收錄與索引建置）：
```bash
python3 ingest.py add \
  --slug welcome-local-article-vault \
  --title-zh "歡迎使用 Local Article Vault：本機文章保存與 FTS5 檢索實戰" \
  --title-orig "Welcome to Local Article Vault: Local-First Archiving & SQLite FTS5" \
  --author "Local Article Vault Contributors" \
  --source-type web_guide \
  --url "https://example.com/welcome-local-article-vault" \
  --published-at "2026-01-15" \
  --tags "快速開始,SQLite,FTS5,知識管理" \
  --status 待讀 \
  --applied-note "閱讀完成後可直接在 WebUI 切換狀態或編輯筆記" \
  --source-file examples/sample-article/source.md \
  --zh-file examples/sample-article/zh-tw.md
```

方式 B（直接複製範例資料夾並重建索引）：
```bash
cp -R examples/sample-article articles/welcome-local-article-vault
python3 build_index.py
```

確認索引與完整性：
```bash
python3 ingest.py stats
python3 ingest.py search "全文檢索"
```

### 2. 啟動本機 WebUI

- **背景常駐啟動（macOS 可直接雙擊）**：
  ```bash
  ./start.command
  # 或指定自訂連接埠：
  PORT=5200 ./start.command
  ```
- **前景開發啟動**：
  ```bash
  python3 server.py
  # 或明確指定連接埠與收藏庫目錄：
  python3 server.py --port 5136 --root ~/Documents/local-article-vault
  ```

啟動後在瀏覽器開啟 `http://127.0.0.1:5136/`（或指定的 `PORT`）即可使用。

### 3. 常用 CLI 指令

```bash
# 重建 SQLite FTS5 與 catalog.json 索引
python3 build_index.py

# 全文檢索（支援中英文、子字串、狀態／標籤／來源篩選）
python3 ingest.py search "SQLite"
python3 ingest.py search "檢索" --status 待讀 --tag FTS5

# 更新文章狀態與落地備註（自動備份原 meta.json 並重建索引）
python3 ingest.py status welcome-local-article-vault 已讀 --note "已完成本機環境實測"

# 檢查整庫完整性與統計分布（可加 --json）
python3 ingest.py stats
```

## 環境變數與設定

所有設定均為選填，未設定時自動採用合理預設值：

| 環境變數 | 預設值 | 說明 |
| --- | --- | --- |
| `ARTICLE_VAULT_HOME` | 腳本所在目錄 | 指定文章收藏庫根目錄（CLI 與伺服器預設 `--root` 來源，例如 `~/Documents/local-article-vault`） |
| `PORT` | `5136` | 指定 WebUI 伺服器監聽埠與 CLI 輸出連結埠號（僅綁定 `127.0.0.1`） |
| `ARTICLE_VAULT_DEFAULT_AUTHOR` | `未知作者` | WebUI 手動新增筆記未填寫作者時的預設作者名稱 |
| `ARTICLE_VAULT_CHECK_URL_SCRIPT` | 內建標準庫檢查 | 指定自訂外部 URL 安全檢查腳本路徑（exit 0 放行，非 0 阻擋） |
| `ARTICLE_VAULT_SCRAPLING_PYTHON` | 自動偵測當前 Python | 若將 `scrapling` 安裝在獨立虛擬環境，可指向該 `.venv/bin/python` |

## 搭配 AI Agent `/save` Skill 使用

專案內附跨宿主技能定義檔：[skill/save/SKILL.md](skill/save/SKILL.md)。

1. 將專案放置於本機目錄（例如 `~/Documents/local-article-vault`），或於 shell 設定 `export ARTICLE_VAULT_HOME="$HOME/Documents/local-article-vault"`。
2. 將 `skill/save/` 複製或軟連結至你的 AI Agent 技能目錄（依宿主工具而定）。
3. 在對話中輸入 `/save <公開網址或筆記文字>`，Agent 即會依序執行：
   - 呼叫 `web_capture.run_check_url` 驗證網址安全
   - 自動分流擷取網頁或 YouTube 字幕章節
   - 依固定結構撰寫繁體中文深度解析（`zh-tw.md`）
   - 呼叫 `ingest.py add` 入庫、重建 SQLite FTS5 索引並回傳本機閱讀連結

## 執行自動化測試

所有測試均在系統 `tempfile.TemporaryDirectory()` 隔離沙箱與隨機暫存埠（`port=0`）執行，不會改動專案目錄或產生殘留檔案：

```bash
# 1. 語法檢查
python3 -m py_compile library_core.py build_index.py ingest.py server.py web_capture.py tests/test_library.py

# 2. 執行完整單元與整合測試
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tests -v
```

## 授權條款

本專案採用 [MIT License](LICENSE) 授權。
