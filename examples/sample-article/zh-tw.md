# 歡迎使用 Local Article Vault：本機文章保存與 FTS5 檢索實戰

- **原文標題**：Welcome to Local Article Vault: Local-First Archiving & SQLite FTS5
- **作者**：Local Article Vault Contributors
- **發布日期**：2026-01-15
- **原文連結**：https://example.com/welcome-local-article-vault

## 一句話核心總結（TL;DR）

Local Article Vault 以純文字 Markdown 與 JSON 作為唯一事實來源，搭配純 Python 3 標準庫建構的 SQLite FTS5 中英文全文索引與本機雙欄 WebUI，讓跨平台精選文章與影片逐字稿能長期離線保存、秒級檢索並隨時交由 AI 代理引用。

## 核心重點拆解

- **純檔案優先（Local-First）**：每篇文章各自存放於 `articles/<slug>/`，包含 `meta.json`（結構化中繼資料）、`source.md`（原文快照）、`zh-tw.md`（結構化繁中深度解析）與選填的 `raw.html`／`assets/` 光柵附圖。
- **可隨時原子重建的索引層**：`data/index.sqlite` 與 `data/catalog.json` 完全屬於衍生索引，執行 `python3 build_index.py` 即可在單一交易內原子重建，且重複建置具確定性零差異。
- **中英文混合 FTS5 分詞**：英文保留詞彙與前綴匹配，中文同步產生單字（unigram）與雙字（bigram），再以 BM25 欄位權重排序（標題 > 原文標題 > 標籤 > 落地備註 > 內文）。
- **多層安全護欄**：
  - Web 伺服器僅綁定 `127.0.0.1`，驗證 `Host` 與 `Origin` 防 DNS Rebinding 與跨站寫入。
  - 內建 SSRF 網址檢查，封鎖 `file://`、本機位址、內網 IP 與雲端 metadata 端點。
  - 附圖強制驗證副檔名白名單與檔案開頭魔數（僅允許 PNG/JPG/WebP/GIF），阻擋 SVG/HTML/JS。

## 實戰啟發

1. **先存原文、後補解析**：平時看到好文章可直接在 WebUI 按「＋ 新增收錄」快速存下原文快照（狀態設為「待讀」），空閒時再點「複製補解析指令」交由 AI 補寫繁體中文深度解析。
2. **用消化狀態驅動落地**：善用「待讀 → 已讀 → 待落地 → 已落地／純參考」五段狀態與落地備註，避免文章越存越多卻從未轉化為實際行動。
3. **與 AI Agent 共享記憶**：透過 `ingest.py search` 或 WebUI 的「複製 AI 引用」，可把精準的本機檔案路徑直接交給任何 AI 工作階段，省去重複貼長文。

## 與個人工作流的關聯

- 可將 `skill/save/SKILL.md` 複製到常用的 AI 代理技能目錄，實現輸入 `/save <網址>` 即自動安全擷取、撰寫繁體中文解析並入庫。
- 可透過環境變數 `ARTICLE_VAULT_HOME` 與 `PORT` 彈性指定收藏庫位置與 WebUI 連接埠。
