[English](README.md) | [繁體中文](README.zh-TW.md)

# Local Article Vault

> A zero-dependency, local-first personal article archive: plain Markdown snapshots, structured bilingual study notes, local raster assets, bilingual CJK + English SQLite FTS5 search, a vanilla dual-pane WebUI, and a cross-host AI Agent `/save` skill.

## Overview

Web articles, technical guides, long-form X posts, and YouTube tutorials frequently break, move behind paywalls, or vanish without notice. **Local Article Vault** takes a **Local-First, Plain-Files-as-Source-of-Truth** approach: every saved entry is stored directly on your own disk as human-readable UTF-8 files (`meta.json`, `source.md`, `zh-tw.md`, optional `raw.html`, and local raster `assets/`).

Built entirely on the **Python 3 standard library**, **SQLite FTS5**, and **vanilla HTML/CSS/JS**, it requires no Node bundler, no database daemon, and no external cloud account—giving you millisecond full-text search and a side-by-side reader that will remain portable for decades.

## Screenshots

### Light Mineral Theme — Side-by-Side Dual-Pane Reader
![Local Article Vault Light Dual-Pane Reader](docs/screenshots/webui-light-dual-pane.png)

### Dark Mineral Theme — Live Bilingual SQLite FTS5 Search
![Local Article Vault Dark Theme with Live FTS5 Search](docs/screenshots/webui-dark-search.png)

### Built-in Capture Modal — Safe URL Fetch & Manual Note Creation
![Local Article Vault Capture Modal](docs/screenshots/webui-capture-modal.png)

## Key Features

- **Zero Runtime Dependencies**: Core CLI, atomic SQLite FTS5 indexer, and local HTTP WebUI run solely on Python 3.10+ standard library and vanilla frontend assets.
- **Bilingual CJK + English Full-Text Search (SQLite FTS5)**: Preserves full English tokens with prefix matching while automatically emitting CJK unigrams and overlapping bigrams, ranked with explicit BM25 column weights (`title_zh > title_orig > tags > applied_note > body`) and a safe substring fallback.
- **Dual-Pane Reader & Mineral Palette**: High-contrast light/dark themes supporting **Split View / Analysis Only / Source Only**, `/` keyboard search shortcut, status workflow pills, tag filters, and an inline image lightbox.
- **In-Browser Capture & Editing**:
  - **URL Auto-Capture (`POST /api/articles/fetch-url`)**: Runs built-in SSRF validation first, then safely fetches public web pages with Python `urllib` (automatically preferring optional `scrapling` when installed). Public YouTube links automatically route to optional `yt-dlp` to extract chapters, timestamps, thumbnails, and subtitles (preferring manual tracks, falling back strictly to `*-orig` original-language auto-captions).
  - **Manual Notes (`POST /api/articles`) & Live Editing (`POST /api/articles/<slug>/edit`)**: Drag-and-drop raster image uploads, automatic pre-write backups to `backups/`, and transactional rollback on write failure.
- **Defense-in-Depth Local Security**:
  - Binds exclusively to `127.0.0.1` and verifies `Host` / `Origin` headers to defend against DNS rebinding and cross-origin mutations.
  - Built-in SSRF guard blocks `file://`, loopback, RFC1918 private subnets, cloud metadata endpoints (`169.254.169.254`), and unsafe redirects.
  - Raster-only image whitelist validated by both extension and magic bytes (PNG/JPEG/WebP/GIF only; blocks SVG/HTML/JS), plus strict CSP (`default-src 'none'`) for archived `/raw/<slug>` snapshots.
  - Custom XSS-hardened vanilla Markdown renderer verified by automated Node.js XSS regression tests.
- **AI Agent Ready**: One-click **Copy AI Reference** and **Copy Enrichment Prompt** buttons in the WebUI, plus a cross-host `/save` skill template ([skill/save/SKILL.md](skill/save/SKILL.md)).

## Architecture & Data Flow

```text
[Public Web Page / YouTube / Manual Note / AI Agent (/save)]
                         │
                         ▼
        Security Gate (SSRF Guard + Raster Magic-Byte Validation)
                         │
         ┌───────────────┴───────────────┐
         ▼                               ▼
   CLI (ingest.py)              WebUI API (server.py + web_capture.py)
         │                               │
         └───────────────┬───────────────┘
                         ▼
        Plain-File Source of Truth: articles/<slug>/
        ├── meta.json   (metadata, reading status, tags, asset manifest)
        ├── source.md   (clean original snapshot / YouTube chapter transcript)
        ├── zh-tw.md    (structured Traditional Chinese analysis / notes)
        ├── raw.html    (optional: archived raw HTML snapshot)
        └── assets/     (optional: local raster images)
                         │
                         ▼  (build_index.py atomic single-transaction rebuild)
        Derived Index Layer: data/
        ├── index.sqlite (articles table + articles_fts FTS5 virtual table)
        └── catalog.json (deterministic stats and filter catalog)
                         │
                         ▼  (read-only queries: SQLite mode=ro)
        Local WebUI (http://127.0.0.1:5136/) & CLI search
```

### Module Responsibilities

| Module | Responsibility |
| --- | --- |
| `library_core.py` | Authoritative core: root resolution (`ARTICLE_VAULT_HOME`), schema validation, safe subpath & symlink boundary checks, pre-write backups, atomic file replacement, CJK/English FTS5 tokenization, and read-only queries |
| `build_index.py` | Scans `articles/*` and atomically rebuilds `data/index.sqlite` (FTS5) and deterministic `data/catalog.json` inside a single SQLite transaction |
| `ingest.py` | CLI tool for `add` (with `--update` pre-write backup), `status` updates, `search`, and `stats` integrity verification |
| `web_capture.py` | Capture & edit backend: SSRF URL checker, optional `scrapling` / stdlib `urllib` fetcher, raster image downloader, optional `yt-dlp` YouTube transcript converter, manual creation, and rollback-safe editing |
| `server.py` | Local `127.0.0.1` HTTP server serving static UI assets, JSON APIs, `/assets/` raster media, and strict-CSP `/raw/` snapshots |
| `web/` | Vanilla frontend (`index.html`, `app.css`, `app.js`): Mineral light/dark theme, dual-pane reader, XSS-hardened Markdown renderer, and capture/edit modals |
| `skill/save/SKILL.md` | Cross-host AI Agent `/save` skill template for safe URL fetching, structured note generation, and automatic indexing |

### Repository Layout

```text
local-article-vault/
├── articles/                   # Your archived articles (one <slug>/ folder per entry)
├── docs/
│   └── screenshots/            # Sanitized WebUI screenshots
├── examples/
│   └── sample-article/         # Built-in tutorial article (meta.json / source.md / zh-tw.md)
├── web/                        # Vanilla WebUI (index.html / app.css / app.js)
├── skill/
│   └── save/SKILL.md           # Cross-host AI Agent /save skill template
├── tests/
│   └── test_library.py         # Isolated unittest suite (runs in tempfile + ephemeral port 0)
├── library_core.py             # Core library
├── build_index.py              # SQLite FTS5 & catalog.json builder
├── ingest.py                   # CLI tool (add / status / search / stats)
├── web_capture.py              # Safe URL capture, YouTube transcripts & live editor backend
├── server.py                   # Local 127.0.0.1 WebUI & JSON API server
├── start.command               # Detached launcher script (macOS double-click friendly)
├── LICENSE                     # MIT License
├── README.md                   # English documentation
└── README.zh-TW.md             # Traditional Chinese documentation
```

## Quick Start

### Requirements

- **Required**: Python 3.10+ (standard library only)
- **Optional**:
  - `yt-dlp`: For capturing chapters and subtitles from public YouTube videos (e.g., `brew install yt-dlp` or `pip install yt-dlp`)
  - `scrapling`: For enhanced public webpage extraction on dynamic sites (automatically falls back to Python `urllib` if absent)
  - `node`: Only required to run the frontend Markdown XSS regression tests inside `tests/test_library.py`

### 1. Import the Sample Article & Build the Index

**Option A — Full CLI ingestion workflow:**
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

**Option B — Copy the sample folder and rebuild the index:**
```bash
cp -R examples/sample-article articles/welcome-local-article-vault
python3 build_index.py
```

Verify vault integrity and test search:
```bash
python3 ingest.py stats
python3 ingest.py search "FTS5"
```

### 2. Launch the Local WebUI

- **Detached background start (macOS double-click supported):**
  ```bash
  ./start.command
  # Or specify a custom port:
  PORT=5200 ./start.command
  ```
- **Foreground start:**
  ```bash
  python3 server.py
  # Or explicitly specify port and vault root:
  python3 server.py --port 5136 --root ~/Documents/local-article-vault
  ```

Open `http://127.0.0.1:5136/` (or your custom `PORT`) in your browser.

### 3. Common CLI Commands

```bash
# Atomically rebuild SQLite FTS5 and catalog.json
python3 build_index.py

# Full-text search (English, CJK, substring fallback, status/tag/source filters)
python3 ingest.py search "SQLite"
python3 ingest.py search "檢索" --status 待讀 --tag FTS5

# Update article reading status and applied note (backs up meta.json before writing)
python3 ingest.py status welcome-local-article-vault 已讀 --note "Verified locally"

# Audit vault integrity and print statistics (add --json for machine-readable output)
python3 ingest.py stats
```

## Configuration & Environment Variables

All environment variables are optional and fall back to safe defaults:

| Variable | Default | Description |
| --- | --- | --- |
| `ARTICLE_VAULT_HOME` | Script directory | Default vault root directory for CLI and server `--root` (e.g., `~/Documents/local-article-vault`) |
| `PORT` | `5136` | Local WebUI listening port and CLI output link port (always bound to `127.0.0.1`) |
| `ARTICLE_VAULT_DEFAULT_AUTHOR` | `未知作者` | Default author name when creating a manual note without an author in WebUI |
| `ARTICLE_VAULT_CHECK_URL_SCRIPT` | Built-in stdlib guard | Optional path to a custom external URL safety check script (exit `0` allows, non-zero blocks) |
| `ARTICLE_VAULT_SCRAPLING_PYTHON` | Current Python | Path to a dedicated `.venv/bin/python` if `scrapling` is installed in an isolated virtualenv |

## Privacy & Local-First Security

- **100% Local Data Ownership**: Zero telemetry, zero cloud sync lock-in, and zero required third-party APIs. Your `articles/` folder contains plain Markdown and JSON files that you can back up, version-control, or grep directly.
- **Safe Derived Index**: `data/index.sqlite` and `data/catalog.json` are strictly derived artifacts opened in read-only mode (`mode=ro`) during search and rebuilt atomically in a single transaction.
- **Backup Before Mutate**: Updates via CLI or WebUI automatically copy existing files to `backups/` and use atomic `os.replace` swaps with rollback on error.
- **Hardened Loopback Server**: Strictly bound to `127.0.0.1` with `Host`/`Origin` validation, SSRF IP/scheme/redirect blocking, raster-only magic-byte verification, and strict CSP on archived HTML snapshots.

## AI Agent `/save` Skill Integration

This repository includes a cross-host agent skill template at [skill/save/SKILL.md](skill/save/SKILL.md):

1. Place this repository in your preferred local directory (e.g., `~/Documents/local-article-vault`) or set `export ARTICLE_VAULT_HOME="$HOME/Documents/local-article-vault"`.
2. Copy or symlink `skill/save/` into your AI Agent's skills directory.
3. Invoke `/save <public-url-or-note>` in your agent session to automatically:
   - Validate URL safety via `web_capture.run_check_url`
   - Fetch the public webpage or YouTube chapter transcript
   - Write a structured Traditional Chinese summary (`zh-tw.md`)
   - Ingest via `ingest.py add`, rebuild SQLite FTS5, and return a direct `http://127.0.0.1:5136/#<slug>` link

## Running Automated Tests

All tests execute inside isolated `tempfile.TemporaryDirectory()` sandboxes on ephemeral ports (`port=0`), leaving your repository untouched:

```bash
# 1. Syntax check
python3 -m py_compile library_core.py build_index.py ingest.py server.py web_capture.py tests/test_library.py

# 2. Full unit & integration test suite
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tests -v
```

## License

This project is licensed under the [MIT License](LICENSE).
