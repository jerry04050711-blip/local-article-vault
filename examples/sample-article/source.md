# Welcome to Local Article Vault: Local-First Archiving & SQLite FTS5

- Source URL: https://example.com/welcome-local-article-vault
- Author: Local Article Vault Contributors
- Published: 2026-01-15

---

## Why Archive Articles Locally?

Web pages disappear, move behind paywalls, or silently change over time. Storing curated technical guides, research threads, and video transcripts as plain UTF-8 Markdown files on your own disk ensures your knowledge base stays readable, searchable, and portable for decades.

## Core Design Principles

1. **Plain Files as Source of Truth**: Every article lives in `articles/<slug>/` with `meta.json`, `source.md`, `zh-tw.md`, optional `raw.html`, and local raster images in `assets/`.
2. **Derived Search Index**: `data/index.sqlite` (SQLite FTS5) and `data/catalog.json` are rebuilt atomically from the plain files—never the other way around.
3. **Zero Runtime Dependencies**: Only Python 3 standard library and vanilla HTML/CSS/JS are required to run the full CLI and local WebUI.
4. **Defense in Depth**: All writes create backups before atomic replacement; the HTTP server binds exclusively to `127.0.0.1`, validates `Host`/`Origin` headers against DNS rebinding, and enforces strict raster-only asset whitelists.

## How Bilingual FTS5 Search Works

SQLite's `unicode61` tokenizer works well for English words, but CJK text does not separate words with spaces. Local Article Vault preprocesses text into:

- Full English alphanumeric tokens (supporting prefix search via `word*`).
- CJK unigrams and overlapping bigrams so queries like `全文檢索` or `礦物配色` rank accurately with BM25.

| Feature | Implementation |
| --- | --- |
| Full-text Search | SQLite FTS5 + BM25 field weighting |
| Safe Writes | Backup to `backups/` + atomic `os.replace` |
| Web Rendering | Custom XSS-hardened Markdown renderer |
| Media Support | Optional `yt-dlp` YouTube chapters & subtitles |

```bash
python3 build_index.py
python3 ingest.py search "FTS5"
```
