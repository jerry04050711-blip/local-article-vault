#!/usr/bin/env python3
"""文章收藏庫索引建置腳本。

掃描 articles/*/meta.json、source.md、zh-tw.md，以交易原子重建：
1. data/index.sqlite（articles 主表 + articles_fts SQLite FTS5 全文索引）
2. data/catalog.json（前端快速篩選與統計目錄）
"""
from __future__ import annotations

import argparse
import json
import sqlite3
import sys
from collections import Counter
from pathlib import Path
from typing import Any

from library_core import (
    ROOT,
    VALID_SOURCE_TYPES,
    VALID_STATUSES,
    atomic_write_bytes,
    extract_tldr,
    sha256_bytes,
    tokenize_for_fts,
    validate_meta,
)

SCHEMA_VERSION = "1.0"


def _is_orphan_empty_dir(entry: Path) -> bool:
    """判斷是否為未完成殘留空目錄（無 meta.json、無任何實體檔案）。"""
    if (entry / "meta.json").exists():
        return False
    for p in entry.rglob("*"):
        if p.is_file():
            return False
    return True


def scan_articles(root: Path) -> tuple[list[dict[str, Any]], list[str], list[str]]:
    """掃描並驗證 articles/ 下所有文章，回傳 (records, errors, warnings)。"""
    articles_dir = root / "articles"
    if not articles_dir.is_dir():
        return [], [f"找不到文章目錄：{articles_dir}"], []

    records: list[dict[str, Any]] = []
    errors: list[str] = []
    warnings: list[str] = []
    seen_ids: set[str] = set()

    for entry in sorted(articles_dir.iterdir(), key=lambda p: p.name):
        if not entry.is_dir() or entry.name.startswith("."):
            continue
        meta_path = entry / "meta.json"
        if not meta_path.is_file():
            if _is_orphan_empty_dir(entry):
                warnings.append(f"{entry.name}: 偵測到無 meta.json 的殘留空目錄，已略過")
                continue
            errors.append(f"{entry.name}: 缺少 meta.json")
            continue
        try:
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, UnicodeDecodeError, OSError) as exc:
            errors.append(f"{entry.name}: meta.json 讀取或解析失敗：{exc}")
            continue

        item_errors = validate_meta(meta, article_dir=entry)
        if item_errors:
            for err in item_errors:
                errors.append(f"{entry.name}: {err}")
            continue

        art_id = meta["id"]
        if art_id in seen_ids:
            errors.append(f"{entry.name}: 重複的文章 id ({art_id})")
            continue
        seen_ids.add(art_id)

        try:
            source_md = (entry / "source.md").read_text(encoding="utf-8")
            zh_tw_md = (entry / "zh-tw.md").read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError) as exc:
            errors.append(f"{entry.name}: 文章正文無法以 UTF-8 讀取：{exc}")
            continue
        has_raw_html = (entry / "raw.html").is_file()
        summary_zh = extract_tldr(zh_tw_md)

        records.append(
            {
                "meta": meta,
                "source_md": source_md,
                "zh_tw_md": zh_tw_md,
                "has_raw_html": has_raw_html,
                "summary_zh": summary_zh,
                "word_count_source": len(source_md.strip()),
                "word_count_zh": len(zh_tw_md.strip()),
            }
        )

    return records, errors, warnings


def collect_articles(root: Path) -> tuple[list[dict[str, Any]], list[str]]:
    """相容介面：掃描並驗證 articles/ 下所有文章，回傳 (records, errors)。"""
    records, errors, _warnings = scan_articles(root)
    return records, errors


def build_index(root: Path = ROOT) -> dict[str, Any]:
    """原子重建 data/index.sqlite 與確定性 data/catalog.json，回傳建置統計。"""
    root = Path(root).resolve()
    data_dir = root / "data"
    data_dir.mkdir(parents=True, exist_ok=True)
    db_path = data_dir / "index.sqlite"
    catalog_path = data_dir / "catalog.json"

    records, errors, warnings = scan_articles(root)
    for w in warnings:
        sys.stderr.write(f"警告：{w}\n")
    if errors:
        raise ValueError("文章完整性檢查失敗：\n" + "\n".join(f"  - {e}" for e in errors))

    # 依文章最新日期決定確定性時間標記，避免重複建索引造成無意義 diff
    latest_saved_at = max(
        (
            str(r["meta"].get("updated_at") or r["meta"].get("saved_at") or r["meta"].get("published_at") or "")
            for r in records
        ),
        default="",
    )
    generated_at = latest_saved_at

    # 先在記憶體組裝確定性 catalog.json 位元組，並於 SQLite 交易提交前寫入以保持兩者一致
    sorted_records = sorted(
        records,
        key=lambda r: (r["meta"]["published_at"], r["meta"]["saved_at"], r["meta"]["slug"]),
        reverse=True,
    )
    status_counter = Counter(r["meta"]["status"] for r in sorted_records)
    source_counter = Counter(r["meta"]["source_type"] for r in sorted_records)
    tag_counter = Counter(t for r in sorted_records for t in r["meta"]["tags"])

    catalog_articles = []
    for rec in sorted_records:
        m = rec["meta"]
        catalog_articles.append(
            {
                "id": m["id"],
                "slug": m["slug"],
                "title_zh": m["title_zh"],
                "title_orig": m["title_orig"],
                "author": m["author"],
                "source_type": m["source_type"],
                "source_url": m["source_url"],
                "published_at": m["published_at"],
                "saved_at": m["saved_at"],
                "tags": m["tags"],
                "status": m["status"],
                "applied_note": m["applied_note"],
                "assets": m["assets"],
                "offline_ref": m.get("offline_ref") or "",
                "original_local_source": m["original_local_source"],
                "has_raw_html": rec["has_raw_html"],
                "summary_zh": rec["summary_zh"],
                "word_count_source": rec["word_count_source"],
                "word_count_zh": rec["word_count_zh"],
            }
        )

    catalog_payload = {
        "schema_version": SCHEMA_VERSION,
        "generated_at": generated_at,
        "latest_saved_at": latest_saved_at,
        "article_count": len(catalog_articles),
        "valid_statuses": list(VALID_STATUSES),
        "valid_source_types": list(VALID_SOURCE_TYPES),
        "status_counts": {s: status_counter.get(s, 0) for s in VALID_STATUSES},
        "source_type_counts": {s: source_counter.get(s, 0) for s in VALID_SOURCE_TYPES},
        "tag_counts": dict(sorted(tag_counter.items(), key=lambda kv: (-kv[1], kv[0]))),
        "articles": catalog_articles,
    }
    new_catalog_bytes = (json.dumps(catalog_payload, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    prev_catalog_bytes = catalog_path.read_bytes() if catalog_path.is_file() else None
    catalog_unchanged = prev_catalog_bytes == new_catalog_bytes
    catalog_written = False

    # 使用單一交易原子重建表內容；在 commit 前先完成 catalog.json 寫入，失敗即 rollback 不脫鉤
    con = sqlite3.connect(str(db_path))
    try:
        con.execute("PRAGMA journal_mode = WAL")
        con.execute("PRAGMA synchronous = NORMAL")
        con.execute("BEGIN IMMEDIATE")

        con.execute(
            """
            CREATE TABLE IF NOT EXISTS index_meta (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            )
            """
        )
        con.execute(
            """
            CREATE TABLE IF NOT EXISTS articles (
                id TEXT NOT NULL UNIQUE,
                slug TEXT PRIMARY KEY,
                title_zh TEXT NOT NULL,
                title_orig TEXT NOT NULL,
                author TEXT NOT NULL,
                source_type TEXT NOT NULL,
                source_url TEXT NOT NULL,
                published_at TEXT NOT NULL,
                saved_at TEXT NOT NULL,
                tags_json TEXT NOT NULL,
                status TEXT NOT NULL,
                applied_note TEXT NOT NULL,
                assets_json TEXT NOT NULL,
                offline_ref TEXT NOT NULL,
                original_local_source TEXT NOT NULL,
                has_raw_html INTEGER NOT NULL DEFAULT 0,
                summary_zh TEXT NOT NULL,
                source_md TEXT NOT NULL,
                zh_tw_md TEXT NOT NULL,
                word_count_source INTEGER NOT NULL DEFAULT 0,
                word_count_zh INTEGER NOT NULL DEFAULT 0
            )
            """
        )
        con.execute(
            """
            CREATE VIRTUAL TABLE IF NOT EXISTS articles_fts USING fts5(
                slug UNINDEXED,
                title_zh,
                title_orig,
                author,
                tags,
                applied_note,
                zh_tw_md,
                source_md,
                tokenize='unicode61'
            )
            """
        )

        con.execute("DELETE FROM articles")
        con.execute("DELETE FROM articles_fts")
        con.execute("DELETE FROM index_meta")

        for rec in records:
            m = rec["meta"]
            tags_json = json.dumps(m["tags"], ensure_ascii=False)
            assets_json = json.dumps(m["assets"], ensure_ascii=False)
            offline_ref = m.get("offline_ref") or ""

            con.execute(
                """
                INSERT INTO articles (
                    id, slug, title_zh, title_orig, author, source_type, source_url,
                    published_at, saved_at, tags_json, status, applied_note, assets_json,
                    offline_ref, original_local_source, has_raw_html, summary_zh,
                    source_md, zh_tw_md, word_count_source, word_count_zh
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    m["id"],
                    m["slug"],
                    m["title_zh"],
                    m["title_orig"],
                    m["author"],
                    m["source_type"],
                    m["source_url"],
                    m["published_at"],
                    m["saved_at"],
                    tags_json,
                    m["status"],
                    m["applied_note"],
                    assets_json,
                    offline_ref,
                    m["original_local_source"],
                    1 if rec["has_raw_html"] else 0,
                    rec["summary_zh"],
                    rec["source_md"],
                    rec["zh_tw_md"],
                    rec["word_count_source"],
                    rec["word_count_zh"],
                ),
            )

            con.execute(
                """
                INSERT INTO articles_fts (
                    slug, title_zh, title_orig, author, tags, applied_note, zh_tw_md, source_md
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    m["slug"],
                    tokenize_for_fts(m["title_zh"]),
                    tokenize_for_fts(m["title_orig"]),
                    tokenize_for_fts(m["author"]),
                    tokenize_for_fts(" ".join(m["tags"])),
                    tokenize_for_fts(m["applied_note"]),
                    tokenize_for_fts(rec["zh_tw_md"]),
                    tokenize_for_fts(rec["source_md"]),
                ),
            )

        con.executemany(
            "INSERT INTO index_meta (key, value) VALUES (?, ?)",
            [
                ("schema_version", SCHEMA_VERSION),
                ("generated_at", generated_at),
                ("article_count", str(len(records))),
            ],
        )

        if catalog_unchanged:
            catalog_sha = sha256_bytes(new_catalog_bytes)
        else:
            catalog_sha = atomic_write_bytes(catalog_path, new_catalog_bytes)
            catalog_written = True

        con.commit()
    except Exception:
        con.rollback()
        if catalog_written and prev_catalog_bytes is not None:
            try:
                atomic_write_bytes(catalog_path, prev_catalog_bytes)
            except Exception:
                pass
        raise
    finally:
        con.close()

    return {
        "article_count": len(catalog_articles),
        "db_path": str(db_path),
        "catalog_path": str(catalog_path),
        "catalog_sha256": catalog_sha,
        "catalog_unchanged": catalog_unchanged,
        "status_counts": catalog_payload["status_counts"],
        "generated_at": generated_at,
        "warnings": warnings,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="重建文章收藏庫 SQLite FTS5 與 catalog.json 索引")
    parser.add_argument(
        "--root",
        type=Path,
        default=ROOT,
        help="專案根目錄（預設讀取 ARTICLE_VAULT_HOME 或本腳本所在目錄）",
    )
    parser.add_argument("--json", action="store_true", help="以 JSON 格式輸出結果")
    args = parser.parse_args(argv)

    try:
        result = build_index(args.root)
    except Exception as exc:
        sys.stderr.write(f"錯誤：{exc}\n")
        return 1

    if args.json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        print(
            f"索引建置完成：共 {result['article_count']} 篇文章\n"
            f"  SQLite：{result['db_path']}\n"
            f"  Catalog：{result['catalog_path']} (sha256={result['catalog_sha256'][:12]})\n"
            f"  狀態分布：{json.dumps(result['status_counts'], ensure_ascii=False)}"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
