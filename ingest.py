#!/usr/bin/env python3
"""Local Article Vault（本機文章收藏庫）CLI 收錄、狀態更新、全文搜尋與統計工具。"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import sys
from collections import Counter
from pathlib import Path
from typing import Any

from build_index import build_index, scan_articles
from library_core import (
    ROOT,
    SAFE_IMAGE_EXTENSIONS,
    SAFE_IMAGE_MIME_TYPES,
    VALID_SOURCE_TYPES,
    VALID_STATUSES,
    atomic_write_bytes,
    atomic_write_json,
    atomic_write_text,
    backup_file,
    search_articles,
    sha256_file,
    today_str,
    validate_slug,
)


def _resolve_web_port() -> int:
    """讀取環境變數 PORT（預設 5136），用於顯示本機閱讀連結。"""
    raw = os.environ.get("PORT", "").strip()
    if raw.isdigit() and 1 <= int(raw) <= 65535:
        return int(raw)
    return 5136


WEB_PORT = _resolve_web_port()


def parse_tags(raw_tags: list[str] | None) -> list[str]:
    tags: list[str] = []
    if not raw_tags:
        return tags
    for entry in raw_tags:
        for part in entry.replace("，", ",").split(","):
            t = part.strip()
            if t and t not in tags:
                tags.append(t)
    return tags


def next_article_id(root: Path, slug: str) -> str:
    """若已有同 slug 保留原 id，否則產生 art-XXX 流水號。"""
    meta_path = root / "articles" / slug / "meta.json"
    if meta_path.is_file():
        try:
            existing = json.loads(meta_path.read_text(encoding="utf-8"))
            if isinstance(existing.get("id"), str) and existing["id"].strip():
                return existing["id"].strip()
        except Exception:
            pass
    max_num = 0
    articles_dir = root / "articles"
    if articles_dir.is_dir():
        for entry in articles_dir.iterdir():
            mp = entry / "meta.json"
            if mp.is_file():
                try:
                    m = json.loads(mp.read_text(encoding="utf-8"))
                    aid = str(m.get("id", ""))
                    if aid.startswith("art-") and aid[4:].isdigit():
                        max_num = max(max_num, int(aid[4:]))
                except Exception:
                    continue
    return f"art-{max_num + 1:03d}"


def cmd_add(args: argparse.Namespace) -> int:
    root = args.root.resolve()
    try:
        slug = validate_slug(args.slug)
    except ValueError as exc:
        sys.stderr.write(f"錯誤：{exc}\n")
        return 2

    # 所有輸入檢查一律在建立任何目錄之前完成，避免失敗遺留空夾
    source_file = Path(args.source_file).expanduser().resolve()
    zh_file = Path(args.zh_file).expanduser().resolve()
    if not source_file.is_file():
        sys.stderr.write(f"錯誤：找不到原文檔：{source_file}\n")
        return 2
    if not zh_file.is_file():
        sys.stderr.write(f"錯誤：找不到繁中解析檔：{zh_file}\n")
        return 2

    try:
        source_text = source_file.read_text(encoding="utf-8")
        zh_text = zh_file.read_text(encoding="utf-8")
    except (UnicodeDecodeError, OSError) as exc:
        sys.stderr.write(f"錯誤：無法以 UTF-8 讀取原文或繁中解析檔：{exc}\n")
        return 2
    if not source_text.strip() or not zh_text.strip():
        sys.stderr.write("錯誤：原文檔或繁中解析檔內容不可為空\n")
        return 2

    validated_assets: list[Path] = []
    for raw_asset in args.asset or []:
        src_asset = Path(raw_asset).expanduser().resolve()
        if not src_asset.is_file():
            sys.stderr.write(f"錯誤：找不到附圖檔案：{src_asset}\n")
            return 2
        if src_asset.suffix.lower() not in SAFE_IMAGE_MIME_TYPES:
            sys.stderr.write(
                f"錯誤：附圖副檔名不允許：{src_asset.name}（僅支援 {', '.join(SAFE_IMAGE_EXTENSIONS)}）\n"
            )
            return 2
        validated_assets.append(src_asset)

    raw_html_src: Path | None = None
    if args.raw_html:
        raw_html_src = Path(args.raw_html).expanduser().resolve()
        if not raw_html_src.is_file():
            sys.stderr.write(f"錯誤：找不到 raw.html 檔案：{raw_html_src}\n")
            return 2

    article_dir = root / "articles" / slug
    backups_dir = root / "backups"
    backup_logs: list[str] = []
    has_existing_meta = (article_dir / "meta.json").is_file()

    if article_dir.exists() and has_existing_meta:
        if not args.update:
            sys.stderr.write(
                f"錯誤：文章 {slug} 已存在（{article_dir}）；預設拒絕覆蓋，如需更新請明確加上 --update。\n"
            )
            return 2
        for fname in ("meta.json", "source.md", "zh-tw.md", "raw.html"):
            target = article_dir / fname
            bk = backup_file(target, backups_dir=backups_dir, label=slug)
            if bk:
                backup_logs.append(f"{fname} -> {bk[0].name} (原 sha256={bk[1][:12]})")
    else:
        # 新目錄或先前未完成之無 meta.json 殘留目錄，允許繼續完成寫入
        article_dir.mkdir(parents=True, exist_ok=True)

    assets_dir = article_dir / "assets"
    assets_dir.mkdir(parents=True, exist_ok=True)

    existing_assets: list[str] = []
    if args.update and has_existing_meta:
        try:
            old_meta = json.loads((article_dir / "meta.json").read_text(encoding="utf-8"))
            if isinstance(old_meta.get("assets"), list):
                existing_assets = [str(a) for a in old_meta["assets"]]
        except Exception:
            existing_assets = []

    asset_rel_paths: list[str] = list(existing_assets)
    for src_asset in validated_assets:
        dst_asset = assets_dir / src_asset.name
        if dst_asset.is_file() and args.update:
            backup_file(dst_asset, backups_dir=backups_dir, label=f"{slug}-asset")
        shutil.copy2(src_asset, dst_asset)
        rel = f"assets/{src_asset.name}"
        if rel not in asset_rel_paths:
            asset_rel_paths.append(rel)

    if raw_html_src is not None:
        shutil.copy2(raw_html_src, article_dir / "raw.html")

    tags = parse_tags(args.tags) or ["未分類"]
    meta: dict[str, Any] = {
        "id": args.id or next_article_id(root, slug),
        "slug": slug,
        "title_zh": args.title_zh.strip(),
        "title_orig": (args.title_orig or args.title_zh).strip(),
        "author": (args.author or "未知作者").strip(),
        "source_type": args.source_type,
        "source_url": (args.url or "").strip(),
        "published_at": (args.published_at or today_str()).strip(),
        "saved_at": (args.saved_at or today_str()).strip(),
        "tags": tags,
        "status": args.status,
        "applied_note": (args.applied_note or "").strip(),
        "assets": asset_rel_paths,
        "original_local_source": (args.original_local_source or str(source_file)).strip(),
    }
    if args.offline_ref:
        meta["offline_ref"] = args.offline_ref.strip()

    src_sha = atomic_write_text(article_dir / "source.md", source_text)
    zh_sha = atomic_write_text(article_dir / "zh-tw.md", zh_text)
    meta_sha = atomic_write_json(article_dir / "meta.json", meta)

    idx_result = build_index(root)
    web_port = _resolve_web_port()
    print(f"已收錄：{slug}（{meta['title_zh']}）")
    if backup_logs:
        print("  既有檔已備份：" + "; ".join(backup_logs))
    print(f"  meta.json sha256={meta_sha[:12]} | source.md sha256={src_sha[:12]} | zh-tw.md sha256={zh_sha[:12]}")
    print(f"  索引已重建：共 {idx_result['article_count']} 篇")
    print(f"  本機閱讀連結：http://127.0.0.1:{web_port}/#{slug}")
    return 0


def cmd_status(args: argparse.Namespace) -> int:
    root = args.root.resolve()
    try:
        slug = validate_slug(args.slug)
    except ValueError as exc:
        sys.stderr.write(f"錯誤：{exc}\n")
        return 2

    meta_path = root / "articles" / slug / "meta.json"
    if not meta_path.is_file():
        sys.stderr.write(f"錯誤：找不到文章 {slug}（{meta_path}）\n")
        return 1

    try:
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError, OSError) as exc:
        sys.stderr.write(f"錯誤：文章 meta.json 損壞或無法以 UTF-8 讀取：{exc}\n")
        return 1
    if not isinstance(meta, dict):
        sys.stderr.write("錯誤：文章 meta.json 格式必須為 JSON 物件\n")
        return 1

    # 寫入前先驗證整庫健康，避免他篇損壞造成半套寫入
    _records, scan_errors, _warnings = scan_articles(root)
    if scan_errors:
        sys.stderr.write(
            "錯誤：文章庫完整性檢查失敗，未寫入變更：\n"
            + "\n".join(f"  - {e}" for e in scan_errors)
            + "\n"
        )
        return 1

    original_bytes = meta_path.read_bytes()
    bk = backup_file(meta_path, backups_dir=root / "backups", label=slug)
    old_sha = bk[1] if bk else sha256_file(meta_path)

    old_status = meta.get("status", "")
    meta["status"] = args.status
    if args.note is not None:
        meta["applied_note"] = args.note.strip()

    new_sha = atomic_write_json(meta_path, meta)
    try:
        idx_result = build_index(root)
    except Exception as exc:
        atomic_write_bytes(meta_path, original_bytes)
        sys.stderr.write(f"錯誤：索引重建失敗，已回滾原狀：{exc}\n")
        return 1
    print(
        f"狀態已更新：{slug}（{old_status} → {meta['status']}）\n"
        f"  meta.json sha256：{old_sha[:12]} → {new_sha[:12]}\n"
        f"  備份：{bk[0] if bk else '無'}\n"
        f"  索引已更新：共 {idx_result['article_count']} 篇"
    )
    return 0


def cmd_search(args: argparse.Namespace) -> int:
    root = args.root.resolve()
    db_path = root / "data" / "index.sqlite"
    if not db_path.is_file():
        sys.stderr.write(f"錯誤：找不到索引檔 {db_path}，請先執行 python3 build_index.py\n")
        return 1

    results = search_articles(
        db_path=db_path,
        q=args.query,
        status=args.status or "",
        tag=args.tag or "",
        source_type=args.source_type or "",
        limit=args.limit,
    )
    if args.json:
        print(json.dumps({"query": args.query, "count": len(results), "articles": results}, ensure_ascii=False, indent=2))
        return 0

    web_port = _resolve_web_port()
    print(f"搜尋「{args.query}」：共命中 {len(results)} 篇")
    for idx, item in enumerate(results, 1):
        tags_str = ", ".join(item["tags"])
        print(f"{idx:2d}. [{item['status']}] {item['title_zh']} ({item['slug']})")
        print(f"    作者：{item['author']}｜日期：{item['published_at']}｜標籤：{tags_str}")
        if item.get("excerpt"):
            print(f"    片段：{item['excerpt'][:140]}")
        print(f"    連結：http://127.0.0.1:{web_port}/#{item['slug']}")
    return 0


def cmd_stats(args: argparse.Namespace) -> int:
    root = args.root.resolve()
    records, errors, warnings = scan_articles(root)
    db_path = root / "data" / "index.sqlite"
    catalog_path = root / "data" / "catalog.json"

    status_counts = Counter(r["meta"]["status"] for r in records)
    source_counts = Counter(r["meta"]["source_type"] for r in records)
    tag_counts = Counter(t for r in records for t in r["meta"]["tags"])
    total_assets = sum(len(r["meta"]["assets"]) for r in records)
    raw_html_count = sum(1 for r in records if r["has_raw_html"])

    index_count = None
    index_ok = False
    if db_path.is_file():
        try:
            from library_core import open_db_ro

            con = open_db_ro(db_path)
            try:
                index_count = con.execute("SELECT COUNT(*) FROM articles").fetchone()[0]
                fts_count = con.execute("SELECT COUNT(*) FROM articles_fts").fetchone()[0]
                index_ok = index_count == len(records) and fts_count == len(records)
            finally:
                con.close()
        except Exception as exc:
            errors.append(f"SQLite 索引讀取失敗：{exc}")
    else:
        errors.append("缺少 data/index.sqlite（請執行 python3 build_index.py）")

    if not catalog_path.is_file():
        errors.append("缺少 data/catalog.json（請執行 python3 build_index.py）")

    payload = {
        "total_articles": len(records),
        "status_counts": {s: status_counts.get(s, 0) for s in VALID_STATUSES},
        "source_type_counts": {s: source_counts.get(s, 0) for s in VALID_SOURCE_TYPES},
        "tag_counts": dict(sorted(tag_counts.items(), key=lambda kv: (-kv[1], kv[0]))),
        "total_assets": total_assets,
        "raw_html_count": raw_html_count,
        "index_ready": index_ok,
        "index_article_count": index_count,
        "integrity_ok": len(errors) == 0 and index_ok,
        "warnings": warnings,
        "errors": errors,
    }

    if args.json:
        print(json.dumps(payload, ensure_ascii=False, indent=2))
    else:
        print(f"文章收藏庫統計（總篇數：{payload['total_articles']} 篇｜附圖：{total_assets} 張｜原頁 HTML：{raw_html_count} 份）")
        print("\n[狀態分布]")
        for s in VALID_STATUSES:
            print(f"  - {s}：{payload['status_counts'][s]}")
        print("\n[來源類型]")
        for s in VALID_SOURCE_TYPES:
            c = payload["source_type_counts"][s]
            if c:
                print(f"  - {s}：{c}")
        print("\n[標籤計數]")
        for tag, cnt in payload["tag_counts"].items():
            print(f"  - {tag}：{cnt}")
        print("\n[完整性檢查]")
        if warnings:
            print("  WARNINGS：")
            for w in warnings:
                print(f"    - {w}")
        if payload["integrity_ok"]:
            print(f"  OK：所有 {len(records)} 篇文章檔案完整，SQLite FTS5 與 catalog.json 同步（{index_count} 筆）。")
        else:
            print("  FAILED：")
            for err in errors:
                print(f"    - {err}")
    return 0 if payload["integrity_ok"] else 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Local Article Vault 文章收藏庫 CLI 工具")
    parser.add_argument(
        "--root",
        type=Path,
        default=ROOT,
        help="專案根目錄（預設讀取 ARTICLE_VAULT_HOME 或本腳本所在目錄）",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_add = sub.add_parser("add", help="新增（或 --update 更新）一篇文章並重建索引")
    p_add.add_argument("--slug", required=True, help="文章 slug（小寫英數與連字號）")
    p_add.add_argument("--title-zh", required=True, help="繁體中文標題")
    p_add.add_argument("--title-orig", default="", help="原文標題（省略則同繁中標題）")
    p_add.add_argument("--source-file", required=True, help="原文 Markdown 檔路徑")
    p_add.add_argument("--zh-file", required=True, help="繁體中文深度解析檔路徑")
    p_add.add_argument("--url", default="", help="原文連結")
    p_add.add_argument("--author", default="未知作者", help="作者名稱")
    p_add.add_argument("--source-type", choices=VALID_SOURCE_TYPES, default="web_guide", help="來源類型")
    p_add.add_argument("--published-at", default="", help="發布日期 YYYY-MM-DD")
    p_add.add_argument("--saved-at", default="", help="收錄日期 YYYY-MM-DD")
    p_add.add_argument("--tags", action="append", help="標籤（逗號分隔，可重複傳入）")
    p_add.add_argument("--status", choices=VALID_STATUSES, default="待讀", help="消化狀態")
    p_add.add_argument("--applied-note", default="", help="與本機工具／專案的落地關聯")
    p_add.add_argument("--offline-ref", default="", help="本機離線完整大檔參考路徑（選填）")
    p_add.add_argument("--original-local-source", default="", help="來源備查路徑")
    p_add.add_argument("--raw-html", default="", help="可選：原文完整 HTML 檔路徑")
    p_add.add_argument("--asset", action="append", help="附圖檔案路徑（可重複多次）")
    p_add.add_argument("--id", default="", help="自訂文章 ID（省略自動編號）")
    p_add.add_argument("--update", action="store_true", help="允許更新既有 slug（會先備份舊檔）")
    p_add.set_defaults(func=cmd_add)

    p_status = sub.add_parser("status", help="更新文章消化狀態並重建索引")
    p_status.add_argument("slug", help="文章 slug")
    p_status.add_argument("status", choices=VALID_STATUSES, help="新狀態")
    p_status.add_argument("--note", default=None, help="同步更新 applied_note（選填）")
    p_status.set_defaults(func=cmd_status)

    p_search = sub.add_parser("search", help="以 SQLite FTS5 全文搜尋文章")
    p_search.add_argument("query", help="搜尋關鍵字（支援中英文）")
    p_search.add_argument("--status", choices=VALID_STATUSES, default=None, help="篩選狀態")
    p_search.add_argument("--tag", default=None, help="篩選標籤")
    p_search.add_argument("--source-type", choices=VALID_SOURCE_TYPES, default=None, help="篩選來源類型")
    p_search.add_argument("--limit", type=int, default=50, help="最多顯示筆數")
    p_search.add_argument("--json", action="store_true", help="輸出 JSON")
    p_search.set_defaults(func=cmd_search)

    p_stats = sub.add_parser("stats", help="輸出文章統計與完整性檢查結果")
    p_stats.add_argument("--json", action="store_true", help="輸出 JSON")
    p_stats.set_defaults(func=cmd_stats)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
