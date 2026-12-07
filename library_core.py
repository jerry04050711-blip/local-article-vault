#!/usr/bin/env python3
"""Local Article Vault（本機文章收藏庫）核心共用模組（僅使用 Python 3 標準庫）。

統一管理路徑偵測（支援 ARTICLE_VAULT_HOME）、Schema 驗證、安全備份、原子寫入、中英文 FTS5 分詞與查詢。
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def resolve_vault_root() -> Path:
    """優先讀取環境變數 ARTICLE_VAULT_HOME，未設定時自動採用本腳本所在目錄。"""
    env_home = os.environ.get("ARTICLE_VAULT_HOME", "").strip()
    if env_home:
        return Path(env_home).expanduser().resolve()
    return Path(__file__).resolve().parent


ROOT = resolve_vault_root()
ARTICLES_DIR = ROOT / "articles"
DATA_DIR = ROOT / "data"
BACKUPS_DIR = ROOT / "backups"
DB_PATH = DATA_DIR / "index.sqlite"
CATALOG_PATH = DATA_DIR / "catalog.json"

VALID_SOURCE_TYPES = ("x_article", "x_post", "web_guide", "github", "youtube", "note")
VALID_STATUSES = ("待讀", "已讀", "待落地", "已落地", "純參考")

# 僅允許安全光柵圖片（明確排除 .svg/.html/.js 等可執行或腳本型檔案）
SAFE_IMAGE_MIME_TYPES = {
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".webp": "image/webp",
    ".gif": "image/gif",
}
SAFE_IMAGE_EXTENSIONS = tuple(SAFE_IMAGE_MIME_TYPES.keys())

REQUIRED_META_FIELDS = (
    "id",
    "slug",
    "title_zh",
    "title_orig",
    "author",
    "source_type",
    "source_url",
    "published_at",
    "saved_at",
    "tags",
    "status",
    "applied_note",
    "assets",
    "original_local_source",
)

SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,120}$")
CJK_RUN_RE = re.compile(r"[\u3400-\u4dbf\u4e00-\u9fff\uf900-\ufaff]+")
WORD_RUN_RE = re.compile(r"[A-Za-z0-9_]+")
TOKEN_EXTRACT_RE = re.compile(
    r"[\u3400-\u4dbf\u4e00-\u9fff\uf900-\ufaff]+|[A-Za-z0-9_]+"
)


def now_iso() -> str:
    """回傳帶本地時區的 ISO 8601 時間字串。"""
    return datetime.now().astimezone().isoformat(timespec="seconds")


def today_str() -> str:
    """回傳今日 YYYY-MM-DD。"""
    return datetime.now().astimezone().strftime("%Y-%m-%d")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def validate_slug(slug: str) -> str:
    """驗證 slug 格式，嚴防路徑穿越。"""
    if not isinstance(slug, str) or not SLUG_RE.match(slug):
        raise ValueError(
            f"無效的 slug：{slug!r}（僅允許小寫英數與連字號，且不可含路徑符號）"
        )
    return slug


def is_within_dir(base_dir: Path, target: Path) -> bool:
    """驗證 target 經 resolve()（含解除 symlink）後仍嚴格位於 base_dir 內。"""
    base_resolved = base_dir.resolve()
    target_resolved = target.resolve()
    try:
        target_resolved.relative_to(base_resolved)
        return True
    except ValueError:
        return False


def safe_subpath(base_dir: Path, rel_path: str) -> Path:
    """驗證相對路徑不會逃逸出 base_dir。"""
    if not rel_path or rel_path.startswith("/") or "\\" in rel_path:
        raise ValueError(f"非法相對路徑：{rel_path!r}")
    base_resolved = base_dir.resolve()
    target = (base_resolved / rel_path).resolve()
    try:
        target.relative_to(base_resolved)
    except ValueError as exc:
        raise ValueError(f"路徑穿越被拒：{rel_path!r}") from exc
    return target


def backup_file(path: Path, backups_dir: Path | None = None, label: str = "") -> tuple[Path, str] | None:
    """若目標檔案已存在，先備份至 backups/ 並回傳 (備份路徑, 原檔 SHA256)。"""
    if not path.is_file():
        return None
    bdir = backups_dir or (path.resolve().parent / "backups")
    bdir.mkdir(parents=True, exist_ok=True)
    ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    prefix = f"{ts}-{label}-" if label else f"{ts}-"
    dst = bdir / f"{prefix}{path.name}"
    seq = 1
    while dst.exists():
        dst = bdir / f"{prefix}{seq}-{path.name}"
        seq += 1
    old_hash = sha256_file(path)
    shutil.copy2(path, dst)
    return dst, old_hash


def atomic_write_bytes(path: Path, data: bytes) -> str:
    """以暫存檔 + os.replace 進行原子寫入（不呼叫刪檔 API），回傳寫入後 SHA256。"""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.parent / f".{path.name}.tmp.{os.getpid()}"
    with tmp.open("wb") as fh:
        fh.write(data)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, path)
    return sha256_bytes(data)


def atomic_write_text(path: Path, text: str) -> str:
    return atomic_write_bytes(path, text.encode("utf-8"))


def atomic_write_json(path: Path, payload: Any) -> str:
    text = json.dumps(payload, ensure_ascii=False, indent=2) + "\n"
    return atomic_write_text(path, text)


def validate_meta(meta: dict[str, Any], article_dir: Path | None = None) -> list[str]:
    """檢查文章 meta.json schema 與對應檔案完整性，回傳錯誤訊息清單。"""
    errors: list[str] = []
    if not isinstance(meta, dict):
        return ["meta.json 必須為 JSON 物件"]

    for field in REQUIRED_META_FIELDS:
        if field not in meta:
            errors.append(f"缺少必填欄位：{field}")

    slug = meta.get("slug")
    try:
        validate_slug(slug)
    except ValueError as exc:
        errors.append(str(exc))

    if article_dir is not None and isinstance(slug, str) and article_dir.name != slug:
        errors.append(f"目錄名稱 ({article_dir.name}) 與 meta.slug ({slug}) 不符")

    for str_field in ("id", "title_zh", "title_orig", "author", "published_at", "saved_at"):
        val = meta.get(str_field)
        if not isinstance(val, str) or not val.strip():
            errors.append(f"欄位 {str_field} 必須為非空字串")

    for opt_str in ("source_url", "applied_note", "original_local_source"):
        val = meta.get(opt_str)
        if not isinstance(val, str):
            errors.append(f"欄位 {opt_str} 必須為字串")

    if "offline_ref" in meta and meta["offline_ref"] is not None:
        if not isinstance(meta["offline_ref"], str):
            errors.append("欄位 offline_ref 若提供必須為字串")

    source_type = meta.get("source_type")
    if source_type not in VALID_SOURCE_TYPES:
        errors.append(
            f"無效的 source_type：{source_type!r}（允許：{', '.join(VALID_SOURCE_TYPES)}）"
        )

    status = meta.get("status")
    if status not in VALID_STATUSES:
        errors.append(
            f"無效的 status：{status!r}（允許：{', '.join(VALID_STATUSES)}）"
        )

    tags = meta.get("tags")
    if not isinstance(tags, list) or not all(isinstance(t, str) and t.strip() for t in tags):
        errors.append("欄位 tags 必須為非空字串陣列")

    assets = meta.get("assets")
    if not isinstance(assets, list) or not all(isinstance(a, str) for a in assets):
        errors.append("欄位 assets 必須為字串陣列")
    elif article_dir is not None:
        for rel in assets:
            try:
                asset_path = safe_subpath(article_dir, rel)
            except ValueError as exc:
                errors.append(f"附圖路徑不安全：{exc}")
                continue
            if asset_path.suffix.lower() not in SAFE_IMAGE_MIME_TYPES:
                errors.append(f"附圖副檔名不在安全白名單內：{rel}")
                continue
            if not asset_path.is_file():
                errors.append(f"附圖檔案不存在：{rel}")

    if article_dir is not None:
        for req_md in ("source.md", "zh-tw.md"):
            p = article_dir / req_md
            if not p.is_file():
                errors.append(f"缺少必要檔案：{req_md}")
                continue
            try:
                content = p.read_text(encoding="utf-8")
            except (UnicodeDecodeError, OSError) as exc:
                errors.append(f"必要檔案無法以 UTF-8 讀取：{req_md}（{exc}）")
                continue
            if not content.strip():
                errors.append(f"必要檔案內容為空：{req_md}")

    return errors


def extract_tldr(zh_md: str, max_len: int = 240) -> str:
    """從 zh-tw.md 抽出「一句話核心總結」或首段正文作為摘要。"""
    lines = zh_md.splitlines()
    in_tldr = False
    collected: list[str] = []
    for line in lines:
        s = line.strip()
        if s.startswith("## "):
            if in_tldr:
                break
            if any(k in s for k in ("一句話", "總結", "TL;DR", "摘要")):
                in_tldr = True
                continue
        elif in_tldr:
            if not s:
                if collected:
                    break
                continue
            if s.startswith("#"):
                break
            collected.append(re.sub(r"\*\*(.*?)\*\*", r"\1", s))
    if not collected:
        for line in lines:
            s = line.strip()
            if not s or s.startswith("#") or s.startswith("- **") or s.startswith(">"):
                continue
            collected.append(re.sub(r"\*\*(.*?)\*\*", r"\1", s))
            if len(" ".join(collected)) >= max_len:
                break
    summary = " ".join(collected).strip()
    if len(summary) > max_len:
        summary = summary[: max_len - 1].rstrip() + "…"
    return summary


def tokenize_for_fts(text: str) -> str:
    """將中英文文字轉為 FTS5 unicode61 可精準檢索的詞序列。

    - 英數字詞彙完整保留（支援完整詞與前綴匹配）。
    - 連續中文段落同時切出單字（unigram）與雙字（bigram），讓任何中文關鍵字與子字串皆可由 FTS5 精準命中。
    """
    if not text:
        return ""
    tokens: list[str] = []
    for match in TOKEN_EXTRACT_RE.finditer(text):
        seg = match.group(0)
        if CJK_RUN_RE.fullmatch(seg):
            n = len(seg)
            # 保留單字，讓單字查詢可命中
            tokens.extend(seg)
            # 產生雙字 bigram，大幅提升多字中文詞的精準度與 BM25 區分力
            if n >= 2:
                tokens.extend(seg[i : i + 2] for i in range(n - 1))
        else:
            tokens.append(seg)
    return " ".join(tokens)


def build_fts_query(raw_query: str) -> str:
    """把使用者輸入安全轉換為 SQLite FTS5 MATCH 查詢式（不拋語法錯）。"""
    if not raw_query or not raw_query.strip():
        return ""
    clauses: list[str] = []
    for match in TOKEN_EXTRACT_RE.finditer(raw_query.strip()):
        seg = match.group(0)
        if CJK_RUN_RE.fullmatch(seg):
            n = len(seg)
            if n == 1:
                clauses.append(f'"{seg}"')
            else:
                bigrams = [f'"{seg[i : i + 2]}"' for i in range(n - 1)]
                clauses.append("(" + " AND ".join(bigrams) + ")")
        else:
            safe_word = seg.replace('"', "")
            if safe_word:
                clauses.append(f'"{safe_word}"*')
    return " AND ".join(clauses)


def make_excerpt(text: str, query: str, radius: int = 75) -> str:
    """從正文擷取包含關鍵字的精簡片段。"""
    clean = re.sub(r"\s+", " ", text or "").strip()
    if not clean:
        return ""
    if not query:
        return clean[: radius * 2] + ("…" if len(clean) > radius * 2 else "")
    terms = [m.group(0) for m in TOKEN_EXTRACT_RE.finditer(query)]
    lower = clean.lower()
    hit_pos = -1
    for term in terms:
        pos = lower.find(term.lower())
        if pos != -1:
            hit_pos = pos
            break
    if hit_pos == -1:
        return clean[: radius * 2] + ("…" if len(clean) > radius * 2 else "")
    start = max(0, hit_pos - radius)
    end = min(len(clean), hit_pos + radius + 30)
    prefix = "…" if start > 0 else ""
    suffix = "…" if end < len(clean) else ""
    return prefix + clean[start:end].strip() + suffix


def open_db_ro(db_path: Path) -> sqlite3.Connection:
    """以唯讀模式開啟 SQLite 索引（不建立寫入鎖）。"""
    uri = f"file:{db_path.resolve()}?mode=ro"
    con = sqlite3.connect(uri, uri=True, check_same_thread=False)
    con.row_factory = sqlite3.Row
    return con


def row_to_summary_dict(row: sqlite3.Row, query: str = "") -> dict[str, Any]:
    tags = json.loads(row["tags_json"])
    assets = json.loads(row["assets_json"])
    summary = row["summary_zh"] or ""
    excerpt = ""
    if query:
        zh = row["zh_tw_md"] if "zh_tw_md" in row.keys() else ""
        src = row["source_md"] if "source_md" in row.keys() else ""
        zh_exc = make_excerpt(zh, query)
        # 若繁中解析沒直接包含原字串，改從原文抽片段
        terms = [m.group(0).lower() for m in TOKEN_EXTRACT_RE.finditer(query)]
        if zh and any(t in zh.lower() for t in terms):
            excerpt = zh_exc
        elif src and any(t in src.lower() for t in terms):
            excerpt = make_excerpt(src, query)
        else:
            excerpt = summary
    return {
        "id": row["id"],
        "slug": row["slug"],
        "title_zh": row["title_zh"],
        "title_orig": row["title_orig"],
        "author": row["author"],
        "source_type": row["source_type"],
        "source_url": row["source_url"],
        "published_at": row["published_at"],
        "saved_at": row["saved_at"],
        "tags": tags,
        "status": row["status"],
        "applied_note": row["applied_note"],
        "assets": assets,
        "offline_ref": row["offline_ref"] or "",
        "original_local_source": row["original_local_source"],
        "has_raw_html": bool(row["has_raw_html"]),
        "summary_zh": summary,
        "excerpt": excerpt or summary,
        "word_count_source": row["word_count_source"],
        "word_count_zh": row["word_count_zh"],
    }


def search_articles(
    db_path: Path,
    q: str = "",
    status: str = "",
    tag: str = "",
    source_type: str = "",
    limit: int = 200,
) -> list[dict[str, Any]]:
    """使用 SQLite FTS5 全文檢索並支援多條件篩選。"""
    q_clean = (q or "").strip()
    status_clean = (status or "").strip()
    tag_clean = (tag or "").strip()
    source_clean = (source_type or "").strip()

    filters: list[str] = []
    params: list[Any] = []

    if status_clean:
        filters.append("a.status = ?")
        params.append(status_clean)
    if source_clean:
        filters.append("a.source_type = ?")
        params.append(source_clean)

    con = open_db_ro(db_path)
    try:
        rows: list[sqlite3.Row] = []
        if q_clean:
            fts_expr = build_fts_query(q_clean)
            if fts_expr:
                where_parts = ["articles_fts MATCH ?"] + filters
                sql = (
                    "SELECT a.*, bm25(articles_fts, 10.0, 8.0, 4.0, 6.0, 5.0, 3.0, 2.0) AS rank "
                    "FROM articles_fts "
                    "JOIN articles a ON a.slug = articles_fts.slug "
                    f"WHERE {' AND '.join(where_parts)} "
                    "ORDER BY rank ASC, a.published_at DESC, a.slug ASC "
                    "LIMIT ?"
                )
                rows = con.execute(sql, [fts_expr, *params, limit]).fetchall()

            # 若使用者查詢含純符號或 FTS 無命中，做一次安全的子字串後備比對
            if not rows:
                like_pat = f"%{q_clean}%"
                where_parts = [
                    "(a.title_zh LIKE ? OR a.title_orig LIKE ? OR a.author LIKE ? "
                    "OR a.tags_json LIKE ? OR a.applied_note LIKE ? "
                    "OR a.zh_tw_md LIKE ? OR a.source_md LIKE ?)"
                ] + filters
                sql = (
                    "SELECT a.* FROM articles a "
                    f"WHERE {' AND '.join(where_parts)} "
                    "ORDER BY a.published_at DESC, a.slug ASC "
                    "LIMIT ?"
                )
                rows = con.execute(sql, [like_pat] * 7 + params + [limit]).fetchall()
        else:
            where_sql = f"WHERE {' AND '.join(filters)}" if filters else ""
            sql = (
                f"SELECT a.* FROM articles a {where_sql} "
                "ORDER BY a.published_at DESC, a.saved_at DESC, a.slug ASC "
                "LIMIT ?"
            )
            rows = con.execute(sql, [*params, limit]).fetchall()

        results: list[dict[str, Any]] = []
        for row in rows:
            item = row_to_summary_dict(row, query=q_clean)
            if tag_clean and tag_clean not in item["tags"]:
                continue
            results.append(item)
        return results
    finally:
        con.close()
