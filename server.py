#!/usr/bin/env python3
"""Local Article Vault（本機文章收藏庫）WebUI 伺服器。

只綁定 127.0.0.1，預設埠 5136（可透過 --port 或 PORT 環境變數調整）。
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable
from urllib.parse import parse_qs, unquote, urlparse

from build_index import build_index, scan_articles
from library_core import (
    ROOT,
    SAFE_IMAGE_MIME_TYPES,
    VALID_SOURCE_TYPES,
    VALID_STATUSES,
    atomic_write_json,
    backup_file,
    is_within_dir,
    open_db_ro,
    safe_subpath,
    search_articles,
    validate_slug,
)
from web_capture import (
    CaptureError,
    build_enrich_prompt,
    create_manual_article,
    edit_existing_article,
    fetch_and_ingest_url,
)

HOST = "127.0.0.1"
PORT = 5136
MAX_JSON_BODY = 65536
MAX_UPLOAD_JSON_BODY = 28 * 1024 * 1024  # 28 MB（支援 Base64 光柵圖片上傳）


def _default_port() -> int:
    raw = os.environ.get("PORT", "").strip()
    if raw.isdigit() and 1 <= int(raw) <= 65535:
        return int(raw)
    return PORT


STATIC_FILES = {
    "/static/app.css": ("app.css", "text/css; charset=utf-8"),
    "/static/app.js": ("app.js", "text/javascript; charset=utf-8"),
}

SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Content-Security-Policy": (
        "default-src 'self'; img-src 'self' data:; style-src 'self'; "
        "script-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
    ),
}

RAW_HTML_SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Content-Security-Policy": (
        "default-src 'none'; img-src 'self' data:; style-src 'unsafe-inline'; "
        "base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
    ),
}

# 僅允許安全光柵圖片（明確排除 .svg/.html/.js）
ALLOWED_IMAGE_TYPES = SAFE_IMAGE_MIME_TYPES


def asset_version(web_dir: Path) -> str:
    """計算靜態資源內容雜湊（前 10 碼），供 ?v= 快取破壞使用。"""
    digest = hashlib.sha256()
    for fname, _ in STATIC_FILES.values():
        fpath = web_dir / fname
        if fpath.is_file():
            digest.update(fpath.read_bytes())
    return digest.hexdigest()[:10]


def has_traversal_pattern(raw_path: str) -> bool:
    """檢查原始或解碼路徑是否包含路徑穿越特徵。"""
    lowered = raw_path.lower()
    if ".." in raw_path or "%2e" in lowered or "%5c" in lowered or "\\" in raw_path:
        return True
    decoded = unquote(raw_path)
    if ".." in decoded or "\\" in decoded or "\x00" in decoded:
        return True
    return False


class ArticleLibraryServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(
        self,
        server_address: tuple[str, int],
        root: Path = ROOT,
        url_checker: Callable[[str], tuple[bool, str]] | None = None,
        page_fetcher: Callable[[str], dict[str, Any]] | None = None,
        image_fetcher: Callable[[str], bytes | None] | None = None,
        youtube_fetcher: Callable[[str], dict[str, Any]] | None = None,
    ):
        self.lib_root = Path(root).resolve()
        self.web_dir = self.lib_root / "web"
        self.articles_dir = self.lib_root / "articles"
        self.data_dir = self.lib_root / "data"
        self.db_path = self.data_dir / "index.sqlite"
        self.catalog_path = self.data_dir / "catalog.json"
        self.write_lock = threading.Lock()
        self.url_checker = url_checker
        self.page_fetcher = page_fetcher
        self.image_fetcher = image_fetcher
        self.youtube_fetcher = youtube_fetcher
        super().__init__(server_address, LibraryHandler)


class LibraryHandler(BaseHTTPRequestHandler):
    server_version = "LocalArticleVault/1.0"
    protocol_version = "HTTP/1.1"
    server: ArticleLibraryServer

    def log_message(self, fmt: str, *args: Any) -> None:
        sys.stderr.write("%s %s\n" % (self.log_date_time_string(), fmt % args))

    def send_body(
        self,
        status: int,
        body: bytes,
        content_type: str,
        cache: str = "no-store",
        headers: dict[str, str] | None = None,
    ) -> None:
        if status >= 400:
            self.close_connection = True
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", cache)
        if status >= 400:
            self.send_header("Connection", "close")
        for key, value in (headers or SECURITY_HEADERS).items():
            self.send_header(key, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def send_json(self, status: int, payload: dict[str, Any]) -> None:
        data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_body(status, data, "application/json; charset=utf-8")

    def _is_valid_host(self) -> bool:
        """防 DNS Rebinding：驗證 Host 標頭只允許本機 127.0.0.1 / localhost。"""
        host = (self.headers.get("Host") or "").strip().lower()
        port = self.server.server_port
        allowed = {
            f"127.0.0.1:{port}",
            f"localhost:{port}",
            "127.0.0.1",
            "localhost",
        }
        return host in allowed

    def _is_valid_origin(self) -> bool:
        """防跨站 POST：若有帶 Origin 標頭，必須為本機同源。"""
        origin = (self.headers.get("Origin") or "").strip().lower()
        if not origin:
            return True
        port = self.server.server_port
        allowed = {
            f"http://127.0.0.1:{port}",
            f"http://localhost:{port}",
        }
        return origin in allowed

    def _index_status(self) -> tuple[bool, int]:
        if not self.server.db_path.is_file():
            return False, 0
        try:
            con = open_db_ro(self.server.db_path)
            try:
                cnt = con.execute("SELECT COUNT(*) FROM articles").fetchone()[0]
                return True, int(cnt)
            finally:
                con.close()
        except Exception:
            return False, 0

    def _load_catalog_meta(self) -> dict[str, Any]:
        if self.server.catalog_path.is_file():
            try:
                return json.loads(self.server.catalog_path.read_text(encoding="utf-8"))
            except Exception:
                pass
        return {
            "article_count": 0,
            "valid_statuses": list(VALID_STATUSES),
            "valid_source_types": list(VALID_SOURCE_TYPES),
            "status_counts": {s: 0 for s in VALID_STATUSES},
            "source_type_counts": {s: 0 for s in VALID_SOURCE_TYPES},
            "tag_counts": {},
        }

    def _handle_get_or_head(self) -> None:
        if not self._is_valid_host():
            return self.send_json(403, {"ok": False, "error": "forbidden host"})

        raw_url = self.path
        parsed = urlparse(raw_url)
        raw_path = parsed.path

        if has_traversal_pattern(raw_path):
            return self.send_json(403, {"ok": False, "error": "forbidden path"})

        path = unquote(raw_path)

        # 首頁與靜態資源
        if path in ("/", "/index.html"):
            idx = self.server.web_dir / "index.html"
            if not idx.is_file():
                return self.send_json(503, {"ok": False, "error": "缺少 web/index.html"})
            html = idx.read_text(encoding="utf-8").replace(
                "{{V}}", asset_version(self.server.web_dir)
            )
            return self.send_body(200, html.encode("utf-8"), "text/html; charset=utf-8")

        if path in STATIC_FILES:
            fname, ctype = STATIC_FILES[path]
            fpath = self.server.web_dir / fname
            if not fpath.is_file():
                return self.send_json(404, {"ok": False, "error": f"找不到 {fname}"})
            cache = "public, max-age=31536000, immutable" if "?v=" in raw_url else "no-cache"
            return self.send_body(200, fpath.read_bytes(), ctype, cache=cache)

        if path == "/favicon.ico":
            return self.send_body(204, b"", "image/x-icon")

        # API: 健康檢查
        if path == "/api/health":
            index_ready, article_count = self._index_status()
            return self.send_json(
                200,
                {
                    "ok": True,
                    "tool": "文章收藏庫",
                    "port": self.server.server_port,
                    "article_count": article_count,
                    "index_ready": index_ready,
                },
            )

        # API: 目錄摘要
        if path == "/api/catalog":
            if not self.server.catalog_path.is_file():
                return self.send_json(
                    503, {"ok": False, "error": "索引尚未建立，請先執行 python3 build_index.py"}
                )
            return self.send_body(
                200,
                self.server.catalog_path.read_bytes(),
                "application/json; charset=utf-8",
            )

        # API: 文章列表與 FTS5 搜尋
        if path == "/api/articles":
            index_ready, total_count = self._index_status()
            if not index_ready:
                return self.send_json(
                    503, {"ok": False, "error": "索引尚未建立，請先執行 python3 build_index.py"}
                )
            qs = parse_qs(parsed.query)
            q = (qs.get("q") or [""])[0]
            status = (qs.get("status") or [""])[0]
            tag = (qs.get("tag") or [""])[0]
            source_type = (qs.get("source_type") or [""])[0]

            items = search_articles(
                db_path=self.server.db_path,
                q=q,
                status=status,
                tag=tag,
                source_type=source_type,
            )
            cat = self._load_catalog_meta()
            return self.send_json(
                200,
                {
                    "ok": True,
                    "query": q,
                    "count": len(items),
                    "total_count": total_count,
                    "valid_statuses": cat.get("valid_statuses", list(VALID_STATUSES)),
                    "valid_source_types": cat.get("valid_source_types", list(VALID_SOURCE_TYPES)),
                    "status_counts": cat.get("status_counts", {}),
                    "source_type_counts": cat.get("source_type_counts", {}),
                    "tag_counts": cat.get("tag_counts", {}),
                    "articles": items,
                },
            )

        # API: 單篇文章詳情
        if path.startswith("/api/articles/"):
            rest = path[len("/api/articles/") :]
            if "/" in rest:
                return self.send_json(404, {"ok": False, "error": "not found"})
            try:
                slug = validate_slug(rest)
            except ValueError:
                return self.send_json(404, {"ok": False, "error": "invalid slug"})
            art_dir = self.server.articles_dir / slug
            if art_dir.is_symlink() or art_dir.exists():
                if not is_within_dir(self.server.articles_dir, art_dir):
                    return self.send_json(403, {"ok": False, "error": "forbidden article path"})
            meta_path = art_dir / "meta.json"
            src_path = art_dir / "source.md"
            zh_path = art_dir / "zh-tw.md"
            for p in (meta_path, src_path, zh_path):
                if p.is_symlink() or p.exists():
                    if not is_within_dir(self.server.articles_dir, p):
                        return self.send_json(403, {"ok": False, "error": "forbidden article path"})
            if not (meta_path.is_file() and src_path.is_file() and zh_path.is_file()):
                return self.send_json(404, {"ok": False, "error": "article not found"})
            try:
                meta = json.loads(meta_path.read_text(encoding="utf-8"))
            except (json.JSONDecodeError, UnicodeDecodeError, OSError):
                return self.send_json(500, {"ok": False, "error": "文章 meta.json 損壞或無法以 UTF-8 讀取"})
            if not isinstance(meta, dict):
                return self.send_json(500, {"ok": False, "error": "文章 meta.json 格式必須為 JSON 物件"})
            raw_assets = meta.get("assets", [])
            if not isinstance(raw_assets, list) or not all(isinstance(rel, str) for rel in raw_assets):
                return self.send_json(500, {"ok": False, "error": "文章 meta.json 的 assets 欄位格式錯誤"})
            try:
                source_md = src_path.read_text(encoding="utf-8")
                zh_tw_md = zh_path.read_text(encoding="utf-8")
            except (UnicodeDecodeError, OSError):
                return self.send_json(500, {"ok": False, "error": "文章正文無法以 UTF-8 讀取"})
            assets = [
                {
                    "path": rel,
                    "name": Path(rel).name,
                    "url": f"/assets/{slug}/{Path(rel).name}",
                }
                for rel in raw_assets
            ]
            return self.send_json(
                200,
                {
                    "ok": True,
                    "meta": meta,
                    "source_md": source_md,
                    "zh_tw_md": zh_tw_md,
                    "has_raw_html": (art_dir / "raw.html").is_file(),
                    "raw_url": f"/raw/{slug}" if (art_dir / "raw.html").is_file() else "",
                    "assets": assets,
                    "local_dir": str(art_dir),
                    "enrich_prompt": build_enrich_prompt(slug, meta, art_dir),
                },
            )

        # 附圖存取：/assets/<slug>/<filename>
        if path.startswith("/assets/"):
            rest = path[len("/assets/") :]
            parts = rest.split("/")
            if len(parts) != 2:
                return self.send_json(403, {"ok": False, "error": "forbidden asset path"})
            slug_raw, filename = parts
            try:
                slug = validate_slug(slug_raw)
            except ValueError:
                return self.send_json(403, {"ok": False, "error": "invalid slug"})
            if not filename or "/" in filename or "\\" in filename or ".." in filename:
                return self.send_json(403, {"ok": False, "error": "invalid asset filename"})
            art_dir = self.server.articles_dir / slug
            if art_dir.is_symlink() or art_dir.exists():
                if not is_within_dir(self.server.articles_dir, art_dir):
                    return self.send_json(403, {"ok": False, "error": "forbidden asset path"})
            assets_root = art_dir / "assets"
            if assets_root.is_symlink() or assets_root.exists():
                if not is_within_dir(self.server.articles_dir, assets_root):
                    return self.send_json(403, {"ok": False, "error": "forbidden asset path"})
            if not assets_root.is_dir():
                return self.send_json(404, {"ok": False, "error": "asset not found"})
            try:
                target = safe_subpath(assets_root, filename)
            except ValueError:
                return self.send_json(403, {"ok": False, "error": "forbidden asset path"})
            if not is_within_dir(self.server.articles_dir, target):
                return self.send_json(403, {"ok": False, "error": "forbidden asset path"})
            if not target.is_file():
                return self.send_json(404, {"ok": False, "error": "asset not found"})
            ext = target.suffix.lower()
            ctype = ALLOWED_IMAGE_TYPES.get(ext)
            if not ctype:
                return self.send_json(404, {"ok": False, "error": "unsupported asset type"})
            return self.send_body(
                200,
                target.read_bytes(),
                ctype,
                cache="public, max-age=86400",
            )

        # 原文 HTML 快照：/raw/<slug>
        if path.startswith("/raw/"):
            rest = path[len("/raw/") :]
            if "/" in rest:
                return self.send_json(403, {"ok": False, "error": "forbidden raw path"})
            try:
                slug = validate_slug(rest)
            except ValueError:
                return self.send_json(403, {"ok": False, "error": "invalid slug"})
            art_dir = self.server.articles_dir / slug
            if art_dir.is_symlink() or art_dir.exists():
                if not is_within_dir(self.server.articles_dir, art_dir):
                    return self.send_json(403, {"ok": False, "error": "forbidden raw path"})
            raw_file = art_dir / "raw.html"
            if raw_file.is_symlink() or raw_file.exists():
                if not (
                    is_within_dir(self.server.articles_dir, raw_file)
                    and is_within_dir(art_dir, raw_file)
                ):
                    return self.send_json(403, {"ok": False, "error": "forbidden raw path"})
            if not raw_file.is_file():
                return self.send_json(404, {"ok": False, "error": "raw.html not found"})
            return self.send_body(
                200,
                raw_file.read_bytes(),
                "text/html; charset=utf-8",
                cache="no-cache",
                headers=RAW_HTML_SECURITY_HEADERS,
            )

        return self.send_json(404, {"ok": False, "error": "not found"})

    def do_GET(self) -> None:
        try:
            self._handle_get_or_head()
        except Exception:
            self.send_json(500, {"ok": False, "error": "伺服器內部錯誤"})

    do_HEAD = do_GET

    def do_POST(self) -> None:
        try:
            self._handle_post()
        except Exception:
            self.send_json(500, {"ok": False, "error": "伺服器內部錯誤"})

    def _read_json_body(self, max_bytes: int) -> dict[str, Any] | None:
        """驗證 Content-Type、Content-Length 並讀取解析 JSON 物件；失敗時直接回應錯誤並回傳 None。"""
        ctype = (self.headers.get("Content-Type") or "").split(";", 1)[0].strip().lower()
        if ctype != "application/json":
            self.send_json(
                415, {"ok": False, "error": "Content-Type 必須為 application/json"}
            )
            return None

        try:
            length = int(self.headers.get("Content-Length") or "0")
        except ValueError:
            self.send_json(400, {"ok": False, "error": "invalid Content-Length"})
            return None
        if length <= 0 or length > max_bytes:
            self.send_json(400, {"ok": False, "error": "invalid body size"})
            return None

        try:
            body = json.loads(self.rfile.read(length).decode("utf-8"))
        except Exception:
            self.send_json(400, {"ok": False, "error": "無效的 JSON 格式"})
            return None

        if not isinstance(body, dict):
            self.send_json(400, {"ok": False, "error": "JSON 主體必須為物件"})
            return None
        return body

    def _send_capture_error(self, exc: CaptureError) -> None:
        payload: dict[str, Any] = {"ok": False, "error": exc.message}
        if exc.details is not None:
            payload["details"] = exc.details
        self.send_json(exc.status_code, payload)

    def _handle_post(self) -> None:
        if not self._is_valid_host():
            return self.send_json(403, {"ok": False, "error": "forbidden host"})
        if not self._is_valid_origin():
            return self.send_json(403, {"ok": False, "error": "forbidden origin"})

        # 僅允許 127.0.0.1 本機呼叫
        client_ip = self.client_address[0]
        if client_ip not in ("127.0.0.1", "::1"):
            return self.send_json(403, {"ok": False, "error": "localhost only"})

        parsed = urlparse(self.path)
        if has_traversal_pattern(parsed.path):
            return self.send_json(403, {"ok": False, "error": "forbidden path"})
        path = unquote(parsed.path)

        # 端點 1：POST /api/articles/fetch-url（網址自動安全擷取入庫）
        if path == "/api/articles/fetch-url":
            body = self._read_json_body(MAX_JSON_BODY)
            if body is None:
                return
            try:
                with self.server.write_lock:
                    result = fetch_and_ingest_url(
                        root=self.server.lib_root,
                        body=body,
                        url_checker=self.server.url_checker,
                        page_fetcher=self.server.page_fetcher,
                        image_fetcher=self.server.image_fetcher,
                        youtube_fetcher=self.server.youtube_fetcher,
                    )
            except CaptureError as exc:
                return self._send_capture_error(exc)
            return self.send_json(201, result)

        # 端點 2：POST /api/articles（手動新增文章／筆記＋光柵附圖）
        if path == "/api/articles":
            body = self._read_json_body(MAX_UPLOAD_JSON_BODY)
            if body is None:
                return
            try:
                with self.server.write_lock:
                    result = create_manual_article(root=self.server.lib_root, body=body)
            except CaptureError as exc:
                return self._send_capture_error(exc)
            return self.send_json(201, result)

        # 端點 3：POST /api/articles/<slug>/edit（編輯既有文章＋追加光柵附圖）
        if path.startswith("/api/articles/") and path.endswith("/edit"):
            slug_raw = path[len("/api/articles/") : -len("/edit")]
            if "/" in slug_raw:
                return self.send_json(404, {"ok": False, "error": "not found"})
            try:
                slug = validate_slug(slug_raw)
            except ValueError:
                return self.send_json(400, {"ok": False, "error": "invalid slug"})
            body = self._read_json_body(MAX_UPLOAD_JSON_BODY)
            if body is None:
                return
            try:
                with self.server.write_lock:
                    result = edit_existing_article(
                        root=self.server.lib_root, slug=slug, body=body
                    )
            except CaptureError as exc:
                return self._send_capture_error(exc)
            return self.send_json(200, result)

        # 端點 4：POST /api/articles/<slug>/status（既有狀態／落地備註快捷更新）
        if not (path.startswith("/api/articles/") and path.endswith("/status")):
            return self.send_json(404, {"ok": False, "error": "not found"})

        slug_raw = path[len("/api/articles/") : -len("/status")]
        if "/" in slug_raw:
            return self.send_json(404, {"ok": False, "error": "not found"})
        try:
            slug = validate_slug(slug_raw)
        except ValueError:
            return self.send_json(400, {"ok": False, "error": "invalid slug"})

        body = self._read_json_body(MAX_JSON_BODY)
        if body is None:
            return

        new_status = body.get("status")
        if new_status is not None and new_status not in VALID_STATUSES:
            return self.send_json(
                400,
                {
                    "ok": False,
                    "error": f"無效的狀態：{new_status!r}（允許：{', '.join(VALID_STATUSES)}）",
                },
            )
        new_note = body.get("applied_note")
        if new_note is not None and not isinstance(new_note, str):
            return self.send_json(400, {"ok": False, "error": "applied_note 必須為字串"})
        if new_status is None and new_note is None:
            return self.send_json(400, {"ok": False, "error": "請至少提供 status 或 applied_note"})

        art_dir = self.server.articles_dir / slug
        meta_path = art_dir / "meta.json"
        for p in (art_dir, meta_path):
            if p.is_symlink() or p.exists():
                if not is_within_dir(self.server.articles_dir, p):
                    return self.send_json(403, {"ok": False, "error": "forbidden article path"})
        if not meta_path.is_file():
            return self.send_json(404, {"ok": False, "error": "article not found"})

        with self.server.write_lock:
            try:
                meta = json.loads(meta_path.read_text(encoding="utf-8"))
            except (json.JSONDecodeError, UnicodeDecodeError, OSError):
                return self.send_json(500, {"ok": False, "error": "文章 meta.json 損壞或無法以 UTF-8 讀取"})
            if not isinstance(meta, dict):
                return self.send_json(500, {"ok": False, "error": "文章 meta.json 格式必須為 JSON 物件"})

            # 寫入前先驗證整庫健康，避免遇其他篇損壞造成半套寫入與索引脫鉤
            _records, scan_errors, _warnings = scan_articles(self.server.lib_root)
            if scan_errors:
                return self.send_json(
                    500,
                    {
                        "ok": False,
                        "error": "文章庫完整性檢查失敗，未寫入變更",
                        "details": scan_errors,
                    },
                )

            original_bytes = meta_path.read_bytes()
            bk = backup_file(meta_path, backups_dir=self.server.lib_root / "backups", label=slug)
            if new_status is not None:
                meta["status"] = new_status
            if new_note is not None:
                meta["applied_note"] = new_note.strip()
            new_sha = atomic_write_json(meta_path, meta)
            try:
                idx_result = build_index(self.server.lib_root)
            except Exception as exc:
                from library_core import atomic_write_bytes

                atomic_write_bytes(meta_path, original_bytes)
                return self.send_json(
                    500,
                    {"ok": False, "error": f"索引重建失敗，已回滾原狀：{exc}"},
                )

        return self.send_json(
            200,
            {
                "ok": True,
                "meta": meta,
                "meta_sha256": new_sha,
                "backup": str(bk[0].name) if bk else "",
                "status_counts": idx_result["status_counts"],
            },
        )

    def _refuse(self) -> None:
        if not self._is_valid_host():
            return self.send_json(403, {"ok": False, "error": "forbidden host"})
        self.close_connection = True
        self.send_response(405)
        self.send_header("Allow", "GET, HEAD, POST")
        self.send_header("Content-Length", "0")
        self.send_header("Connection", "close")
        for key, value in SECURITY_HEADERS.items():
            self.send_header(key, value)
        self.end_headers()

    do_PUT = do_PATCH = do_DELETE = do_OPTIONS = _refuse


def create_server(
    port: int = PORT,
    root: Path = ROOT,
    url_checker: Callable[[str], tuple[bool, str]] | None = None,
    page_fetcher: Callable[[str], dict[str, Any]] | None = None,
    image_fetcher: Callable[[str], bytes | None] | None = None,
    youtube_fetcher: Callable[[str], dict[str, Any]] | None = None,
) -> ArticleLibraryServer:
    return ArticleLibraryServer(
        (HOST, port),
        root=root,
        url_checker=url_checker,
        page_fetcher=page_fetcher,
        image_fetcher=image_fetcher,
        youtube_fetcher=youtube_fetcher,
    )


def main(argv: list[str] | None = None) -> int:
    default_port = _default_port()
    parser = argparse.ArgumentParser(description="Local Article Vault 本機 WebUI 伺服器（127.0.0.1）")
    parser.add_argument(
        "--port",
        type=int,
        default=default_port,
        help=f"監聽埠號（預設讀取 PORT 環境變數，否則為 {PORT}）",
    )
    parser.add_argument(
        "--root",
        type=Path,
        default=ROOT,
        help="專案根目錄（預設讀取 ARTICLE_VAULT_HOME 或本腳本所在目錄）",
    )
    args = parser.parse_args(argv)

    root = args.root.resolve()
    (root / "articles").mkdir(parents=True, exist_ok=True)
    if not (root / "data" / "index.sqlite").is_file() or not (root / "data" / "catalog.json").is_file():
        build_index(root)

    server = create_server(port=args.port, root=root)
    print(
        f"文章收藏庫 WebUI：http://{HOST}:{server.server_port}/（Ctrl+C 結束）",
        flush=True,
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
