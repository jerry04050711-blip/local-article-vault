#!/usr/bin/env python3
"""Local Article Vault WebUI 安全擷取、手動收錄與線上編輯模組（純 Python 3 標準庫）。

提供：
1. 光柵圖片副檔名＋檔頭魔數驗證與檔名淨化（嚴格排除 SVG/HTML/JS）
2. 內建 SSRF 網址安全檢查（亦可透過環境變數接外部檢查腳本）
3. 公開網頁與附圖擷取（優先使用可選的 Scrapling，未安裝時安全回退至標準庫 urllib）
4. YouTube 公開影片章節與字幕擷取（透過可選的 yt-dlp）
5. 手動新增筆記／文章、網址自動抓取入庫、既有文章編輯＋追加附圖（事前備份與失敗回滾）
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import html
import importlib.util
import ipaddress
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request
from datetime import datetime
from html.parser import HTMLParser
from pathlib import Path
from typing import Any, Callable
from urllib.parse import parse_qs, urljoin, urlsplit

from build_index import build_index, scan_articles
from ingest import next_article_id
from library_core import (
    SAFE_IMAGE_EXTENSIONS,
    SAFE_IMAGE_MIME_TYPES,
    VALID_SOURCE_TYPES,
    VALID_STATUSES,
    atomic_write_bytes,
    atomic_write_json,
    atomic_write_text,
    is_within_dir,
    now_iso,
    today_str,
    validate_slug,
)

MAX_SINGLE_IMAGE_BYTES = 8 * 1024 * 1024  # 8 MB
MAX_TOTAL_UPLOAD_BYTES = 20 * 1024 * 1024  # 20 MB
MAX_MANUAL_IMAGES = 16
MAX_FETCH_IMAGES = 12
MAX_PAGE_BYTES = 10 * 1024 * 1024  # 10 MB
MAX_REDIRECTS = 5

ENV_CHECK_URL_SCRIPT = "ARTICLE_VAULT_CHECK_URL_SCRIPT"
ENV_SCRAPLING_PYTHON = "ARTICLE_VAULT_SCRAPLING_PYTHON"
ENV_DEFAULT_AUTHOR = "ARTICLE_VAULT_DEFAULT_AUTHOR"

URL_CHECKER_TIMEOUT = 10
PAGE_FETCH_TIMEOUT = 45
IMAGE_FETCH_TIMEOUT = 20
YTDLP_INFO_TIMEOUT = 30
YTDLP_SUBS_TIMEOUT = 45
MAX_YOUTUBE_DESC_CHARS = 4000

DEFAULT_HTTP_USER_AGENT = "LocalArticleVault/1.0 (+https://localhost)"

BLOCKED_EXACT_HOSTS = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "metadata.google.internal",
        "metadata",
    }
)
BLOCKED_HOST_SUFFIXES = (
    ".localhost",
    ".local",
    ".internal",
    ".home.arpa",
    ".lan",
)

YOUTUBE_HOSTS = frozenset(
    {
        "youtube.com",
        "www.youtube.com",
        "m.youtube.com",
        "music.youtube.com",
        "youtube-nocookie.com",
        "www.youtube-nocookie.com",
    }
)
YOUTUBE_SHORT_HOSTS = frozenset({"youtu.be", "www.youtu.be"})
YOUTUBE_SUBTITLE_LANG_PREFS = (
    "zh-TW",
    "zh-Hant",
    "zh-HK",
    "zh-Hans",
    "zh-CN",
    "zh",
    "en",
    "en-US",
    "en-GB",
)
_SUBTITLE_TIME_RE = re.compile(
    r"^\s*(?:(\d+):)?(\d{1,2}):(\d{2})[.,](\d{3})\s*-->\s*(?:(\d+):)?(\d{1,2}):(\d{2})[.,](\d{3})"
)
_INLINE_TAG_RE = re.compile(r"<[^>]+>")

LOGIN_WALL_HINTS = (
    "just a moment",
    "attention required",
    "verify you are human",
    "access denied",
    "enable javascript and cookies",
    "sign in to continue",
    "log in to continue",
    "please log in",
    "403 forbidden",
)

# 在可選 Scrapling Python 環境內執行的極簡頁面抓取腳本
_SCRAPLING_PAGE_SCRIPT = r"""
import base64, json, sys
url = sys.argv[1]
max_bytes = int(sys.argv[2])
try:
    from scrapling.fetchers import Fetcher
except Exception as exc:
    print(json.dumps({"ok": False, "error_kind": "env", "error": f"無法載入 Scrapling Fetcher：{exc}"}))
    sys.exit(0)
try:
    resp = Fetcher.get(url, timeout=30, retries=0)
except Exception as exc:
    print(json.dumps({"ok": False, "error_kind": "network", "error": f"抓取失敗：{exc}"}))
    sys.exit(0)

status = int(getattr(resp, "status", 0) or 0)
final_url = str(getattr(resp, "url", url) or url)
headers = getattr(resp, "headers", None) or {}
ctype = ""
if hasattr(headers, "items"):
    for k, v in headers.items():
        if str(k).lower() == "content-type":
            ctype = str(v)
            break
body = getattr(resp, "body", b"")
if isinstance(body, str):
    body = body.encode("utf-8", errors="replace")
elif not isinstance(body, (bytes, bytearray)):
    html_content = getattr(resp, "html_content", "") or ""
    body = str(html_content).encode("utf-8", errors="replace")
else:
    body = bytes(body)

if len(body) > max_bytes:
    body = body[:max_bytes]

print(json.dumps({
    "ok": True,
    "status": status,
    "final_url": final_url,
    "content_type": ctype,
    "body_b64": base64.b64encode(body).decode("ascii"),
}))
"""

# 在可選 Scrapling Python 環境內執行的單張圖片抓取腳本
_SCRAPLING_IMAGE_SCRIPT = r"""
import base64, json, sys
url = sys.argv[1]
max_bytes = int(sys.argv[2])
try:
    from scrapling.fetchers import Fetcher
    resp = Fetcher.get(url, timeout=15, retries=0)
except Exception as exc:
    print(json.dumps({"ok": False, "error": str(exc)}))
    sys.exit(0)

status = int(getattr(resp, "status", 0) or 0)
body = getattr(resp, "body", b"")
if isinstance(body, bytearray):
    body = bytes(body)
if status < 200 or status >= 300 or not isinstance(body, bytes):
    print(json.dumps({"ok": False, "error": f"HTTP {status}"}))
    sys.exit(0)
if len(body) == 0 or len(body) > max_bytes:
    print(json.dumps({"ok": False, "error": f"圖片大小不合法（{len(body)} bytes）"}))
    sys.exit(0)
print(json.dumps({"ok": True, "body_b64": base64.b64encode(body).decode("ascii")}))
"""


class CaptureError(Exception):
    """攜帶 HTTP 狀態碼與結構化訊息的可預期業務／驗證錯誤。"""

    def __init__(self, status_code: int, message: str, details: Any = None) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.message = message
        self.details = details


def _default_author() -> str:
    return os.environ.get(ENV_DEFAULT_AUTHOR, "").strip() or "未知作者"


def detect_raster_image_ext(data: bytes) -> str | None:
    """依檔案開頭魔數判斷是否為安全光柵圖片，回傳標準副檔名或 None。"""
    if not data or len(data) < 6:
        return None
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return ".png"
    if data.startswith(b"\xff\xd8\xff"):
        return ".jpg"
    if data.startswith((b"GIF87a", b"GIF89a")):
        return ".gif"
    if len(data) >= 12 and data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return ".webp"
    return None


def validate_http_url(url: str, allow_empty: bool = False) -> str:
    """驗證網址僅允許 http:// 或 https://，不可含空白、控制字元或反斜線。"""
    if not isinstance(url, str):
        raise CaptureError(400, "網址必須為字串")
    cleaned = url.strip()
    if not cleaned:
        if allow_empty:
            return ""
        raise CaptureError(400, "請輸入網址")
    if any(ord(c) < 33 or ord(c) == 127 for c in cleaned) or "\\" in cleaned:
        raise CaptureError(400, "網址含空白、控制字元或反斜線")
    try:
        parts = urlsplit(cleaned)
    except ValueError as exc:
        raise CaptureError(400, f"網址格式錯誤：{exc}") from exc
    scheme = (parts.scheme or "").lower()
    if scheme not in ("http", "https"):
        raise CaptureError(400, f"僅允許 http:// 或 https:// 網址（目前為 {scheme or '無協定'}）")
    if not parts.hostname:
        raise CaptureError(400, "網址缺少有效主機名稱")
    return cleaned


def _is_public_ip(ip_str: str) -> bool:
    """僅允許全球可路由公網 IP（封鎖 loopback、private、link-local、保留與測試網段）。"""
    try:
        ip_obj = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        return ip_obj.ipv4_mapped.is_global
    return bool(ip_obj.is_global)


def builtin_check_url(url: str) -> tuple[bool, str]:
    """內建純標準庫 SSRF 網址安全檢查（封鎖非 http(s)、內網、本機與雲端 metadata）。"""
    if not isinstance(url, str) or not url.strip():
        return False, "BLOCKED empty URL"
    cleaned = url.strip()
    if any(ord(c) < 33 or ord(c) == 127 for c in cleaned) or "\\" in cleaned:
        return False, f"BLOCKED {cleaned} contains whitespace, control chars, or backslash"

    try:
        parts = urlsplit(cleaned)
    except ValueError as exc:
        return False, f"BLOCKED {cleaned} invalid URL ({exc})"

    scheme = (parts.scheme or "").lower()
    if scheme not in ("http", "https"):
        return False, f"BLOCKED {cleaned} disallowed scheme ({scheme or 'none'})"
    if parts.username or parts.password:
        return False, f"BLOCKED {cleaned} embedded credentials not allowed"

    host = (parts.hostname or "").strip().lower().rstrip(".")
    if not host:
        return False, f"BLOCKED {cleaned} missing hostname"

    if host in BLOCKED_EXACT_HOSTS or any(host.endswith(suf) for suf in BLOCKED_HOST_SUFFIXES):
        return False, f"BLOCKED {cleaned} local or internal hostname ({host})"

    try:
        port = parts.port or (443 if scheme == "https" else 80)
    except ValueError:
        return False, f"BLOCKED {cleaned} invalid port"

    # 若主機為 IP 字面值，直接檢驗是否為全球可路由公網 IP
    try:
        ipaddress.ip_address(host)
        if not _is_public_ip(host):
            return False, f"BLOCKED {cleaned} non-public IP ({host})"
        return True, f"OK {cleaned}"
    except ValueError:
        pass

    # 拒絕無點號的單標籤內網主機名稱（如 http://intranet/）
    if "." not in host:
        return False, f"BLOCKED {cleaned} single-label internal hostname ({host})"

    # 解析 DNS 並驗證所有解析出的位址均為公開 IP，防範 DNS 指向內網
    try:
        addr_infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        return False, f"BLOCKED {cleaned} DNS resolution failed ({exc})"
    except OSError as exc:
        return False, f"BLOCKED {cleaned} network resolution error ({exc})"

    resolved_ips = {info[4][0] for info in addr_infos if info and info[4]}
    if not resolved_ips:
        return False, f"BLOCKED {cleaned} DNS returned no addresses"
    for ip_str in sorted(resolved_ips):
        if not _is_public_ip(ip_str):
            return False, f"BLOCKED {cleaned} resolves to non-public IP ({ip_str})"

    return True, f"OK {cleaned}"


def normalize_tags(raw_tags: Any) -> list[str]:
    """整理標籤清單（支援陣列或逗號分隔字串），去重保序。"""
    tags: list[str] = []
    if raw_tags is None:
        return ["未分類"]
    if isinstance(raw_tags, str):
        entries = [raw_tags]
    elif isinstance(raw_tags, list):
        if not all(isinstance(x, str) for x in raw_tags):
            raise CaptureError(400, "tags 必須為字串陣列")
        entries = raw_tags
    else:
        raise CaptureError(400, "tags 必須為字串或字串陣列")

    for entry in entries:
        for part in entry.replace("，", ",").split(","):
            t = part.strip()
            if t and t not in tags:
                tags.append(t)
    return tags or ["未分類"]


def sanitize_image_filename(raw_name: str, index: int, ext: str, used_names: set[str]) -> str:
    """淨化上傳圖片檔名，防路徑穿越、隱藏檔與同批撞名。"""
    base = Path(str(raw_name or "").replace("\\", "/")).name
    stem = Path(base).stem if base else f"image_{index}"
    clean_stem = re.sub(r"[^A-Za-z0-9_-]+", "_", stem).strip("._-")
    if not clean_stem:
        clean_stem = f"image_{index}"
    clean_stem = clean_stem[:64]
    candidate = f"{clean_stem}{ext}"
    seq = 2
    while candidate.lower() in used_names:
        candidate = f"{clean_stem}_{seq}{ext}"
        seq += 1
    used_names.add(candidate.lower())
    return candidate


def validate_uploaded_images(
    raw_images: Any,
    existing_names: set[str] | None = None,
    max_count: int = MAX_MANUAL_IMAGES,
) -> list[tuple[str, bytes]]:
    """驗證前端傳入的 base64 光柵圖片清單（副檔名＋檔頭魔數＋大小上限）。"""
    if raw_images is None:
        return []
    if not isinstance(raw_images, list):
        raise CaptureError(400, "images 必須為陣列")
    if len(raw_images) > max_count:
        raise CaptureError(400, f"單次最多上傳 {max_count} 張圖片")

    used = {n.lower() for n in (existing_names or set())}
    validated: list[tuple[str, bytes]] = []
    total_bytes = 0

    for idx, item in enumerate(raw_images, 1):
        if not isinstance(item, dict):
            raise CaptureError(400, f"第 {idx} 張圖片資料格式錯誤")
        raw_name = item.get("filename")
        raw_b64 = item.get("data_base64")
        if not isinstance(raw_name, str) or not raw_name.strip():
            raise CaptureError(400, f"第 {idx} 張圖片缺少 filename")
        if not isinstance(raw_b64, str) or not raw_b64.strip():
            raise CaptureError(400, f"第 {idx} 張圖片缺少 data_base64")

        base_name = Path(raw_name.replace("\\", "/")).name
        declared_ext = Path(base_name).suffix.lower()
        if declared_ext not in SAFE_IMAGE_MIME_TYPES:
            raise CaptureError(
                400,
                f"附圖副檔名不允許：{base_name}（僅支援 {', '.join(SAFE_IMAGE_EXTENSIONS)}）",
            )

        b64_payload = raw_b64.strip()
        if b64_payload.startswith("data:"):
            comma = b64_payload.find(",")
            if comma == -1:
                raise CaptureError(400, f"第 {idx} 張圖片 data URL 格式錯誤")
            b64_payload = b64_payload[comma + 1 :]
        b64_payload = re.sub(r"\s+", "", b64_payload)

        try:
            data = base64.b64decode(b64_payload, validate=True)
        except (binascii.Error, ValueError) as exc:
            raise CaptureError(400, f"第 {idx} 張圖片 Base64 解碼失敗：{exc}") from exc

        if not data:
            raise CaptureError(400, f"第 {idx} 張圖片內容為空")
        if len(data) > MAX_SINGLE_IMAGE_BYTES:
            raise CaptureError(
                400,
                f"圖片 {base_name} 超過單張上限 8 MB（實際 {len(data) / (1024 * 1024):.1f} MB）",
            )
        total_bytes += len(data)
        if total_bytes > MAX_TOTAL_UPLOAD_BYTES:
            raise CaptureError(400, "單次上傳圖片總量超過上限 20 MB")

        detected_ext = detect_raster_image_ext(data)
        if detected_ext is None:
            raise CaptureError(
                400,
                f"圖片 {base_name} 檔案內容非合法光柵圖片（拒絕 SVG/HTML/偽造檔頭）",
            )
        if SAFE_IMAGE_MIME_TYPES[declared_ext] != SAFE_IMAGE_MIME_TYPES[detected_ext]:
            raise CaptureError(
                400,
                f"圖片 {base_name} 副檔名（{declared_ext}）與實際內容格式（{detected_ext}）不符",
            )

        safe_name = sanitize_image_filename(base_name, idx, declared_ext, used)
        validated.append((safe_name, data))

    return validated


def generate_unique_slug(root: Path, title: str, url: str = "", date_str: str = "") -> str:
    """產生 <YYYY-MM-DD>-<clean-slug>，若目錄已存在自動追加 -2, -3 防覆蓋。"""
    day = date_str or today_str()
    candidates: list[str] = []
    if title:
        candidates.append(title)
    if url:
        parts = urlsplit(url)
        host_seg = (parts.hostname or "").replace("www.", "")
        path_seg = parts.path.strip("/")
        candidates.append(f"{host_seg}-{path_seg}")

    slug_tail = ""
    for text in candidates:
        ascii_only = re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")
        if len(ascii_only) >= 3:
            slug_tail = ascii_only[:56].strip("-")
            break

    if not slug_tail:
        digest = hashlib.sha256(f"{title}|{url}|{now_iso()}".encode("utf-8")).hexdigest()[:8]
        slug_tail = f"note-{digest}"

    base_slug = f"{day}-{slug_tail}"[:110].strip("-")
    validate_slug(base_slug)

    articles_dir = root / "articles"
    slug = base_slug
    seq = 2
    while (articles_dir / slug).exists():
        suffix = f"-{seq}"
        slug = f"{base_slug[: 118 - len(suffix)].rstrip('-')}{suffix}"
        validate_slug(slug)
        seq += 1
    return slug


def is_youtube_url(url: str) -> bool:
    """判斷是否為公開 YouTube 單支影片網址（支援 watch / shorts / live / embed / youtu.be）。"""
    if not isinstance(url, str) or not url.strip():
        return False
    try:
        parts = urlsplit(url.strip())
    except ValueError:
        return False
    if (parts.scheme or "").lower() not in ("http", "https"):
        return False
    host = (parts.hostname or "").lower()
    path = parts.path or ""
    if host in YOUTUBE_SHORT_HOSTS:
        seg = path.strip("/").split("/", 1)[0]
        return bool(seg)
    if host in YOUTUBE_HOSTS:
        clean_path = path.rstrip("/")
        if clean_path == "/watch":
            qs = parse_qs(parts.query)
            return bool((qs.get("v") or [""])[0].strip())
        for prefix in ("/shorts/", "/live/", "/embed/", "/v/"):
            if path.startswith(prefix):
                rest = path[len(prefix) :].strip("/").split("/", 1)[0]
                return bool(rest)
    return False


def guess_source_type(url: str) -> str:
    """依網址主機推斷來源類型。"""
    if is_youtube_url(url):
        return "youtube"
    host = (urlsplit(url).hostname or "").lower()
    if host in ("github.com", "raw.githubusercontent.com") or host.endswith(".github.io"):
        return "github"
    if host in ("x.com", "twitter.com", "mobile.twitter.com"):
        if "/article" in urlsplit(url).path.lower():
            return "x_article"
        return "x_post"
    return "web_guide"


def format_timestamp(seconds: float | int | None) -> str:
    """將秒數轉為固定 HH:MM:SS 格式。"""
    if seconds is None:
        return "00:00:00"
    try:
        total = max(0, int(float(seconds)))
    except (TypeError, ValueError):
        return "00:00:00"
    hrs, rem = divmod(total, 3600)
    mins, secs = divmod(rem, 60)
    return f"{hrs:02d}:{mins:02d}:{secs:02d}"


def normalize_yt_upload_date(raw_date: Any) -> str:
    """將 yt-dlp 的 YYYYMMDD 上傳日期轉為 YYYY-MM-DD，無法解析時回傳今日。"""
    if isinstance(raw_date, str):
        digits = raw_date.strip()
        if re.fullmatch(r"\d{8}", digits):
            return f"{digits[:4]}-{digits[4:6]}-{digits[6:8]}"
        if re.fullmatch(r"\d{4}-\d{2}-\d{2}", digits):
            return digits
    return today_str()


def select_youtube_subtitle_lang(
    subtitles: Any,
    automatic_captions: Any,
    video_language: str | None = None,
) -> tuple[str, bool] | None:
    """優先挑選人工字幕（zh-TW / zh-Hant / zh / en），無人工字幕再退回自動字幕原文軌。

    退回 automatic_captions 時嚴禁誤選機器翻譯軌：
    依序優先 <video_language>-orig → 任一 *-orig → 影片原生語系（僅原生為中文時套用中文偏好）。
    回傳 (語系代碼, is_auto_caption) 或 None。
    """

    def _clean_langs(raw_map: Any) -> list[str]:
        if not isinstance(raw_map, dict):
            return []
        return [
            str(lang)
            for lang, tracks in raw_map.items()
            if isinstance(lang, str)
            and lang.strip()
            and lang.lower() != "live_chat"
            and tracks
        ]

    def _pick_by_prefs(available: list[str], prefs: tuple[str, ...]) -> str | None:
        lower_to_orig = {lang.lower(): lang for lang in available}
        for pref in prefs:
            hit = lower_to_orig.get(pref.lower())
            if hit:
                return hit
        for pref in prefs:
            pref_l = pref.lower()
            for lang in available:
                ll = lang.lower()
                if ll.startswith(pref_l + "-") or ll.startswith(pref_l + "_"):
                    return lang
        return None

    def _pick_manual(raw_map: Any) -> str | None:
        available = _clean_langs(raw_map)
        if not available:
            return None
        return _pick_by_prefs(available, YOUTUBE_SUBTITLE_LANG_PREFS) or available[0]

    def _pick_auto_original(raw_map: Any, vid_lang_raw: str | None) -> str | None:
        available = _clean_langs(raw_map)
        if not available:
            return None
        lower_to_orig = {lang.lower(): lang for lang in available}

        vid_lang = (vid_lang_raw or "").strip().lower().replace("_", "-")
        vid_base = vid_lang.split("-", 1)[0] if vid_lang else ""

        # 1. 優先挑選符合影片原生語系的 *-orig 原聲字幕軌（如 en-orig）
        if vid_lang:
            for cand in (f"{vid_lang}-orig", f"{vid_base}-orig"):
                hit = lower_to_orig.get(cand)
                if hit:
                    return hit
            for lang in available:
                ll = lang.lower()
                if ll.endswith("-orig") and (
                    ll.startswith(vid_lang + "-") or ll.startswith(vid_base + "-")
                ):
                    return lang

        # 2. 次選任何 *-orig 原聲字幕軌（YouTube 標記影片原聲辨識軌的標準鍵）
        for lang in available:
            if lang.lower().endswith("-orig"):
                return lang

        # 3. 無 *-orig 時，依影片原生語系挑選（僅原生語系本來就是中文時套用中文偏好）
        if vid_lang:
            if vid_base == "zh":
                zh_prefs = ("zh-TW", "zh-Hant", "zh-HK", "zh-Hans", "zh-CN", "zh")
                zh_hit = _pick_by_prefs(available, zh_prefs)
                if zh_hit:
                    return zh_hit
            for cand in (vid_lang, vid_base):
                hit = lower_to_orig.get(cand)
                if hit:
                    return hit
            for lang in available:
                ll = lang.lower()
                if ll.startswith(vid_lang + "-") or ll.startswith(vid_base + "-"):
                    return lang
            return None

        # 4. 影片未提供 language 且無 *-orig 時，僅在未出現大量翻譯軌（<= 3 種）時安全回退
        if len(available) > 3:
            return None
        for pref in ("en", "en-US", "en-GB"):
            hit = lower_to_orig.get(pref.lower())
            if hit:
                return hit
        return available[0]

    manual = _pick_manual(subtitles)
    if manual:
        return manual, False
    auto = _pick_auto_original(automatic_captions, video_language)
    if auto:
        return auto, True
    return None


def parse_vtt_or_srt_cues(raw_text: str, is_auto_sub: bool = False) -> list[tuple[float, str]]:
    """解析 VTT 或 SRT 字幕，回傳 [(起始秒數, 乾淨文字), ...]。

    - 人工字幕（is_auto_sub=False）：保留相隔較遠的合法重複句，僅移除 <= 1 秒內完全相同的重複 cue。
    - 自動字幕（is_auto_sub=True）：以相鄰 cue 的結束時間間隔（start_sec - prev_end <= 1.0 秒）做滾動重疊去重與補齊合併。
    """
    if not raw_text:
        return []
    lines = raw_text.replace("\r\n", "\n").replace("\r", "\n").splitlines()
    raw_cues: list[tuple[float, float, list[str]]] = []

    i = 0
    n = len(lines)
    while i < n:
        line = lines[i].strip()
        m = _SUBTITLE_TIME_RE.match(line)
        if not m:
            i += 1
            continue
        start_sec = (
            int(m.group(1) or 0) * 3600
            + int(m.group(2)) * 60
            + int(m.group(3))
            + int(m.group(4)) / 1000.0
        )
        end_sec = (
            int(m.group(5) or 0) * 3600
            + int(m.group(6)) * 60
            + int(m.group(7))
            + int(m.group(8)) / 1000.0
        )
        if end_sec < start_sec:
            end_sec = start_sec

        i += 1
        cue_lines: list[str] = []
        # 僅以真正空行 "" 結束 cue 區塊，避免 YouTube VTT 內文首行單純空白字元 " " 提早截斷
        while i < n and lines[i] != "":
            # 若下一個 cue 沒空行就出現時間軸，提前結束目前 cue
            if _SUBTITLE_TIME_RE.match(lines[i].strip()):
                break
            cleaned = _INLINE_TAG_RE.sub("", lines[i])
            cleaned = html.unescape(cleaned)
            cleaned = re.sub(r"\s+", " ", cleaned).strip()
            if cleaned:
                cue_lines.append(cleaned)
            i += 1

        if cue_lines:
            raw_cues.append((start_sec, end_sec, cue_lines))

    if not is_auto_sub:
        # 人工字幕模式：不套用滾動字幕跨 cue 吃行，保留合法重複句
        manual_deduped: list[tuple[float, str]] = []
        for start_sec, _end_sec, cue_lines in raw_cues:
            text = " ".join(cue_lines).strip()
            if not text:
                continue
            if manual_deduped:
                prev_sec, prev_text = manual_deduped[-1]
                if text == prev_text and (start_sec - prev_sec) <= 1.0:
                    continue
            manual_deduped.append((start_sec, text))
        return manual_deduped

    # 自動字幕模式：以相鄰 cue 結束時間間隔（<= 1.0 秒）去除兩行滾動重疊與 10ms 過渡重複
    adjacent_gap_sec = 1.0
    recent_lines: list[tuple[float, str]] = []  # (end_sec, line_text)
    deduped_items: list[tuple[float, float, str]] = []  # (start_sec, end_sec, text)

    for start_sec, end_sec, cue_lines in raw_cues:
        kept_lines: list[str] = []
        for ln in cue_lines:
            is_rolling_dup = any(
                ln == prev_ln and (start_sec - prev_end) <= adjacent_gap_sec
                for prev_end, prev_ln in recent_lines[-2:]
            )
            if is_rolling_dup:
                continue
            kept_lines.append(ln)
            recent_lines.append((end_sec, ln))
            if len(recent_lines) > 6:
                recent_lines = recent_lines[-6:]

        if not kept_lines:
            continue
        text = " ".join(kept_lines).strip()
        if not text:
            continue

        if deduped_items:
            prev_start, prev_end, prev_text = deduped_items[-1]
            if (start_sec - prev_end) <= adjacent_gap_sec:
                if text == prev_text:
                    deduped_items[-1] = (prev_start, max(prev_end, end_sec), prev_text)
                    continue
                if text.startswith(prev_text):
                    deduped_items[-1] = (prev_start, max(prev_end, end_sec), text)
                    continue
                if prev_text.endswith(text):
                    deduped_items[-1] = (prev_start, max(prev_end, end_sec), prev_text)
                    continue
        deduped_items.append((start_sec, end_sec, text))

    return [(s, t) for s, _e, t in deduped_items]


def _group_cues_into_segments(
    cues: list[tuple[float, str]],
    window_sec: float = 30.0,
    max_chars: int = 260,
) -> list[tuple[float, str]]:
    """將細碎時間軸字幕適度合併為易讀段落，每段保留起始時間戳。"""
    if not cues:
        return []
    segments: list[tuple[float, str]] = []
    seg_start = cues[0][0]
    buf: list[str] = [cues[0][1]]
    buf_len = len(cues[0][1])

    for ts, txt in cues[1:]:
        if (ts - seg_start) >= window_sec or (buf_len + len(txt) + 1) > max_chars:
            segments.append((seg_start, " ".join(buf)))
            seg_start = ts
            buf = [txt]
            buf_len = len(txt)
        else:
            buf.append(txt)
            buf_len += len(txt) + 1

    if buf:
        segments.append((seg_start, " ".join(buf)))
    return segments


def build_youtube_source_markdown(
    info: dict[str, Any],
    cues: list[tuple[float, str]],
    subtitle_lang: str,
    is_auto_sub: bool,
    capture_date: str = "",
) -> str:
    """將 YouTube 影片 metadata、章節與字幕整理為按章節分段＋帶 [HH:MM:SS] 時間戳的乾淨 Markdown。"""
    title = str(info.get("title") or "YouTube 影片").strip()
    webpage_url = str(info.get("webpage_url") or info.get("original_url") or "").strip()
    author = str(info.get("uploader") or info.get("channel") or "未知頻道").strip()
    published_at = normalize_yt_upload_date(info.get("upload_date"))
    duration_str = format_timestamp(info.get("duration"))
    sub_kind_label = "自動字幕" if is_auto_sub else "人工字幕"
    day = capture_date or today_str()

    parts: list[str] = [
        f"# {title}",
        "",
        f"- 原文連結：{webpage_url or '（無）'}",
        f"- 頻道作者：{author}",
        f"- 上傳日期：{published_at}",
        f"- 影片時長：{duration_str}",
        f"- 字幕來源：{sub_kind_label}（`{subtitle_lang}`）",
        f"- 擷取日期：{day}",
        "",
        "---",
        "",
    ]

    raw_chapters = info.get("chapters")
    chapters: list[dict[str, Any]] = []
    if isinstance(raw_chapters, list):
        for ch in raw_chapters:
            if not isinstance(ch, dict):
                continue
            ch_title = str(ch.get("title") or "").strip()
            try:
                ch_start = float(ch.get("start_time", 0.0))
            except (TypeError, ValueError):
                continue
            if ch_title:
                chapters.append({"title": ch_title, "start_time": max(0.0, ch_start)})
        chapters.sort(key=lambda item: item["start_time"])

    if chapters:
        parts.append("## 影片章節")
        parts.append("")
        for ch in chapters:
            parts.append(f"- [{format_timestamp(ch['start_time'])}] {ch['title']}")
        parts.append("")
        parts.append("## 逐字稿（依章節分段）")
        parts.append("")

        # 將 cues 分配至對應章節
        buckets: list[list[tuple[float, str]]] = [[] for _ in chapters]
        pre_chapter: list[tuple[float, str]] = []
        for ts, txt in cues:
            if ts < chapters[0]["start_time"]:
                pre_chapter.append((ts, txt))
                continue
            idx = 0
            for ci, ch in enumerate(chapters):
                if ts >= ch["start_time"]:
                    idx = ci
                else:
                    break
            buckets[idx].append((ts, txt))

        if pre_chapter:
            parts.append("### [00:00:00] 開場")
            parts.append("")
            for seg_ts, seg_txt in _group_cues_into_segments(pre_chapter):
                parts.append(f"- [{format_timestamp(seg_ts)}] {seg_txt}")
            parts.append("")

        for ch, ch_cues in zip(chapters, buckets):
            parts.append(f"### [{format_timestamp(ch['start_time'])}] {ch['title']}")
            parts.append("")
            if ch_cues:
                for seg_ts, seg_txt in _group_cues_into_segments(ch_cues):
                    parts.append(f"- [{format_timestamp(seg_ts)}] {seg_txt}")
            else:
                parts.append("- （此章節無對應字幕內容）")
            parts.append("")
    else:
        parts.append("## 逐字稿（時間軸）")
        parts.append("")
        for seg_ts, seg_txt in _group_cues_into_segments(cues):
            parts.append(f"- [{format_timestamp(seg_ts)}] {seg_txt}")
        parts.append("")

    description = str(info.get("description") or "").strip()
    if description:
        trimmed_desc = description[:MAX_YOUTUBE_DESC_CHARS]
        if len(description) > MAX_YOUTUBE_DESC_CHARS:
            trimmed_desc = trimmed_desc.rstrip() + "\n\n（說明欄過長，已截斷）"
        parts.append("## 影片說明欄")
        parts.append("")
        parts.append(trimmed_desc)
        parts.append("")

    return "\n".join(parts).rstrip() + "\n"


def find_ytdlp_bin() -> str | None:
    """尋找本機 yt-dlp 執行檔路徑。"""
    found = shutil.which("yt-dlp")
    if found:
        return found
    for candidate in (
        "/opt/homebrew/bin/yt-dlp",
        "/usr/local/bin/yt-dlp",
        str(Path.home() / ".local" / "bin" / "yt-dlp"),
    ):
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
    return None


def fetch_youtube_via_ytdlp(
    url: str,
    ytdlp_bin: str | None = None,
    info_timeout: int = YTDLP_INFO_TIMEOUT,
    subs_timeout: int = YTDLP_SUBS_TIMEOUT,
) -> dict[str, Any]:
    """呼叫本機 yt-dlp 抓取 YouTube 影片中繼資料、章節、字幕與縮圖 URL（不下載影片檔）。"""
    exe = ytdlp_bin or find_ytdlp_bin()
    if not exe:
        raise CaptureError(
            502,
            "找不到本機 yt-dlp 執行檔，無法解析 YouTube 影片（請先安裝 yt-dlp，例如 brew install yt-dlp 或 pip install yt-dlp）",
        )

    # 步驟 1：--skip-download --dump-json 取得影片資訊、章節與字幕語系清單
    try:
        info_proc = subprocess.run(
            [
                exe,
                "--ignore-config",
                "--no-exec",
                "--skip-download",
                "--no-playlist",
                "--dump-json",
                "--",
                url,
            ],
            capture_output=True,
            text=True,
            timeout=info_timeout,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise CaptureError(502, f"yt-dlp 讀取 YouTube 影片資訊逾時（>{info_timeout}s）") from exc
    except OSError as exc:
        raise CaptureError(502, f"無法啟動 yt-dlp：{exc}") from exc

    stdout = info_proc.stdout.strip()
    if info_proc.returncode != 0 or not stdout:
        err_msg = (info_proc.stderr or "").strip().splitlines()
        detail = err_msg[-1] if err_msg else f"exit {info_proc.returncode}"
        raise CaptureError(502, f"yt-dlp 無法取得影片資訊：{detail}")

    try:
        info = json.loads(stdout.splitlines()[0])
    except json.JSONDecodeError as exc:
        raise CaptureError(502, f"yt-dlp 回傳 JSON 格式無法解析：{exc}") from exc

    if not isinstance(info, dict):
        raise CaptureError(502, "yt-dlp 回傳影片資訊格式異常")

    title = str(info.get("title") or "YouTube 影片").strip()
    webpage_url = str(info.get("webpage_url") or url).strip()
    author = str(info.get("uploader") or info.get("channel") or "未知頻道").strip()
    published_at = normalize_yt_upload_date(info.get("upload_date"))
    thumbnail_url = str(info.get("thumbnail") or "").strip()

    # 步驟 2：優先人工字幕，無則退而求其次選自動字幕原文軌；若兩者皆無則回傳結構化友善錯誤
    chosen = select_youtube_subtitle_lang(
        info.get("subtitles"),
        info.get("automatic_captions"),
        video_language=info.get("language"),
    )
    if chosen is None:
        raise CaptureError(
            422,
            "此 YouTube 影片沒有可用的人工字幕或自動字幕，無法自動擷取逐字稿。建議改用人工逐字稿、本機語音轉錄，或以 AI 工具分析後再手動收錄。",
            details={
                "reason": "no_subtitles",
                "title": title,
                "author": author,
                "webpage_url": webpage_url,
            },
        )

    sub_lang, is_auto_sub = chosen
    sub_flag = "--write-auto-subs" if is_auto_sub else "--write-subs"

    # 步驟 3：在隔離暫存目錄抓取字幕檔（僅寫入系統暫存夾）
    with tempfile.TemporaryDirectory(prefix="article-vault-ytdlp-") as tmp_dir_str:
        tmp_dir = Path(tmp_dir_str)
        out_tpl = str(tmp_dir / "sub.%(ext)s")
        try:
            sub_proc = subprocess.run(
                [
                    exe,
                    "--ignore-config",
                    "--no-exec",
                    "--skip-download",
                    "--no-playlist",
                    sub_flag,
                    "--sub-langs",
                    sub_lang,
                    "--sub-format",
                    "vtt/srt/best",
                    "-o",
                    out_tpl,
                    "--",
                    url,
                ],
                capture_output=True,
                text=True,
                timeout=subs_timeout,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise CaptureError(502, f"yt-dlp 下載字幕逾時（>{subs_timeout}s）") from exc
        except OSError as exc:
            raise CaptureError(502, f"無法啟動 yt-dlp 下載字幕：{exc}") from exc

        if sub_proc.returncode != 0:
            err_lines = (sub_proc.stderr or "").strip().splitlines()
            detail = err_lines[-1] if err_lines else f"exit {sub_proc.returncode}"
            raise CaptureError(502, f"yt-dlp 下載字幕失敗：{detail}")

        sub_files = sorted(
            p
            for p in tmp_dir.iterdir()
            if p.is_file() and p.suffix.lower() in (".vtt", ".srt")
        )
        if not sub_files:
            raise CaptureError(
                422,
                "yt-dlp 未取得任何可用字幕檔，此影片可能已關閉字幕下載。建議改用人工逐字稿、本機語音轉錄或 AI 工具分析。",
                details={"reason": "no_subtitle_file", "subtitle_lang": sub_lang},
            )

        try:
            raw_sub_text = sub_files[0].read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            raise CaptureError(502, f"無法讀取下載的字幕檔：{exc}") from exc

    cues = parse_vtt_or_srt_cues(raw_sub_text, is_auto_sub=is_auto_sub)
    if not cues:
        raise CaptureError(
            422,
            "已下載字幕檔但解析後無有效逐字稿文字，無法自動入庫。建議改用人工逐字稿、本機語音轉錄或 AI 工具分析。",
            details={"reason": "empty_subtitles", "subtitle_lang": sub_lang},
        )

    source_md = build_youtube_source_markdown(
        info=info,
        cues=cues,
        subtitle_lang=sub_lang,
        is_auto_sub=is_auto_sub,
    )
    return {
        "title": title,
        "author": author,
        "published_at": published_at,
        "final_url": webpage_url,
        "source_md": source_md,
        "thumbnail_url": thumbnail_url,
        "subtitle_lang": sub_lang,
        "is_auto_sub": is_auto_sub,
        "chapter_count": len(info.get("chapters") or []) if isinstance(info.get("chapters"), list) else 0,
    }


def build_enrich_prompt(slug: str, meta: dict[str, Any], article_dir: Path) -> str:
    """組裝給 AI Session 補寫繁體中文深度解析的標準指令。"""
    is_yt = meta.get("source_type") == "youtube"
    section_hint = (
        "`## 一句話核心總結`、`## 時間軸分段解析`、`## 實戰啟發與可落地點`、`## 與本機工作流的關聯`"
        if is_yt
        else "`## 一句話核心總結`、`## 核心重點拆解`、`## 實戰啟發與可落地點`、`## 與本機工作流的關聯`"
    )
    lines = [
        f"請幫我為文章收藏庫中的待讀篇 `{slug}` 補寫繁體中文深度解析：",
        f"- 標題：{meta.get('title_zh', slug)}",
        f"- 原文連結：{meta.get('source_url') or '（本機手動筆記）'}",
        f"- 原文路徑：{article_dir / 'source.md'}",
        f"- 目標解析路徑：{article_dir / 'zh-tw.md'}",
        f"- 中繼資料：{article_dir / 'meta.json'}",
        "",
        f"請先閱讀上述 `source.md`（與 `assets/` 內附圖若有），再以繁體中文撰寫結構化深度解析覆寫 `zh-tw.md`（須含 {section_hint}），同步補齊 `meta.json` 的標籤與標題（保留原 `id`/`slug`/`assets`），最後執行 `python3 build_index.py` 重建索引並確認 `python3 ingest.py stats` 完整性 OK。",
    ]
    return "\n".join(lines)


def build_placeholder_zh_md(meta: dict[str, Any], slug: str, article_dir: Path) -> str:
    """建立抓取入庫時的佔位版繁中解析，清楚提示如何補寫深度解析。"""
    title = meta.get("title_zh", slug)
    url = meta.get("source_url", "")
    capture_note = (
        "已透過本機 WebUI（yt-dlp 安全擷取）保存 YouTube 影片字幕與章節"
        if meta.get("source_type") == "youtube"
        else "已透過本機 WebUI（安全網頁擷取）保存原文快照"
    )
    return (
        f"# {title}\n\n"
        "> 尚未由 AI 補寫深度解析，可點上方「複製補解析指令」按鈕複製指令，交給任一 AI Session 補寫繁體中文深度解析。\n\n"
        "## 一句話核心總結\n\n"
        f"{capture_note}，目前狀態為「{meta.get('status', '待讀')}」，待補寫繁體中文深度解析。\n\n"
        "## 收錄資訊\n\n"
        f"- **Slug**：`{slug}`\n"
        f"- **作者**：{meta.get('author', '未知作者')}\n"
        f"- **原文連結**：{url or '（無）'}\n"
        f"- **收錄日期**：{meta.get('saved_at', today_str())}\n"
        f"- **本機目錄**：`{article_dir}`\n"
    )


class _SimpleHTMLToMarkdown(HTMLParser):
    """純標準庫 HTML 轉乾淨 Markdown 與候選圖片收集器。"""

    SKIP_TAGS = {"script", "style", "noscript", "svg", "iframe", "template"}
    CHROME_TAGS = {"nav", "footer", "aside"}

    def __init__(self, base_url: str, skip_chrome: bool = True) -> None:
        super().__init__(convert_charrefs=True)
        self.base_url = base_url
        self.skip_chrome = skip_chrome
        self.title = ""
        self.og_title = ""
        self.author = ""
        self.images: list[str] = []
        self._seen_images: set[str] = set()
        self._chunks: list[str] = []
        self._skip_depth = 0
        self._in_title = False
        self._in_pre = False
        self._in_code = False
        self._link_href: str | None = None
        self._link_text: list[str] = []
        self._list_stack: list[tuple[str, int]] = []

    def _emit(self, text: str) -> None:
        if self._link_href is not None:
            self._link_text.append(text)
        else:
            self._chunks.append(text)

    def _record_image(self, raw_src: str) -> None:
        src = (raw_src or "").strip()
        if not src or src.startswith("data:") or src.startswith("javascript:"):
            return
        abs_url = urljoin(self.base_url, src)
        scheme = (urlsplit(abs_url).scheme or "").lower()
        if scheme not in ("http", "https"):
            return
        if abs_url not in self._seen_images:
            self._seen_images.add(abs_url)
            self.images.append(abs_url)

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        attr_map = {k.lower(): (v or "") for k, v in attrs}

        if t == "meta":
            prop = attr_map.get("property", "").lower()
            name = attr_map.get("name", "").lower()
            content = attr_map.get("content", "").strip()
            if content:
                if prop == "og:title" and not self.og_title:
                    self.og_title = content
                elif name in ("author", "twitter:creator", "article:author") and not self.author:
                    self.author = content
                elif prop in ("og:image", "twitter:image"):
                    self._record_image(content)
            return

        if t == "title":
            self._in_title = True
            return

        if t in self.SKIP_TAGS or (self.skip_chrome and t in self.CHROME_TAGS):
            self._skip_depth += 1
            return

        if self._skip_depth > 0:
            return

        if t in ("h1", "h2", "h3", "h4", "h5", "h6"):
            level = min(int(t[1]), 4)
            self._emit(f"\n\n{'#' * level} ")
        elif t == "p":
            self._emit("\n\n")
        elif t == "br":
            self._emit("  \n")
        elif t == "hr":
            self._emit("\n\n---\n\n")
        elif t == "blockquote":
            self._emit("\n\n> ")
        elif t == "pre":
            self._in_pre = True
            self._emit("\n\n```\n")
        elif t == "code":
            if not self._in_pre:
                self._in_code = True
                self._emit("`")
        elif t == "ul":
            self._list_stack.append(("ul", 0))
            self._emit("\n")
        elif t == "ol":
            self._list_stack.append(("ol", 0))
            self._emit("\n")
        elif t == "li":
            if self._list_stack:
                kind, num = self._list_stack[-1]
                num += 1
                self._list_stack[-1] = (kind, num)
                prefix = f"{num}. " if kind == "ol" else "- "
            else:
                prefix = "- "
            self._emit(f"\n{prefix}")
        elif t == "a":
            href = attr_map.get("href", "").strip()
            if href and not href.startswith(("#", "javascript:")):
                abs_href = urljoin(self.base_url, href)
                if (urlsplit(abs_href).scheme or "").lower() in ("http", "https"):
                    self._link_href = abs_href
                    self._link_text = []
        elif t == "img":
            src = attr_map.get("src") or attr_map.get("data-src") or ""
            self._record_image(src)

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t == "title":
            self._in_title = False
            return
        if t in self.SKIP_TAGS or (self.skip_chrome and t in self.CHROME_TAGS):
            if self._skip_depth > 0:
                self._skip_depth -= 1
            return
        if self._skip_depth > 0:
            return

        if t in ("h1", "h2", "h3", "h4", "h5", "h6", "p", "blockquote"):
            self._emit("\n\n")
        elif t == "pre":
            self._in_pre = False
            self._emit("\n```\n\n")
        elif t == "code":
            if not self._in_pre and self._in_code:
                self._in_code = False
                self._emit("`")
        elif t in ("ul", "ol"):
            if self._list_stack:
                self._list_stack.pop()
            self._emit("\n\n")
        elif t == "a" and self._link_href is not None:
            label = re.sub(r"\s+", " ", "".join(self._link_text)).strip()
            href = self._link_href
            self._link_href = None
            self._link_text = []
            if label:
                self._chunks.append(f"[{label}]({href})")
            else:
                self._chunks.append(href)

    def handle_data(self, data: str) -> None:
        if self._in_title:
            self.title += data
            return
        if self._skip_depth > 0:
            return
        if self._in_pre:
            self._emit(data)
        else:
            collapsed = re.sub(r"[ \t\r\n]+", " ", data)
            if collapsed:
                self._emit(collapsed)

    def get_markdown(self) -> str:
        raw = "".join(self._chunks)
        lines = [line.rstrip() for line in raw.splitlines()]
        cleaned = "\n".join(lines)
        cleaned = re.sub(r"\n{3,}", "\n\n", cleaned).strip()
        return cleaned


def html_to_markdown(html_text: str, base_url: str) -> dict[str, Any]:
    """從 HTML 提取標題、作者、乾淨 Markdown 與候選圖片 URL。"""
    parser = _SimpleHTMLToMarkdown(base_url=base_url, skip_chrome=True)
    parser.feed(html_text)
    parser.close()
    md = parser.get_markdown()

    # 若移除 nav/footer/aside 後內容過少，回退保留它們再解析一次
    if len(md) < 80:
        fallback = _SimpleHTMLToMarkdown(base_url=base_url, skip_chrome=False)
        fallback.feed(html_text)
        fallback.close()
        fb_md = fallback.get_markdown()
        if len(fb_md) > len(md):
            md = fb_md
            parser = fallback

    title = (parser.og_title or parser.title or "").strip()
    title = re.sub(r"\s+", " ", title)
    author = re.sub(r"\s+", " ", parser.author or "").strip()
    return {
        "title": title,
        "author": author,
        "markdown": md,
        "images": parser.images,
    }


def _resolve_external_check_script(check_script: Path | None = None) -> Path | None:
    if check_script is not None:
        return Path(check_script).expanduser()
    env_val = os.environ.get(ENV_CHECK_URL_SCRIPT, "").strip()
    if env_val:
        return Path(env_val).expanduser()
    return None


def _resolve_scrapling_python(scrapling_python: Path | None = None) -> Path | None:
    if scrapling_python is not None:
        p = Path(scrapling_python).expanduser()
        return p if p.is_file() else None
    env_val = os.environ.get(ENV_SCRAPLING_PYTHON, "").strip()
    if env_val:
        p = Path(env_val).expanduser()
        return p if p.is_file() else None
    if importlib.util.find_spec("scrapling") is not None:
        return Path(sys.executable)
    return None


def run_check_url(
    url: str,
    check_script: Path | None = None,
    timeout: int = URL_CHECKER_TIMEOUT,
) -> tuple[bool, str]:
    """執行網址安全檢查：若設定外部檢查腳本則呼叫之，否則執行內建純標準庫 SSRF 檢查。"""
    script = _resolve_external_check_script(check_script)
    if script is None:
        return builtin_check_url(url)

    if not script.is_file():
        return False, f"找不到外部網址安全檢查腳本：{script}"
    try:
        proc = subprocess.run(
            [sys.executable, "-I", str(script), url],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return False, f"網址安全檢查腳本逾時（>{timeout}s）"
    except OSError as exc:
        return False, f"無法執行網址安全檢查腳本：{exc}"

    output = "\n".join(s for s in (proc.stdout.strip(), proc.stderr.strip()) if s)
    if proc.returncode == 0:
        return True, output or f"OK {url}"
    return False, output or f"網址安全檢查拒絕（exit {proc.returncode}）"


class _SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    """每次重導向均強制重新檢查目標 URL，防止重導向至內網的 SSRF 繞過。"""

    def __init__(self, checker: Callable[[str], tuple[bool, str]], max_redirects: int = MAX_REDIRECTS) -> None:
        super().__init__()
        self._checker = checker
        self._max_redirects = max_redirects
        self._count = 0

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        self._count += 1
        if self._count > self._max_redirects:
            raise CaptureError(502, f"重導向次數過多（>{self._max_redirects}）")
        target = urljoin(req.full_url, newurl)
        ok, reason = self._checker(target)
        if not ok:
            raise CaptureError(400, f"重導向目標未通過安全檢查：{reason}")
        return super().redirect_request(req, fp, code, msg, headers, target)


def _fetch_bytes_via_urllib(
    url: str,
    max_bytes: int,
    timeout: int,
    checker: Callable[[str], tuple[bool, str]] = run_check_url,
) -> dict[str, Any]:
    """純標準庫安全 HTTP(S) 擷取（內建重導向 SSRF 複檢與位元組上限）。"""
    opener = urllib.request.build_opener(_SafeRedirectHandler(checker))
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": DEFAULT_HTTP_USER_AGENT,
            "Accept": "text/html,application/xhtml+xml,text/plain,text/markdown,image/*;q=0.9,*/*;q=0.5",
        },
    )
    try:
        with opener.open(req, timeout=timeout) as resp:
            status = int(getattr(resp, "status", 200) or 200)
            final_url = str(resp.geturl() or url)
            ctype = str(resp.headers.get("Content-Type") or "")
            body = resp.read(max_bytes + 1)
    except CaptureError:
        raise
    except urllib.error.HTTPError as exc:
        if exc.code in (401, 403):
            raise CaptureError(422, f"目標網頁需要登入或被驗證擋板拒絕（HTTP {exc.code}）") from exc
        raise CaptureError(502, f"目標網頁回應異常狀態碼（HTTP {exc.code}）") from exc
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise CaptureError(502, f"網頁連線或抓取失敗：{exc}") from exc

    if status in (401, 403):
        raise CaptureError(422, f"目標網頁需要登入或被驗證擋板拒絕（HTTP {status}）")
    if status < 200 or status >= 300:
        raise CaptureError(502, f"目標網頁回應異常狀態碼（HTTP {status}）")

    return {
        "status": status,
        "final_url": final_url,
        "content_type": ctype,
        "body": body[:max_bytes],
        "truncated": len(body) > max_bytes,
    }


def fetch_page_via_scrapling(
    url: str,
    scrapling_python: Path | None = None,
    timeout: int = PAGE_FETCH_TIMEOUT,
) -> dict[str, Any]:
    """擷取公開網頁：若本機可用 Scrapling 則優先呼叫 Fetcher.get，否則安全回退至標準庫 urllib。"""
    py_bin = _resolve_scrapling_python(scrapling_python)
    if py_bin is None:
        res = _fetch_bytes_via_urllib(url, max_bytes=MAX_PAGE_BYTES, timeout=timeout)
        return {
            "status": res["status"],
            "final_url": res["final_url"],
            "content_type": res["content_type"],
            "body": res["body"],
        }

    try:
        proc = subprocess.run(
            [str(py_bin), "-I", "-c", _SCRAPLING_PAGE_SCRIPT, url, str(MAX_PAGE_BYTES)],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise CaptureError(502, f"Scrapling 擷取逾時（>{timeout}s）") from exc
    except OSError as exc:
        raise CaptureError(502, f"無法啟動 Scrapling 子程序：{exc}") from exc

    stdout = proc.stdout.strip()
    if proc.returncode != 0 or not stdout:
        err_msg = proc.stderr.strip() or f"exit {proc.returncode}"
        raise CaptureError(502, f"Scrapling 擷取異常：{err_msg}")

    try:
        payload = json.loads(stdout.splitlines()[-1])
    except json.JSONDecodeError as exc:
        raise CaptureError(502, f"Scrapling 回傳格式無法解析：{exc}") from exc

    if not payload.get("ok"):
        raise CaptureError(502, payload.get("error") or "Scrapling 抓取失敗")

    status = int(payload.get("status", 0) or 0)
    if status in (401, 403):
        raise CaptureError(422, f"目標網頁需要登入或被驗證擋板拒絕（HTTP {status}）")
    if status < 200 or status >= 300:
        raise CaptureError(502, f"目標網頁回應異常狀態碼（HTTP {status}）")

    body_bytes = base64.b64decode(payload.get("body_b64", ""))
    return {
        "status": status,
        "final_url": payload.get("final_url") or url,
        "content_type": payload.get("content_type") or "",
        "body": body_bytes,
    }


def fetch_image_via_scrapling(
    img_url: str,
    scrapling_python: Path | None = None,
    timeout: int = IMAGE_FETCH_TIMEOUT,
) -> bytes | None:
    """安全下載單張圖片（Scrapling 優先，未安裝時回退至標準庫 urllib），失敗或超限回傳 None。"""
    py_bin = _resolve_scrapling_python(scrapling_python)
    if py_bin is None:
        try:
            res = _fetch_bytes_via_urllib(img_url, max_bytes=MAX_SINGLE_IMAGE_BYTES, timeout=timeout)
            if res.get("truncated") or not res.get("body"):
                return None
            return res["body"]
        except CaptureError:
            return None

    try:
        proc = subprocess.run(
            [str(py_bin), "-I", "-c", _SCRAPLING_IMAGE_SCRIPT, img_url, str(MAX_SINGLE_IMAGE_BYTES)],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except (subprocess.TimeoutExpired, OSError):
        return None
    if proc.returncode != 0 or not proc.stdout.strip():
        return None
    try:
        payload = json.loads(proc.stdout.strip().splitlines()[-1])
    except json.JSONDecodeError:
        return None
    if not payload.get("ok") or not payload.get("body_b64"):
        return None
    try:
        return base64.b64decode(payload["body_b64"])
    except Exception:
        return None


def _quarantine_failed_dir(root: Path, article_dir: Path, slug: str) -> None:
    """若寫入後建索引失敗，將新建殘留目錄搬離 articles/ 至 backups/（不呼叫刪檔 API）。"""
    if not article_dir.exists():
        return
    backups_dir = root / "backups"
    backups_dir.mkdir(parents=True, exist_ok=True)
    ts = datetime.now().strftime("%Y%m%d-%H%M%S")
    dst = backups_dir / f"failed-{ts}-{slug}"
    seq = 2
    while dst.exists():
        dst = backups_dir / f"failed-{ts}-{slug}-{seq}"
        seq += 1
    try:
        os.replace(article_dir, dst)
    except OSError:
        pass


def _write_new_article_and_index(
    root: Path,
    slug: str,
    meta: dict[str, Any],
    source_md: str,
    zh_tw_md: str,
    images: list[tuple[str, bytes]],
    raw_html_bytes: bytes | None = None,
) -> tuple[dict[str, Any], Path]:
    """寫入新文章目錄並原子重建索引；若失敗自動搬離殘留目錄並拋錯。"""
    article_dir = root / "articles" / slug
    if not is_within_dir(root / "articles", article_dir):
        raise CaptureError(403, "forbidden article path")
    if article_dir.exists():
        raise CaptureError(409, f"文章目錄已存在：{slug}")

    article_dir.mkdir(parents=True, exist_ok=False)
    try:
        asset_rels: list[str] = []
        if images:
            assets_dir = article_dir / "assets"
            assets_dir.mkdir(parents=True, exist_ok=True)
            for fname, img_bytes in images:
                atomic_write_bytes(assets_dir / fname, img_bytes)
                asset_rels.append(f"assets/{fname}")

        meta["assets"] = asset_rels
        atomic_write_text(article_dir / "source.md", source_md)
        atomic_write_text(article_dir / "zh-tw.md", zh_tw_md)
        if raw_html_bytes is not None:
            atomic_write_bytes(article_dir / "raw.html", raw_html_bytes)
        atomic_write_json(article_dir / "meta.json", meta)

        idx_result = build_index(root)
        return idx_result, article_dir
    except Exception as exc:
        _quarantine_failed_dir(root, article_dir, slug)
        if isinstance(exc, CaptureError):
            raise
        raise CaptureError(500, f"寫入文章或重建索引失敗，已回滾：{exc}") from exc


def create_manual_article(root: Path, body: dict[str, Any]) -> dict[str, Any]:
    """處理 POST /api/articles：手動新增文章／純文字筆記與光柵附圖。"""
    title_zh = body.get("title_zh")
    if not isinstance(title_zh, str) or not title_zh.strip():
        raise CaptureError(400, "title_zh 為必填且不可為空")
    title_zh = title_zh.strip()

    title_orig = body.get("title_orig")
    if title_orig is not None and not isinstance(title_orig, str):
        raise CaptureError(400, "title_orig 必須為字串")
    title_orig_clean = (title_orig or "").strip() or title_zh

    author = body.get("author")
    if author is not None and not isinstance(author, str):
        raise CaptureError(400, "author 必須為字串")
    author_clean = (author or "").strip() or _default_author()

    source_type = body.get("source_type") or "note"
    if not isinstance(source_type, str) or source_type not in VALID_SOURCE_TYPES:
        raise CaptureError(
            400,
            f"無效的 source_type：{source_type!r}（允許：{', '.join(VALID_SOURCE_TYPES)}）",
        )

    source_url = validate_http_url(body.get("source_url") or "", allow_empty=True)

    status = body.get("status") or "待讀"
    if not isinstance(status, str) or status not in VALID_STATUSES:
        raise CaptureError(
            400,
            f"無效的 status：{status!r}（允許：{', '.join(VALID_STATUSES)}）",
        )

    applied_note = body.get("applied_note") or ""
    if not isinstance(applied_note, str):
        raise CaptureError(400, "applied_note 必須為字串")
    applied_note_clean = applied_note.strip()

    tags = normalize_tags(body.get("tags"))

    source_md = body.get("source_md") or ""
    zh_tw_md = body.get("zh_tw_md") or ""
    if not isinstance(source_md, str) or not isinstance(zh_tw_md, str):
        raise CaptureError(400, "source_md 與 zh_tw_md 必須為字串")
    if not source_md.strip() and not zh_tw_md.strip():
        raise CaptureError(400, "source_md 與 zh_tw_md 至少須填寫一項")

    images = validate_uploaded_images(body.get("images"), max_count=MAX_MANUAL_IMAGES)

    # 先執行整庫預檢，避免他篇損壞時才寫入半套資料
    _records, scan_errors, _warnings = scan_articles(root)
    if scan_errors:
        raise CaptureError(500, "文章庫完整性檢查失敗，未寫入變更", details=scan_errors)

    day = today_str()
    slug = generate_unique_slug(root, title_zh, url=source_url, date_str=day)
    art_id = next_article_id(root, slug)

    final_source_md = source_md.strip() or zh_tw_md.strip()
    if not zh_tw_md.strip():
        final_zh_md = build_placeholder_zh_md(
            {
                "title_zh": title_zh,
                "author": author_clean,
                "source_url": source_url,
                "status": status,
                "saved_at": day,
            },
            slug=slug,
            article_dir=root / "articles" / slug,
        )
    else:
        final_zh_md = zh_tw_md.strip()

    if not final_source_md.endswith("\n"):
        final_source_md += "\n"
    if not final_zh_md.endswith("\n"):
        final_zh_md += "\n"

    meta: dict[str, Any] = {
        "id": art_id,
        "slug": slug,
        "title_zh": title_zh,
        "title_orig": title_orig_clean,
        "author": author_clean,
        "source_type": source_type,
        "source_url": source_url,
        "published_at": day,
        "saved_at": day,
        "tags": tags,
        "status": status,
        "applied_note": applied_note_clean,
        "assets": [],
        "original_local_source": "webui:manual",
    }

    idx_result, article_dir = _write_new_article_and_index(
        root=root,
        slug=slug,
        meta=meta,
        source_md=final_source_md,
        zh_tw_md=final_zh_md,
        images=images,
        raw_html_bytes=None,
    )

    return {
        "ok": True,
        "slug": slug,
        "meta": meta,
        "image_count": len(images),
        "article_count": idx_result["article_count"],
        "enrich_prompt": build_enrich_prompt(slug, meta, article_dir),
    }


def fetch_and_ingest_url(
    root: Path,
    body: dict[str, Any],
    url_checker: Callable[[str], tuple[bool, str]] | None = None,
    page_fetcher: Callable[[str], dict[str, Any]] | None = None,
    image_fetcher: Callable[[str], bytes | None] | None = None,
    youtube_fetcher: Callable[[str], dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """處理 POST /api/articles/fetch-url：安全檢查 → YouTube(yt-dlp) 或網頁擷取 → 入庫重建索引。"""
    raw_url = body.get("url")
    if not isinstance(raw_url, str) or not raw_url.strip():
        raise CaptureError(400, "請提供要擷取的 url")
    url = raw_url.strip()

    status = body.get("status") or "待讀"
    if not isinstance(status, str) or status not in VALID_STATUSES:
        raise CaptureError(
            400,
            f"無效的 status：{status!r}（允許：{', '.join(VALID_STATUSES)}）",
        )

    applied_note = body.get("applied_note") or ""
    if not isinstance(applied_note, str):
        raise CaptureError(400, "applied_note 必須為字串")
    applied_note_clean = applied_note.strip()

    tags = normalize_tags(body.get("tags"))
    raw_download_images = body.get("download_images", True)
    if not isinstance(raw_download_images, bool):
        raise CaptureError(400, "download_images 必須為布林值（true / false）")
    download_images = raw_download_images

    # 步驟 1（強制不可略過）：只允許 http(s) 並執行 SSRF 網址安全檢查
    checker = url_checker or run_check_url
    ok_url, check_output = checker(url)
    if not ok_url:
        raise CaptureError(
            400,
            f"網址未通過安全檢查：{check_output}",
            details={"check_url_output": check_output},
        )
    # 雙重確認協定
    validate_http_url(url, allow_empty=False)

    # 先確認整庫健康，避免抓取完卻因庫損壞無法入庫
    _records, scan_errors, _warnings = scan_articles(root)
    if scan_errors:
        raise CaptureError(500, "文章庫完整性檢查失敗，未進行抓取入庫", details=scan_errors)

    day = today_str()

    # 步驟 2A：YouTube 公開影片分流（改走本機 yt-dlp 抓章節＋字幕＋封面縮圖）
    if is_youtube_url(url):
        yt_fn = youtube_fetcher or fetch_youtube_via_ytdlp
        yt_data = yt_fn(url)
        title = str(yt_data.get("title") or "YouTube 影片").strip()
        author = str(yt_data.get("author") or "未知頻道").strip()
        final_url = str(yt_data.get("final_url") or url).strip()
        published_at = str(yt_data.get("published_at") or day).strip() or day
        final_source_md = str(yt_data.get("source_md") or "").strip()
        if not final_source_md:
            raise CaptureError(422, "無法從 YouTube 影片取得有效字幕內容")
        final_source_md += "\n"

        downloaded_images: list[tuple[str, bytes]] = []
        thumb_url = str(yt_data.get("thumbnail_url") or "").strip()
        if download_images and thumb_url:
            try:
                validate_http_url(thumb_url, allow_empty=False)
                thumb_ok, _ = checker(thumb_url)
                if thumb_ok:
                    img_fn = image_fetcher or fetch_image_via_scrapling
                    img_bytes = img_fn(thumb_url)
                    if img_bytes and len(img_bytes) <= MAX_SINGLE_IMAGE_BYTES:
                        detected_ext = detect_raster_image_ext(img_bytes)
                        if detected_ext is not None:
                            safe_name = sanitize_image_filename("thumbnail", 1, detected_ext, set())
                            downloaded_images.append((safe_name, img_bytes))
            except Exception:
                # 縮圖驗證或下載失敗不中斷主流程，略過縮圖繼續入庫
                pass

        slug = generate_unique_slug(root, title, url=final_url, date_str=day)
        art_id = next_article_id(root, slug)
        meta: dict[str, Any] = {
            "id": art_id,
            "slug": slug,
            "title_zh": title,
            "title_orig": title,
            "author": author,
            "source_type": "youtube",
            "source_url": final_url,
            "published_at": published_at,
            "saved_at": day,
            "tags": tags,
            "status": status,
            "applied_note": applied_note_clean,
            "assets": [],
            "original_local_source": f"webui:fetch-url:yt-dlp:{url}",
        }
        article_dir_preview = root / "articles" / slug
        final_zh_md = build_placeholder_zh_md(meta, slug=slug, article_dir=article_dir_preview)

        idx_result, article_dir = _write_new_article_and_index(
            root=root,
            slug=slug,
            meta=meta,
            source_md=final_source_md,
            zh_tw_md=final_zh_md,
            images=downloaded_images,
            raw_html_bytes=None,
        )
        return {
            "ok": True,
            "slug": slug,
            "meta": meta,
            "image_count": len(downloaded_images),
            "has_raw_html": False,
            "subtitle_lang": yt_data.get("subtitle_lang", ""),
            "is_auto_sub": bool(yt_data.get("is_auto_sub", False)),
            "article_count": idx_result["article_count"],
            "enrich_prompt": build_enrich_prompt(slug, meta, article_dir),
        }

    # 步驟 2B：一般公開網頁擷取（Scrapling 優先，未安裝時回退標準庫 urllib）
    fetcher = page_fetcher or fetch_page_via_scrapling
    page = fetcher(url)
    final_url = str(page.get("final_url") or url)
    ctype = str(page.get("content_type") or "").lower()
    raw_body = page.get("body")
    if isinstance(raw_body, str):
        body_bytes = raw_body.encode("utf-8")
    elif isinstance(raw_body, (bytes, bytearray)):
        body_bytes = bytes(raw_body)
    else:
        raise CaptureError(502, "擷取結果內容格式異常")

    if not body_bytes.strip():
        raise CaptureError(422, "目標網頁內容為空，無法入庫")

    is_plain_text = "text/plain" in ctype or "text/markdown" in ctype
    decoded_text = body_bytes.decode("utf-8", errors="replace")

    candidate_images: list[str] = []
    raw_html_bytes: bytes | None = None
    if is_plain_text:
        source_md = decoded_text.strip()
        first_line = next((ln.lstrip("# ").strip() for ln in source_md.splitlines() if ln.strip()), "")
        title = first_line[:120] or urlsplit(final_url).hostname or "網頁文章"
        author = urlsplit(final_url).hostname or "未知作者"
    else:
        parsed = html_to_markdown(decoded_text, base_url=final_url)
        title = parsed["title"] or urlsplit(final_url).hostname or "網頁文章"
        author = parsed["author"] or urlsplit(final_url).hostname or "未知作者"
        source_md = parsed["markdown"]
        candidate_images = parsed["images"]
        raw_html_bytes = body_bytes

        # 偵測登入／驗證頁（標題命中常見擋板且無實質正文）
        lower_title = title.lower()
        lower_md = source_md.lower()
        if len(source_md) < 200 and any(h in lower_title or h in lower_md for h in LOGIN_WALL_HINTS):
            raise CaptureError(422, "偵測到登入牆、CAPTCHA 或反爬驗證頁，未建立文章")

    if not source_md.strip():
        raise CaptureError(422, "無法從目標頁面擷取出有效正文內容")

    # 步驟 3：若啟用 download_images，逐一通過安全檢查且僅收安全光柵圖片（<= 8 MB，最多 12 張）
    downloaded_images = []
    if download_images and candidate_images:
        img_fn = image_fetcher or fetch_image_via_scrapling
        used_names: set[str] = set()
        for img_url in candidate_images:
            if len(downloaded_images) >= MAX_FETCH_IMAGES:
                break
            img_ok, _ = checker(img_url)
            if not img_ok:
                continue
            img_bytes = img_fn(img_url)
            if not img_bytes or len(img_bytes) > MAX_SINGLE_IMAGE_BYTES:
                continue
            detected_ext = detect_raster_image_ext(img_bytes)
            if detected_ext is None:
                continue
            url_name = Path(urlsplit(img_url).path).name or f"image_{len(downloaded_images) + 1}{detected_ext}"
            safe_name = sanitize_image_filename(url_name, len(downloaded_images) + 1, detected_ext, used_names)
            downloaded_images.append((safe_name, img_bytes))

    slug = generate_unique_slug(root, title, url=final_url, date_str=day)
    art_id = next_article_id(root, slug)
    source_type = guess_source_type(final_url)

    header_block = f"# {title}\n\n- 原文連結：{final_url}\n- 擷取日期：{day}\n\n---\n\n"
    final_source_md = (header_block + source_md.strip() + "\n")

    meta: dict[str, Any] = {
        "id": art_id,
        "slug": slug,
        "title_zh": title,
        "title_orig": title,
        "author": author,
        "source_type": source_type,
        "source_url": final_url,
        "published_at": day,
        "saved_at": day,
        "tags": tags,
        "status": status,
        "applied_note": applied_note_clean,
        "assets": [],
        "original_local_source": f"webui:fetch-url:{url}",
    }

    article_dir_preview = root / "articles" / slug
    final_zh_md = build_placeholder_zh_md(meta, slug=slug, article_dir=article_dir_preview)

    idx_result, article_dir = _write_new_article_and_index(
        root=root,
        slug=slug,
        meta=meta,
        source_md=final_source_md,
        zh_tw_md=final_zh_md,
        images=downloaded_images,
        raw_html_bytes=raw_html_bytes,
    )

    return {
        "ok": True,
        "slug": slug,
        "meta": meta,
        "image_count": len(downloaded_images),
        "has_raw_html": raw_html_bytes is not None,
        "article_count": idx_result["article_count"],
        "enrich_prompt": build_enrich_prompt(slug, meta, article_dir),
    }


def edit_existing_article(root: Path, slug: str, body: dict[str, Any]) -> dict[str, Any]:
    """處理 POST /api/articles/<slug>/edit：線上編輯既有文章並追加光柵附圖。"""
    articles_dir = root / "articles"
    art_dir = articles_dir / slug
    meta_path = art_dir / "meta.json"
    src_path = art_dir / "source.md"
    zh_path = art_dir / "zh-tw.md"
    assets_dir = art_dir / "assets"

    for p in (art_dir, meta_path, src_path, zh_path, assets_dir):
        if p.is_symlink() or p.exists():
            if not is_within_dir(articles_dir, p):
                raise CaptureError(403, "forbidden article path")

    if not (meta_path.is_file() and src_path.is_file() and zh_path.is_file()):
        raise CaptureError(404, "article not found")

    try:
        old_meta_bytes = meta_path.read_bytes()
        old_src_bytes = src_path.read_bytes()
        old_zh_bytes = zh_path.read_bytes()
        meta = json.loads(old_meta_bytes.decode("utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError, OSError) as exc:
        raise CaptureError(500, f"文章檔案損壞或無法以 UTF-8 讀取：{exc}") from exc

    if not isinstance(meta, dict):
        raise CaptureError(500, "文章 meta.json 格式必須為 JSON 物件")

    existing_assets = meta.get("assets", [])
    if not isinstance(existing_assets, list) or not all(isinstance(a, str) for a in existing_assets):
        raise CaptureError(500, "文章 meta.json 的 assets 欄位格式錯誤")

    # 驗證編輯欄位（允許只傳部分欄位，未傳者沿用原值）
    new_title_zh = body.get("title_zh", meta.get("title_zh", ""))
    if not isinstance(new_title_zh, str) or not new_title_zh.strip():
        raise CaptureError(400, "title_zh 不可為空")
    new_title_zh = new_title_zh.strip()

    new_title_orig = body.get("title_orig", meta.get("title_orig", new_title_zh))
    if not isinstance(new_title_orig, str):
        raise CaptureError(400, "title_orig 必須為字串")
    new_title_orig = new_title_orig.strip() or new_title_zh

    new_author = body.get("author", meta.get("author", "未知作者"))
    if not isinstance(new_author, str) or not new_author.strip():
        raise CaptureError(400, "author 不可為空")
    new_author = new_author.strip()

    new_source_type = body.get("source_type", meta.get("source_type", "note"))
    if not isinstance(new_source_type, str) or new_source_type not in VALID_SOURCE_TYPES:
        raise CaptureError(
            400,
            f"無效的 source_type：{new_source_type!r}（允許：{', '.join(VALID_SOURCE_TYPES)}）",
        )

    new_source_url = validate_http_url(
        body.get("source_url", meta.get("source_url", "")),
        allow_empty=True,
    )

    new_status = body.get("status", meta.get("status", "待讀"))
    if not isinstance(new_status, str) or new_status not in VALID_STATUSES:
        raise CaptureError(
            400,
            f"無效的 status：{new_status!r}（允許：{', '.join(VALID_STATUSES)}）",
        )

    new_applied_note = body.get("applied_note", meta.get("applied_note", ""))
    if not isinstance(new_applied_note, str):
        raise CaptureError(400, "applied_note 必須為字串")
    new_applied_note = new_applied_note.strip()

    new_tags = normalize_tags(body.get("tags")) if "tags" in body else list(meta.get("tags", ["未分類"]))

    new_source_md = body.get("source_md")
    if new_source_md is not None:
        if not isinstance(new_source_md, str) or not new_source_md.strip():
            raise CaptureError(400, "source_md 不可為空")
        final_source_md = new_source_md if new_source_md.endswith("\n") else new_source_md + "\n"
    else:
        final_source_md = old_src_bytes.decode("utf-8")

    new_zh_md = body.get("zh_tw_md")
    if new_zh_md is not None:
        if not isinstance(new_zh_md, str) or not new_zh_md.strip():
            raise CaptureError(400, "zh_tw_md 不可為空")
        final_zh_md = new_zh_md if new_zh_md.endswith("\n") else new_zh_md + "\n"
    else:
        final_zh_md = old_zh_bytes.decode("utf-8")

    # 收集既有附圖檔名（避免追加新圖時覆蓋舊圖）
    existing_file_names = {Path(rel).name for rel in existing_assets}
    if assets_dir.is_dir():
        for p in assets_dir.iterdir():
            if p.is_file():
                existing_file_names.add(p.name)

    new_images = validate_uploaded_images(
        body.get("images"),
        existing_names=existing_file_names,
        max_count=MAX_MANUAL_IMAGES,
    )

    # 寫入前先執行整庫健康預檢
    _records, scan_errors, _warnings = scan_articles(root)
    if scan_errors:
        raise CaptureError(500, "文章庫完整性檢查失敗，未寫入變更", details=scan_errors)

    # 建立編輯備份目錄：backups/edit-<YYYYMMDD-HHMMSS>-<slug>/
    ts = datetime.now().strftime("%Y%m%d-%H%M%S")
    backups_root = root / "backups"
    backup_dir = backups_root / f"edit-{ts}-{slug}"
    seq = 2
    while backup_dir.exists():
        backup_dir = backups_root / f"edit-{ts}-{slug}-{seq}"
        seq += 1
    backup_dir.mkdir(parents=True, exist_ok=True)
    shutil.copy2(meta_path, backup_dir / "meta.json")
    shutil.copy2(src_path, backup_dir / "source.md")
    shutil.copy2(zh_path, backup_dir / "zh-tw.md")

    # 追加新圖、寫入文章檔與重建索引納入同一個 try 區塊，任一步失敗皆完整回滾（含移出新圖，不刪檔）
    updated_assets = list(existing_assets)
    written_assets: list[Path] = []
    try:
        if new_images:
            assets_dir.mkdir(parents=True, exist_ok=True)
            for fname, img_bytes in new_images:
                dst_asset = assets_dir / fname
                atomic_write_bytes(dst_asset, img_bytes)
                written_assets.append(dst_asset)
                rel = f"assets/{fname}"
                if rel not in updated_assets:
                    updated_assets.append(rel)

        # 更新 meta（保留原 id / slug / saved_at / 既有 assets）
        updated_meta = dict(meta)
        updated_meta["title_zh"] = new_title_zh
        updated_meta["title_orig"] = new_title_orig
        updated_meta["author"] = new_author
        updated_meta["source_type"] = new_source_type
        updated_meta["source_url"] = new_source_url
        updated_meta["tags"] = new_tags
        updated_meta["status"] = new_status
        updated_meta["applied_note"] = new_applied_note
        updated_meta["assets"] = updated_assets
        updated_meta["updated_at"] = now_iso()

        atomic_write_text(src_path, final_source_md)
        atomic_write_text(zh_path, final_zh_md)
        meta_sha = atomic_write_json(meta_path, updated_meta)
        idx_result = build_index(root)
    except Exception as exc:
        for restore_path, orig_bytes in (
            (meta_path, old_meta_bytes),
            (src_path, old_src_bytes),
            (zh_path, old_zh_bytes),
        ):
            try:
                atomic_write_bytes(restore_path, orig_bytes)
            except OSError:
                pass
        if written_assets:
            rollback_assets_dir = backup_dir / "rollback-assets"
            try:
                rollback_assets_dir.mkdir(parents=True, exist_ok=True)
                for asset_path in written_assets:
                    if asset_path.exists():
                        os.replace(asset_path, rollback_assets_dir / asset_path.name)
            except OSError:
                pass
        raise CaptureError(500, f"寫入文章或重建索引失敗，已完整回滾：{exc}") from exc

    return {
        "ok": True,
        "slug": slug,
        "meta": updated_meta,
        "meta_sha256": meta_sha,
        "backup_dir": backup_dir.name,
        "added_images": len(new_images),
        "status_counts": idx_result["status_counts"],
    }
