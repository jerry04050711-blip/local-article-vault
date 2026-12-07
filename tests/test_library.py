#!/usr/bin/env python3
"""Local Article Vault 自動化測試套件（全數於 tempfile.TemporaryDirectory 隔離執行）。

涵蓋：
1. 內建範例文章 Schema、必填欄位、非空正文、確定性 catalog.json、ARTICLE_VAULT_HOME 與 FTS5 中英文檢索
2. web/app.js Markdown 渲染器 XSS / 屬性注入 / 連結破壞回歸驗證（以 Node 實跑）
3. server.py 隔離臨時埠（port=0）：Host / Origin 白名單防 DNS Rebinding、/assets 安全圖片白名單、
   /raw symlink 庫外逃逸 403、目錄 symlink 403、meta.json 損壞 500 JSON、405 安全標頭與路徑穿越防護
4. ingest.py add 先驗證後建目錄、殘留空目錄恢復與 --update 備份
5. WebUI 手動收錄、線上編輯＋追加附圖與寫入失敗回滾、內建 SSRF 網址安全檢查與 fetch-url 圖片過濾
6. YouTube 影片原生支援（CLI、索引、HTTP API、yt-dlp 分流、160 語系原文軌鎖定、VTT 去重與縮圖容錯）
"""
from __future__ import annotations

import base64
import http.client
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
from html.parser import HTMLParser
from pathlib import Path
from unittest import mock
from urllib.parse import quote

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from build_index import build_index, collect_articles, scan_articles
from library_core import REQUIRED_META_FIELDS, resolve_vault_root, search_articles
from server import create_server

# 合法最小 PNG 與 JPEG 魔數位元組（供上傳與抓取測試使用）
VALID_PNG_BYTES = (
    b"\x89PNG\r\n\x1a\n"
    b"\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01\x08\x02\x00\x00\x00\x90wS\xde"
    b"\x00\x00\x00\x0cIDATx\x9cc\xf8\xcf\xc0\x00\x00\x03\x01\x01\x00\x18\xdd\x8d\xb0"
    b"\x00\x00\x00\x00IEND\xaeB`\x82"
)
VALID_JPEG_BYTES = b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00\xff\xd9"

SAMPLE_SLUG = "welcome-local-article-vault"
DEMO_SLUG_GUIDE = "2026-01-16-demo-fts-guide"
DEMO_SLUG_PALETTE = "2026-01-17-demo-mineral-palette"
DEMO_SLUG_ANIM = "2026-01-18-demo-motion-design"


def _write_demo_article(
    articles_dir: Path,
    *,
    art_id: str,
    slug: str,
    title_zh: str,
    title_orig: str,
    author: str,
    source_type: str,
    source_url: str,
    published_at: str,
    tags: list[str],
    status: str,
    applied_note: str,
    source_md: str,
    zh_tw_md: str,
    assets: dict[str, bytes] | None = None,
    raw_html: str | None = None,
    offline_ref: str | None = None,
) -> Path:
    art_dir = articles_dir / slug
    art_dir.mkdir(parents=True, exist_ok=True)
    asset_rels: list[str] = []
    if assets:
        assets_dir = art_dir / "assets"
        assets_dir.mkdir(parents=True, exist_ok=True)
        for fname, data in assets.items():
            (assets_dir / fname).write_bytes(data)
            asset_rels.append(f"assets/{fname}")
    if raw_html is not None:
        (art_dir / "raw.html").write_text(raw_html, encoding="utf-8")
    meta: dict = {
        "id": art_id,
        "slug": slug,
        "title_zh": title_zh,
        "title_orig": title_orig,
        "author": author,
        "source_type": source_type,
        "source_url": source_url,
        "published_at": published_at,
        "saved_at": published_at,
        "tags": tags,
        "status": status,
        "applied_note": applied_note,
        "assets": asset_rels,
        "original_local_source": f"test:{slug}",
    }
    if offline_ref:
        meta["offline_ref"] = offline_ref
    (art_dir / "source.md").write_text(source_md, encoding="utf-8")
    (art_dir / "zh-tw.md").write_text(zh_tw_md, encoding="utf-8")
    (art_dir / "meta.json").write_text(
        json.dumps(meta, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    return art_dir


def populate_demo_sandbox(sandbox: Path) -> None:
    """於隔離暫存目錄填入範例文章、測試附圖、raw.html 與前端靜態資源並建置索引。"""
    shutil.copytree(ROOT / "web", sandbox / "web")
    articles_dir = sandbox / "articles"
    articles_dir.mkdir(parents=True, exist_ok=True)

    # 1. 匯入專案內建範例文章
    shutil.copytree(ROOT / "examples" / "sample-article", articles_dir / SAMPLE_SLUG)

    # 2. 具 raw.html 與英文關鍵字 Skill 的教學文章
    _write_demo_article(
        articles_dir,
        art_id="art-002",
        slug=DEMO_SLUG_GUIDE,
        title_zh="大規模 Agent Skill 評測指南",
        title_orig="Evaluating Agent Skills at Scale",
        author="Demo Engineering Team",
        source_type="web_guide",
        source_url="https://example.com/agent-skills-guide",
        published_at="2026-01-16",
        tags=["AI", "Skill", "評測"],
        status="待落地",
        applied_note="整理 Agent Skill 評測清單",
        source_md="# Evaluating Agent Skills at Scale\n\nDesigning deterministic Skill benchmarks for local workflows.\n",
        zh_tw_md="# 大規模 Agent Skill 評測指南\n\n## 一句話核心總結\n\n建立可重複驗證的 Skill 評測基準。\n",
        raw_html="<!doctype html><html><body><h1>Evaluating Agent Skills at Scale</h1>"
        + ("<p>Snapshot payload line.</p>" * 40)
        + "</body></html>",
    )

    # 3. 具多張合法附圖與 offline_ref 的文章
    _write_demo_article(
        articles_dir,
        art_id="art-003",
        slug=DEMO_SLUG_PALETTE,
        title_zh="礦物配色設計實踐指南",
        title_orig="Mineral Pigment Palette Guide",
        author="Design Studio Demo",
        source_type="x_article",
        source_url="https://example.com/mineral-palette",
        published_at="2026-01-17",
        tags=["設計", "礦物配色"],
        status="已讀",
        applied_note="套用於本機 WebUI 主題配色",
        source_md="# Mineral Pigment Palette Guide\n\nNatural ochre and prussian tones for readable interfaces.\n",
        zh_tw_md="# 礦物配色設計實踐指南\n\n## 一句話核心總結\n\n以高對比礦物配色取代制式漸層。\n",
        assets={
            "photo_1.jpg": VALID_JPEG_BYTES,
            "photo_2.png": VALID_PNG_BYTES,
            "photo_3.png": VALID_PNG_BYTES,
        },
        offline_ref="offline-archives/mineral-palette-pack/",
    )

    # 4. 具中文「動畫」關鍵字的文章
    _write_demo_article(
        articles_dir,
        art_id="art-004",
        slug=DEMO_SLUG_ANIM,
        title_zh="介面連續過渡動畫最佳化",
        title_orig="Smooth UI Motion Optimization",
        author="Motion Lab Demo",
        source_type="github",
        source_url="https://example.com/motion-design",
        published_at="2026-01-18",
        tags=["前端", "動畫"],
        status="純參考",
        applied_note="參考狀態切換過渡節奏",
        source_md="# Smooth UI Motion Optimization\n\nInterruptible spring transitions and reduced-motion support.\n",
        zh_tw_md="# 介面連續過渡動畫最佳化\n\n## 一句話核心總結\n\n善用物理彈簧曲線消除生硬的介面跳轉動畫。\n",
    )

    build_index(sandbox)


class TagAttrInspector(HTMLParser):
    """收集 HTML 中每個標籤與屬性，供 XSS 回歸檢查使用。"""

    def __init__(self) -> None:
        super().__init__()
        self.tags: list[tuple[str, dict[str, str | None]]] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.tags.append((tag.lower(), {k.lower(): v for k, v in attrs}))


class TestSampleArticleIntegrityAndIndex(unittest.TestCase):
    """驗證內建範例文章、Schema、確定性 catalog.json、環境變數與 FTS5 索引。"""

    @classmethod
    def setUpClass(cls) -> None:
        cls._tmp_ctx = tempfile.TemporaryDirectory(prefix="article-vault-full-")
        cls.sandbox = Path(cls._tmp_ctx.name)
        populate_demo_sandbox(cls.sandbox)

    @classmethod
    def tearDownClass(cls) -> None:
        cls._tmp_ctx.cleanup()

    def test_sample_articles_valid_and_complete(self) -> None:
        records, errors = collect_articles(self.sandbox)
        self.assertEqual(errors, [], f"完整性檢查有誤：{errors}")
        self.assertEqual(len(records), 4)
        slugs = {r["meta"]["slug"] for r in records}
        self.assertEqual(slugs, {SAMPLE_SLUG, DEMO_SLUG_GUIDE, DEMO_SLUG_PALETTE, DEMO_SLUG_ANIM})

        for rec in records:
            m = rec["meta"]
            for field in REQUIRED_META_FIELDS:
                self.assertIn(field, m, f"{m['slug']} 缺少欄位 {field}")
            self.assertTrue(rec["source_md"].strip(), f"{m['slug']} source.md 不可為空")
            self.assertTrue(rec["zh_tw_md"].strip(), f"{m['slug']} zh-tw.md 不可為空")

    def test_catalog_deterministic_rebuild(self) -> None:
        cat_path = self.sandbox / "data" / "catalog.json"
        first_bytes = cat_path.read_bytes()
        info2 = build_index(self.sandbox)
        second_bytes = cat_path.read_bytes()
        self.assertTrue(info2["catalog_unchanged"])
        self.assertEqual(first_bytes, second_bytes)

    def test_fts5_english_and_chinese_search(self) -> None:
        db_path = self.sandbox / "data" / "index.sqlite"

        res_skill = search_articles(db_path, q="Skill")
        self.assertGreaterEqual(len(res_skill), 1)
        self.assertIn(DEMO_SLUG_GUIDE, [r["slug"] for r in res_skill])

        res_anim = search_articles(db_path, q="動畫")
        self.assertGreaterEqual(len(res_anim), 1)
        self.assertEqual(res_anim[0]["slug"], DEMO_SLUG_ANIM)

        res_palette = search_articles(db_path, q="礦物配色")
        self.assertTrue(any(r["slug"] == DEMO_SLUG_PALETTE for r in res_palette))

        res_sample = search_articles(db_path, q="全文索引")
        self.assertTrue(any(r["slug"] == SAMPLE_SLUG for r in res_sample))

        res_special = search_articles(db_path, q='127.0.0.1 "test" C++')
        self.assertIsInstance(res_special, list)

    def test_resolve_vault_root_env_override(self) -> None:
        with mock.patch.dict(os.environ, {"ARTICLE_VAULT_HOME": str(self.sandbox)}):
            self.assertEqual(resolve_vault_root(), self.sandbox.resolve())
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("ARTICLE_VAULT_HOME", None)
            self.assertEqual(resolve_vault_root(), ROOT.resolve())

    def test_save_skill_template_under_200_lines_and_generic(self) -> None:
        skill_path = ROOT / "skill" / "save" / "SKILL.md"
        self.assertTrue(skill_path.is_file())
        text = skill_path.read_text(encoding="utf-8")
        lines = text.splitlines()
        self.assertLessEqual(len(lines), 200, f"SKILL.md 超過 200 行（目前 {len(lines)} 行）")
        self.assertIn("ARTICLE_VAULT_HOME", text)
        self.assertIn("ingest.py", text)
        self.assertIn("錯誤恢復表", text)
        self.assertIn("127.0.0.1:5136", text)
        self.assertIn("$(date +%Y%m%d-%H%M%S)-${SLUG}", text)
        self.assertIn("半寫入檔案但無 `meta.json`", text)
        self.assertIn("run_check_url", text)


class TestFrontendMarkdownXSS(unittest.TestCase):
    """透過 Node 直接執行 web/app.js 驗證 Markdown 渲染器防屬性注入、XSS 與雙重跳脫。"""

    def test_malicious_markdown_vectors(self) -> None:
        node_bin = shutil.which("node")
        self.assertIsNotNone(node_bin, "需要本機 node 執行 web/app.js XSS 回歸測試")

        vectors = {
            "img_onerror": '![x https://e/onerror=location="javascript:alert\\x281\\x29"//](assets/a.jpg)',
            "link_onmouseover": "[x](https://a.com/(https://b/onmouseover=document.title=1//)",
            "link_asterisks": "[a](https://x.com/*a*/b)",
            "js_scheme": "[click](javascript:alert(1))",
            "rel_amp": "[Interactive & Non-Interactive Execution Design](docs/design.md)",
            "js_bold": '[**b** <i> & "q"](javascript:1)',
            "nested_img_in_href": "[x](https://a.com/![a onerror=alert(1)](assets/b.jpg))",
            "code_in_alt": '![`a" onerror=1`](assets/b.jpg)',
        }
        js_code = (
            "const { renderMarkdown } = require(process.argv[1]);\n"
            "const vectors = JSON.parse(process.argv[2]);\n"
            "const out = {};\n"
            "for (const [k, v] of Object.entries(vectors)) { out[k] = renderMarkdown(v, 'demo-slug'); }\n"
            "console.log(JSON.stringify(out));\n"
        )
        proc = subprocess.run(
            [node_bin, "-e", js_code, str(ROOT / "web" / "app.js"), json.dumps(vectors)],
            capture_output=True,
            text=True,
            check=True,
        )
        rendered = json.loads(proc.stdout)

        for name, html_out in rendered.items():
            inspector = TagAttrInspector()
            inspector.feed(html_out)
            for tag, attrs in inspector.tags:
                for attr_name in attrs:
                    self.assertFalse(
                        attr_name.startswith("on"),
                        f"向量 {name} 在 <{tag}> 注入事件屬性 {attr_name}：{html_out}",
                    )

        ins_img = TagAttrInspector()
        ins_img.feed(rendered["img_onerror"])
        self.assertEqual(len([t for t in ins_img.tags if t[0] == "img"]), 1)
        self.assertEqual(len([t for t in ins_img.tags if t[0] == "a"]), 0)

        ins_link = TagAttrInspector()
        ins_link.feed(rendered["link_onmouseover"])
        self.assertEqual(len([t for t in ins_link.tags if t[0] == "a"]), 1)

        ins_em = TagAttrInspector()
        ins_em.feed(rendered["link_asterisks"])
        em_links = [t for t in ins_em.tags if t[0] == "a"]
        self.assertEqual(len(em_links), 1)
        self.assertEqual(em_links[0][1].get("href"), "https://x.com/*a*/b")
        self.assertNotIn("<em>", rendered["link_asterisks"])

        ins_js = TagAttrInspector()
        ins_js.feed(rendered["js_scheme"])
        self.assertEqual([t for t in ins_js.tags if t[0] == "a"], [])

        self.assertIn("Interactive &amp; Non-Interactive Execution Design", rendered["rel_amp"])
        self.assertNotIn("&amp;amp;", rendered["rel_amp"])

        self.assertIn("<strong>b</strong>", rendered["js_bold"])
        self.assertNotIn("&lt;strong&gt;", rendered["js_bold"])
        self.assertIn("&lt;i&gt;", rendered["js_bold"])
        self.assertNotIn("&amp;amp;", rendered["js_bold"])

        ins_nested = TagAttrInspector()
        ins_nested.feed(rendered["nested_img_in_href"])
        self.assertEqual([t for t in ins_nested.tags if t[0] == "a"], [])
        ins_code_alt = TagAttrInspector()
        ins_code_alt.feed(rendered["code_in_alt"])
        self.assertEqual(len([t for t in ins_code_alt.tags if t[0] == "img"]), 1)

    def test_sample_article_markdown_renders_cleanly_without_xss(self) -> None:
        node_bin = shutil.which("node")
        self.assertIsNotNone(node_bin)
        sample_dir = ROOT / "examples" / "sample-article"
        docs = {
            f"{SAMPLE_SLUG}/source.md": {
                "slug": SAMPLE_SLUG,
                "md": (sample_dir / "source.md").read_text(encoding="utf-8"),
            },
            f"{SAMPLE_SLUG}/zh-tw.md": {
                "slug": SAMPLE_SLUG,
                "md": (sample_dir / "zh-tw.md").read_text(encoding="utf-8"),
            },
        }
        js_code = (
            "const fs = require('fs');\n"
            "const { renderMarkdown } = require(process.argv[1]);\n"
            "const docs = JSON.parse(fs.readFileSync(0, 'utf8'));\n"
            "const out = {};\n"
            "for (const [k, v] of Object.entries(docs)) { out[k] = renderMarkdown(v.md, v.slug); }\n"
            "process.stdout.write(JSON.stringify(out));\n"
        )
        proc = subprocess.run(
            [node_bin, "-e", js_code, str(ROOT / "web" / "app.js")],
            input=json.dumps(docs),
            capture_output=True,
            text=True,
            check=True,
        )
        rendered = json.loads(proc.stdout)
        self.assertEqual(len(rendered), 2)
        for doc_name, html_out in rendered.items():
            self.assertNotIn("&amp;amp;", html_out, f"{doc_name} 出現雙重跳脫 &amp;amp;")
            inspector = TagAttrInspector()
            inspector.feed(html_out)
            for tag, attrs in inspector.tags:
                for attr_name in attrs:
                    self.assertFalse(
                        attr_name.startswith("on"),
                        f"{doc_name} 在 <{tag}> 出現事件屬性 {attr_name}",
                    )


class TestWebServerSecurityAndReadOnly(unittest.TestCase):
    """在隔離沙箱臨時埠（port=0）驗證 GET/HEAD、DNS Rebinding 防護、白名單與安全標頭。"""

    @classmethod
    def setUpClass(cls) -> None:
        cls._tmp_ctx = tempfile.TemporaryDirectory(prefix="article-vault-srv-")
        cls.sandbox = Path(cls._tmp_ctx.name)
        populate_demo_sandbox(cls.sandbox)

        # 在隔離副本的 assets 放置非白名單檔案供安全測試
        assets_dir = cls.sandbox / "articles" / DEMO_SLUG_PALETTE / "assets"
        (assets_dir / "xss.svg").write_text("<svg onload=alert(1)></svg>", encoding="utf-8")
        (assets_dir / "page.html").write_text("<h1>not allowed</h1>", encoding="utf-8")
        (assets_dir / "script.js").write_text("alert(1)", encoding="utf-8")

        # 建立指向沙箱外部檔案的 raw.html symlink 供 symlink 逃逸測試
        outside_secret = cls.sandbox / "outside-secret.txt"
        outside_secret.write_text("SECRET_OUTSIDE_ARTICLE_DIR", encoding="utf-8")
        os.symlink(outside_secret, cls.sandbox / "articles" / DEMO_SLUG_ANIM / "raw.html")

        # 建立目錄層級 symlink 指向庫外目錄，測試 /api/articles、/assets、/raw 與 POST 皆須回 403
        outside_dir = cls.sandbox / "outside-article-dir"
        (outside_dir / "assets").mkdir(parents=True, exist_ok=True)
        (outside_dir / "meta.json").write_text('{"slug":"2026-01-19-dir-escape","assets":[]}', encoding="utf-8")
        (outside_dir / "source.md").write_text("secret source", encoding="utf-8")
        (outside_dir / "zh-tw.md").write_text("secret zh", encoding="utf-8")
        (outside_dir / "raw.html").write_text("<h1>secret raw</h1>", encoding="utf-8")
        (outside_dir / "assets" / "pic.jpg").write_bytes(VALID_JPEG_BYTES)
        os.symlink(outside_dir, cls.sandbox / "articles" / "2026-01-19-dir-escape")

        cls.expected_article_count = 4
        cls.httpd = create_server(port=0, root=cls.sandbox)
        cls.port = cls.httpd.server_port
        cls.thread = threading.Thread(target=cls.httpd.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.httpd.shutdown()
        cls.httpd.server_close()
        cls.thread.join(timeout=3)
        cls._tmp_ctx.cleanup()

    def _req(
        self,
        method: str,
        path: str,
        body: bytes | None = None,
        headers: dict[str, str] | None = None,
    ):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            conn.request(method, path, body=body, headers=headers or {})
            resp = conn.getresponse()
            data = resp.read()
            return resp.status, dict(resp.getheaders()), data
        finally:
            conn.close()

    def test_health_and_static_assets(self) -> None:
        status, headers, data = self._req("GET", "/api/health")
        self.assertEqual(status, 200)
        self.assertEqual(headers.get("X-Content-Type-Options"), "nosniff")
        self.assertEqual(headers.get("Referrer-Policy"), "no-referrer")
        self.assertIn("Content-Security-Policy", headers)
        payload = json.loads(data.decode("utf-8"))
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["article_count"], self.expected_article_count)
        self.assertTrue(payload["index_ready"])

        st_idx, _, idx_body = self._req("GET", "/")
        self.assertEqual(st_idx, 200)
        self.assertIn("文章收藏庫", idx_body.decode("utf-8"))
        self.assertNotIn("{{V}}", idx_body.decode("utf-8"))

        for static_path in ("/static/app.css?v=test", "/static/app.js?v=test"):
            st, _, body = self._req("GET", static_path)
            self.assertEqual(st, 200)
            self.assertGreater(len(body), 100)

    def test_host_and_origin_dns_rebinding_guards(self) -> None:
        st_bad_host, _, _ = self._req("GET", "/api/health", headers={"Host": f"evil.example:{self.port}"})
        self.assertEqual(st_bad_host, 403)

        st_ok_host, _, _ = self._req("GET", "/api/health", headers={"Host": f"localhost:{self.port}"})
        self.assertEqual(st_ok_host, 200)

        payload = json.dumps({"status": "已讀"}).encode("utf-8")
        st_post_host, _, _ = self._req(
            "POST",
            f"/api/articles/{DEMO_SLUG_GUIDE}/status",
            body=payload,
            headers={"Host": f"attacker.local:{self.port}", "Content-Type": "application/json"},
        )
        self.assertEqual(st_post_host, 403)

        st_post_origin, _, _ = self._req(
            "POST",
            f"/api/articles/{DEMO_SLUG_GUIDE}/status",
            body=payload,
            headers={
                "Host": f"127.0.0.1:{self.port}",
                "Origin": "https://evil.example",
                "Content-Type": "application/json",
            },
        )
        self.assertEqual(st_post_origin, 403)

    def test_articles_list_search_detail_and_asset_whitelist(self) -> None:
        st, _, body = self._req("GET", "/api/articles")
        self.assertEqual(st, 200)
        self.assertEqual(json.loads(body.decode("utf-8"))["count"], self.expected_article_count)

        st_q, _, body_q = self._req("GET", f"/api/articles?q={quote('動畫')}")
        self.assertEqual(st_q, 200)
        data_q = json.loads(body_q.decode("utf-8"))
        self.assertEqual(data_q["articles"][0]["slug"], DEMO_SLUG_ANIM)

        st_img, hdr_img, img_bytes = self._req("GET", f"/assets/{DEMO_SLUG_PALETTE}/photo_1.jpg")
        self.assertEqual(st_img, 200)
        self.assertEqual(hdr_img.get("Content-Type"), "image/jpeg")
        self.assertEqual(img_bytes, VALID_JPEG_BYTES)

        for blocked_name in ("xss.svg", "page.html", "script.js"):
            st_blk, _, _ = self._req("GET", f"/assets/{DEMO_SLUG_PALETTE}/{blocked_name}")
            self.assertEqual(st_blk, 404, f"非安全圖片未被擋下：{blocked_name}")

        st_raw, hdr_raw, raw_bytes = self._req("GET", f"/raw/{DEMO_SLUG_GUIDE}")
        self.assertEqual(st_raw, 200)
        self.assertIn("default-src 'none'", hdr_raw.get("Content-Security-Policy", ""))
        self.assertGreater(len(raw_bytes), 200)

        st_sym, _, _ = self._req("GET", f"/raw/{DEMO_SLUG_ANIM}")
        self.assertEqual(st_sym, 403)

        for escape_path in (
            "/api/articles/2026-01-19-dir-escape",
            "/assets/2026-01-19-dir-escape/pic.jpg",
            "/raw/2026-01-19-dir-escape",
        ):
            st_esc, _, _ = self._req("GET", escape_path)
            self.assertEqual(st_esc, 403, f"目錄 symlink 未攔截：{escape_path} -> {st_esc}")

        st_esc_post, _, _ = self._req(
            "POST",
            "/api/articles/2026-01-19-dir-escape/status",
            body=json.dumps({"status": "已讀"}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(st_esc_post, 403)

    def test_path_traversal_and_405_security_headers(self) -> None:
        traversal_paths = [
            f"/assets/{DEMO_SLUG_PALETTE}/../../meta.json",
            f"/assets/{DEMO_SLUG_PALETTE}/%2e%2e/%2e%2e/server.py",
            "/assets/../server.py",
            "/raw/../../etc/passwd",
            "/raw/%2e%2e/server.py",
            "/api/articles/..%2fserver.py",
        ]
        for p in traversal_paths:
            st, _, _ = self._req("GET", p)
            self.assertIn(st, (403, 404), f"路徑穿越未攔截：{p} -> HTTP {st}")

        for method in ("DELETE", "PUT"):
            st_405, hdr_405, _ = self._req(method, "/api/health")
            self.assertEqual(st_405, 405)
            self.assertEqual(hdr_405.get("X-Content-Type-Options"), "nosniff")
            self.assertEqual(hdr_405.get("Referrer-Policy"), "no-referrer")
            self.assertIn("Content-Security-Policy", hdr_405)


class TestMutationsCorruptMetaAndIngestIsolated(unittest.TestCase):
    """在獨立暫存目錄測試狀態更新 API、meta.json 損壞容錯與 ingest.py 完整行為。"""

    @classmethod
    def setUpClass(cls) -> None:
        cls._tmp_mut = tempfile.TemporaryDirectory(prefix="article-vault-mut-")
        cls.sandbox = Path(cls._tmp_mut.name)
        populate_demo_sandbox(cls.sandbox)

        cls._tmp_corrupt = tempfile.TemporaryDirectory(prefix="article-vault-corrupt-")
        cls.corrupt_sandbox = Path(cls._tmp_corrupt.name)
        shutil.copytree(ROOT / "web", cls.corrupt_sandbox / "web")
        c_articles = cls.corrupt_sandbox / "articles"
        c_articles.mkdir(parents=True, exist_ok=True)

        cls.good_slug = "2026-01-20-good-article"
        cls.bad_json_slug = "2026-01-20-bad-json"
        cls.array_meta_slug = "2026-01-20-array-meta"
        cls.bad_utf8_meta_slug = "2026-01-20-bad-utf8-meta"
        cls.bad_utf8_src_slug = "2026-01-20-bad-utf8-src"
        cls.bad_assets_slug = "2026-01-20-bad-assets"

        for idx, s in enumerate(
            (
                cls.good_slug,
                cls.bad_json_slug,
                cls.array_meta_slug,
                cls.bad_utf8_meta_slug,
                cls.bad_utf8_src_slug,
                cls.bad_assets_slug,
            ),
            1,
        ):
            _write_demo_article(
                c_articles,
                art_id=f"art-{idx:03d}",
                slug=s,
                title_zh=f"測試文章 {idx}",
                title_orig=f"Test Article {idx}",
                author="Test Author",
                source_type="note",
                source_url="",
                published_at="2026-01-20",
                tags=["測試"],
                status="待讀",
                applied_note="",
                source_md="# Source\n\nBody.\n",
                zh_tw_md="# 解析\n\n## 一句話核心總結\n\n摘要內容。\n",
            )
        build_index(cls.corrupt_sandbox)

        (c_articles / cls.bad_json_slug / "meta.json").write_text("{corrupt json", encoding="utf-8")
        (c_articles / cls.array_meta_slug / "meta.json").write_text("[1, 2]", encoding="utf-8")
        (c_articles / cls.bad_utf8_meta_slug / "meta.json").write_bytes(b"\xff\xfe")
        (c_articles / cls.bad_utf8_src_slug / "source.md").write_bytes(b"\xff\xfe")
        bad_assets_meta = json.loads(
            (c_articles / cls.bad_assets_slug / "meta.json").read_text(encoding="utf-8")
        )
        bad_assets_meta["assets"] = [123]
        (c_articles / cls.bad_assets_slug / "meta.json").write_text(
            json.dumps(bad_assets_meta, ensure_ascii=False), encoding="utf-8"
        )

        cls.httpd = create_server(port=0, root=cls.sandbox)
        cls.port = cls.httpd.server_port
        cls.thread = threading.Thread(target=cls.httpd.serve_forever, daemon=True)
        cls.thread.start()

        cls.corrupt_httpd = create_server(port=0, root=cls.corrupt_sandbox)
        cls.corrupt_port = cls.corrupt_httpd.server_port
        cls.corrupt_thread = threading.Thread(target=cls.corrupt_httpd.serve_forever, daemon=True)
        cls.corrupt_thread.start()

    @classmethod
    def tearDownClass(cls) -> None:
        for srv, th in ((cls.httpd, cls.thread), (cls.corrupt_httpd, cls.corrupt_thread)):
            srv.shutdown()
            srv.server_close()
            th.join(timeout=3)
        cls._tmp_mut.cleanup()
        cls._tmp_corrupt.cleanup()

    def _req(
        self,
        port: int,
        method: str,
        path: str,
        payload: bytes | None = None,
        headers: dict[str, str] | None = None,
    ):
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        try:
            conn.request(method, path, body=payload, headers=headers or {})
            resp = conn.getresponse()
            raw = resp.read()
            return resp.status, dict(resp.getheaders()), json.loads(raw.decode("utf-8"))
        finally:
            conn.close()

    def test_status_post_api_and_origin_accept(self) -> None:
        slug = DEMO_SLUG_GUIDE

        st_bad, _, _ = self._req(
            self.port,
            "POST",
            f"/api/articles/{slug}/status",
            b'{"status": "\xe5\xb7\xb2\xe8\x90\xbd\xe5\x9c\xb0"}',
            {"Content-Type": "text/plain"},
        )
        self.assertEqual(st_bad, 415)

        st_inv, _, _ = self._req(
            self.port,
            "POST",
            f"/api/articles/{slug}/status",
            json.dumps({"status": "無效狀態"}).encode("utf-8"),
            {"Content-Type": "application/json"},
        )
        self.assertEqual(st_inv, 400)

        st_ok, _, resp = self._req(
            self.port,
            "POST",
            f"/api/articles/{slug}/status",
            json.dumps({"status": "已落地", "applied_note": "單元測試驗證狀態更新"}).encode("utf-8"),
            {
                "Content-Type": "application/json; charset=utf-8",
                "Origin": f"http://127.0.0.1:{self.port}",
            },
        )
        self.assertEqual(st_ok, 200)
        self.assertTrue(resp["ok"])
        self.assertEqual(resp["meta"]["status"], "已落地")
        self.assertTrue((self.sandbox / "backups" / resp["backup"]).is_file())

    def test_corrupt_and_non_object_meta_and_preflight_guard(self) -> None:
        for bad_slug in (
            self.bad_json_slug,
            self.array_meta_slug,
            self.bad_utf8_meta_slug,
            self.bad_utf8_src_slug,
            self.bad_assets_slug,
        ):
            st_get, hdr_get, body_get = self._req(self.corrupt_port, "GET", f"/api/articles/{bad_slug}")
            self.assertEqual(st_get, 500, f"{bad_slug} GET 未回 500：{st_get}")
            self.assertFalse(body_get["ok"])
            self.assertEqual(hdr_get.get("X-Content-Type-Options"), "nosniff")

            st_post, hdr_post, body_post = self._req(
                self.corrupt_port,
                "POST",
                f"/api/articles/{bad_slug}/status",
                json.dumps({"status": "已讀"}).encode("utf-8"),
                {"Content-Type": "application/json"},
            )
            self.assertEqual(st_post, 500, f"{bad_slug} POST 未回 500：{st_post}")
            self.assertFalse(body_post["ok"])
            self.assertEqual(hdr_post.get("X-Content-Type-Options"), "nosniff")

        _recs, scan_errs, _warns = scan_articles(self.corrupt_sandbox)
        self.assertTrue(any(self.bad_utf8_meta_slug in e for e in scan_errs))
        self.assertTrue(any(self.bad_utf8_src_slug in e for e in scan_errs))

        good_meta_path = self.corrupt_sandbox / "articles" / self.good_slug / "meta.json"
        before_bytes = good_meta_path.read_bytes()

        st_pre, _, body_pre = self._req(
            self.corrupt_port,
            "POST",
            f"/api/articles/{self.good_slug}/status",
            json.dumps({"status": "待讀"}).encode("utf-8"),
            {"Content-Type": "application/json"},
        )
        self.assertEqual(st_pre, 500)
        self.assertFalse(body_pre["ok"])
        self.assertEqual(good_meta_path.read_bytes(), before_bytes)

        for target_slug in (self.good_slug, self.bad_utf8_meta_slug):
            r_cli = subprocess.run(
                [
                    sys.executable,
                    str(ROOT / "ingest.py"),
                    "--root",
                    str(self.corrupt_sandbox),
                    "status",
                    target_slug,
                    "待讀",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r_cli.returncode, 1)
            self.assertNotIn("Traceback", r_cli.stderr)
            self.assertIn("錯誤", r_cli.stderr)
        self.assertEqual(good_meta_path.read_bytes(), before_bytes)

    def test_ingest_prevalidation_no_orphan_and_empty_dir_tolerance(self) -> None:
        src_tmp = self.sandbox / "demo_src.md"
        zh_tmp = self.sandbox / "demo_zh.md"
        bad_svg = self.sandbox / "bad.svg"
        src_tmp.write_text("# Demo Source\n\nOriginal technical note about SQLite FTS5.\n", encoding="utf-8")
        zh_tmp.write_text("# 範例文章\n\n## 一句話核心總結\n\n測試收錄流程與索引更新。\n", encoding="utf-8")
        bad_svg.write_text("<svg></svg>", encoding="utf-8")

        bad_slug_1 = "2026-01-21-should-not-create-1"
        r_miss = subprocess.run(
            [
                sys.executable,
                str(ROOT / "ingest.py"),
                "--root",
                str(self.sandbox),
                "add",
                "--slug",
                bad_slug_1,
                "--title-zh",
                "失敗測試一",
                "--source-file",
                str(src_tmp),
                "--zh-file",
                str(zh_tmp),
                "--asset",
                str(self.sandbox / "nonexistent.jpg"),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(r_miss.returncode, 2)
        self.assertFalse((self.sandbox / "articles" / bad_slug_1).exists())

        bad_slug_2 = "2026-01-21-should-not-create-2"
        r_svg = subprocess.run(
            [
                sys.executable,
                str(ROOT / "ingest.py"),
                "--root",
                str(self.sandbox),
                "add",
                "--slug",
                bad_slug_2,
                "--title-zh",
                "失敗測試二",
                "--source-file",
                str(src_tmp),
                "--zh-file",
                str(zh_tmp),
                "--asset",
                str(bad_svg),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(r_svg.returncode, 2)
        self.assertFalse((self.sandbox / "articles" / bad_slug_2).exists())

        orphan_slug = "2026-01-21-orphan-recover"
        (self.sandbox / "articles" / orphan_slug / "assets").mkdir(parents=True, exist_ok=True)
        _recs, errs, warns = scan_articles(self.sandbox)
        self.assertEqual(errs, [])
        self.assertTrue(any(orphan_slug in w for w in warns))
        idx_res = build_index(self.sandbox)
        self.assertGreaterEqual(idx_res["article_count"], 1)

        base_cmd = [
            sys.executable,
            str(ROOT / "ingest.py"),
            "--root",
            str(self.sandbox),
            "add",
            "--slug",
            orphan_slug,
            "--title-zh",
            "殘留目錄補寫測試",
            "--author",
            "測試作者",
            "--source-type",
            "note",
            "--tags",
            "測試,FTS5",
            "--status",
            "待讀",
            "--source-file",
            str(src_tmp),
            "--zh-file",
            str(zh_tmp),
        ]
        r1 = subprocess.run(base_cmd, capture_output=True, text=True, check=False)
        self.assertEqual(r1.returncode, 0, r1.stderr)

        r2 = subprocess.run(base_cmd, capture_output=True, text=True, check=False)
        self.assertEqual(r2.returncode, 2)

        r3 = subprocess.run(base_cmd + ["--update", "--status", "已讀"], capture_output=True, text=True, check=False)
        self.assertEqual(r3.returncode, 0, r3.stderr)
        self.assertIn("既有檔已備份", r3.stdout)

        r4 = subprocess.run(
            [
                sys.executable,
                str(ROOT / "ingest.py"),
                "--root",
                str(self.sandbox),
                "status",
                orphan_slug,
                "純參考",
                "--note",
                "CLI 狀態切換測試",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(r4.returncode, 0, r4.stderr)
        meta = json.loads(
            (self.sandbox / "articles" / orphan_slug / "meta.json").read_text(encoding="utf-8")
        )
        self.assertEqual(meta["status"], "純參考")
        self.assertEqual(meta["applied_note"], "CLI 狀態切換測試")


class TestManualCreateEditAndFetchUrl(unittest.TestCase):
    """在隔離沙箱與臨時埠驗證三大寫入端點：手動新增、線上編輯、網址安全抓取。"""

    @classmethod
    def setUpClass(cls) -> None:
        cls._tmp_main = tempfile.TemporaryDirectory(prefix="article-vault-gui-")
        cls.sandbox = Path(cls._tmp_main.name)
        populate_demo_sandbox(cls.sandbox)

        cls.httpd = create_server(port=0, root=cls.sandbox)
        cls.port = cls.httpd.server_port
        cls.thread = threading.Thread(target=cls.httpd.serve_forever, daemon=True)
        cls.thread.start()

        cls._tmp_corrupt = tempfile.TemporaryDirectory(prefix="article-vault-edit-corrupt-")
        cls.corrupt_sandbox = Path(cls._tmp_corrupt.name)
        populate_demo_sandbox(cls.corrupt_sandbox)
        cls.good_slug = DEMO_SLUG_ANIM
        (cls.corrupt_sandbox / "articles" / DEMO_SLUG_GUIDE / "meta.json").write_text(
            "{broken", encoding="utf-8"
        )

        outside_dir = cls.corrupt_sandbox / "outside-edit-target"
        outside_dir.mkdir(parents=True, exist_ok=True)
        (outside_dir / "meta.json").write_text('{"slug":"2026-01-22-edit-escape","assets":[]}', encoding="utf-8")
        (outside_dir / "source.md").write_text("outside source\n", encoding="utf-8")
        (outside_dir / "zh-tw.md").write_text("outside zh\n", encoding="utf-8")
        os.symlink(outside_dir, cls.corrupt_sandbox / "articles" / "2026-01-22-edit-escape")

        cls.corrupt_httpd = create_server(port=0, root=cls.corrupt_sandbox)
        cls.corrupt_port = cls.corrupt_httpd.server_port
        cls.corrupt_thread = threading.Thread(target=cls.corrupt_httpd.serve_forever, daemon=True)
        cls.corrupt_thread.start()

    @classmethod
    def tearDownClass(cls) -> None:
        for srv, th in ((cls.httpd, cls.thread), (cls.corrupt_httpd, cls.corrupt_thread)):
            srv.shutdown()
            srv.server_close()
            th.join(timeout=3)
        cls._tmp_main.cleanup()
        cls._tmp_corrupt.cleanup()

    def _req_json(
        self,
        port: int,
        method: str,
        path: str,
        payload: dict | None = None,
        headers: dict[str, str] | None = None,
    ):
        hdrs = {"Content-Type": "application/json"}
        if headers:
            hdrs.update(headers)
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8") if payload is not None else None
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=15)
        try:
            conn.request(method, path, body=body, headers=hdrs)
            resp = conn.getresponse()
            raw = resp.read()
            return resp.status, dict(resp.getheaders()), json.loads(raw.decode("utf-8"))
        finally:
            conn.close()

    def test_manual_create_with_valid_images_and_fts5(self) -> None:
        payload = {
            "title_zh": "手動收錄測試筆記 Alpha",
            "title_orig": "Manual Capture Alpha",
            "author": "測試作者",
            "source_type": "note",
            "source_url": "https://example.com/manual-alpha",
            "tags": ["手工筆記", "光柵圖驗證"],
            "status": "待讀",
            "applied_note": "WebUI 手動收錄單元測試",
            "zh_tw_md": "# 手動收錄測試筆記 Alpha\n\n## 一句話核心總結\n\n這是一則包含獨特檢索詞「礦石晶格測試碼」的繁中筆記。\n",
            "source_md": "# Manual Capture Alpha\n\nOriginal source body for FTS5.\n",
            "images": [
                {"filename": "../evil/sample.png", "data_base64": base64.b64encode(VALID_PNG_BYTES).decode("ascii")},
                {"filename": "photo.jpeg", "data_base64": base64.b64encode(VALID_JPEG_BYTES).decode("ascii")},
            ],
        }
        st, _, data = self._req_json(self.port, "POST", "/api/articles", payload)
        self.assertEqual(st, 201, data)
        self.assertTrue(data["ok"])
        self.assertEqual(data["image_count"], 2)
        slug = data["slug"]
        self.assertTrue((self.sandbox / "articles" / slug / "meta.json").is_file())
        self.assertEqual(len(data["meta"]["assets"]), 2)
        for rel in data["meta"]["assets"]:
            self.assertTrue((self.sandbox / "articles" / slug / rel).is_file())

        hits = search_articles(self.sandbox / "data" / "index.sqlite", q="礦石晶格測試碼")
        self.assertTrue(any(h["slug"] == slug for h in hits))

        # 同標題再次新增自動防撞名（-2）而不覆蓋舊篇
        st2, _, data2 = self._req_json(self.port, "POST", "/api/articles", payload)
        self.assertEqual(st2, 201)
        self.assertNotEqual(data2["slug"], slug)
        self.assertTrue(data2["slug"].endswith("-2"))

        # 省略 author 時應使用通用預設值「未知作者」
        st3, _, data3 = self._req_json(
            self.port,
            "POST",
            "/api/articles",
            {"title_zh": "省略作者測試筆記", "zh_tw_md": "# 測試\n\n正文內容。\n"},
        )
        self.assertEqual(st3, 201, data3)
        self.assertEqual(data3["meta"]["author"], "未知作者")

    def test_manual_create_rejects_invalid_images_url_and_host_origin(self) -> None:
        before_dirs = {p.name for p in (self.sandbox / "articles").iterdir()}

        for bad_name, content in (("evil.svg", b"<svg onload=alert(1)></svg>"), ("x.html", b"<h1>bad</h1>")):
            st, _, resp = self._req_json(
                self.port,
                "POST",
                "/api/articles",
                {
                    "title_zh": "不應建檔的非法圖片",
                    "zh_tw_md": "測試正文",
                    "images": [{"filename": bad_name, "data_base64": base64.b64encode(content).decode("ascii")}],
                },
            )
            self.assertEqual(st, 400, f"{bad_name} 未回 400：{resp}")
            self.assertFalse(resp["ok"])

        st_fake, _, resp_fake = self._req_json(
            self.port,
            "POST",
            "/api/articles",
            {
                "title_zh": "假 PNG 測試",
                "zh_tw_md": "測試正文",
                "images": [
                    {
                        "filename": "fake.png",
                        "data_base64": base64.b64encode(b"<html><script>alert(1)</script></html>").decode("ascii"),
                    }
                ],
            },
        )
        self.assertEqual(st_fake, 400, resp_fake)

        st_js, _, resp_js = self._req_json(
            self.port,
            "POST",
            "/api/articles",
            {
                "title_zh": "非法網址測試",
                "source_url": "javascript:alert(1)",
                "zh_tw_md": "測試正文",
            },
        )
        self.assertEqual(st_js, 400, resp_js)

        st_host, _, _ = self._req_json(
            self.port,
            "POST",
            "/api/articles",
            {"title_zh": "Host 測試", "zh_tw_md": "正文"},
            headers={"Host": f"evil.example:{self.port}"},
        )
        self.assertEqual(st_host, 403)

        st_origin, _, _ = self._req_json(
            self.port,
            "POST",
            "/api/articles",
            {"title_zh": "Origin 測試", "zh_tw_md": "正文"},
            headers={"Origin": "https://attacker.example"},
        )
        self.assertEqual(st_origin, 403)

        after_dirs = {p.name for p in (self.sandbox / "articles").iterdir()}
        self.assertEqual(after_dirs, before_dirs)

    def test_edit_existing_article_and_guards(self) -> None:
        slug = DEMO_SLUG_PALETTE
        art_dir = self.sandbox / "articles" / slug
        old_meta = json.loads((art_dir / "meta.json").read_text(encoding="utf-8"))
        old_asset_count = len(old_meta["assets"])
        self.assertEqual(old_asset_count, 3)

        st, _, resp = self._req_json(
            self.port,
            "POST",
            f"/api/articles/{slug}/edit",
            {
                "title_zh": old_meta["title_zh"] + "（已修訂）",
                "tags": list(old_meta["tags"]) + ["線上編輯驗證"],
                "applied_note": "已由 WebUI 編輯測試更新",
                "zh_tw_md": (art_dir / "zh-tw.md").read_text(encoding="utf-8")
                + "\n\n補充段落：專屬編輯關鍵詞「黑曜石校驗碼」。\n",
                "images": [
                    {
                        "filename": "appended_shot.png",
                        "data_base64": base64.b64encode(VALID_PNG_BYTES).decode("ascii"),
                    }
                ],
            },
        )
        self.assertEqual(st, 200, resp)
        self.assertTrue(resp["ok"])
        self.assertEqual(resp["added_images"], 1)
        self.assertEqual(len(resp["meta"]["assets"]), old_asset_count + 1)
        for rel in old_meta["assets"]:
            self.assertIn(rel, resp["meta"]["assets"])
            self.assertTrue((art_dir / rel).is_file())

        bk_dir = self.sandbox / "backups" / resp["backup_dir"]
        self.assertTrue((bk_dir / "meta.json").is_file())
        self.assertTrue((bk_dir / "source.md").is_file())
        self.assertTrue((bk_dir / "zh-tw.md").is_file())

        hits = search_articles(self.sandbox / "data" / "index.sqlite", q="黑曜石校驗碼")
        self.assertTrue(any(h["slug"] == slug for h in hits))

        st_sym, _, _ = self._req_json(
            self.corrupt_port,
            "POST",
            "/api/articles/2026-01-22-edit-escape/edit",
            {"title_zh": "嘗試編輯 symlink", "zh_tw_md": "test"},
        )
        self.assertEqual(st_sym, 403)

        good_dir = self.corrupt_sandbox / "articles" / self.good_slug
        before_meta = (good_dir / "meta.json").read_bytes()
        before_zh = (good_dir / "zh-tw.md").read_bytes()
        st_corrupt, _, resp_corrupt = self._req_json(
            self.corrupt_port,
            "POST",
            f"/api/articles/{self.good_slug}/edit",
            {"title_zh": "不應寫入的修改", "zh_tw_md": "不應寫入的正文"},
        )
        self.assertEqual(st_corrupt, 500)
        self.assertFalse(resp_corrupt["ok"])
        self.assertEqual((good_dir / "meta.json").read_bytes(), before_meta)
        self.assertEqual((good_dir / "zh-tw.md").read_bytes(), before_zh)

    def test_fetch_url_blocks_private_reserved_and_file_with_builtin_checker(self) -> None:
        """內建 SSRF 安全檢查必須擋下本機、私有網段、雲端 metadata、RFC 5737 保留網段、帳密 URL 與 file://。"""
        before_dirs = {p.name for p in (self.sandbox / "articles").iterdir()}
        for blocked_url in (
            "http://127.0.0.1:8080/",
            "http://localhost/admin",
            "http://169.254.169.254/latest/meta-data/",
            "http://10.0.0.1/internal",
            "http://192.168.1.1/router",
            "http://203.0.113.10/test-net-3",
            "http://198.51.100.10/test-net-2",
            "http://demo:secret@203.0.113.10/path",
            "file:///etc/passwd",
        ):
            st, _, resp = self._req_json(
                self.port,
                "POST",
                "/api/articles/fetch-url",
                {"url": blocked_url, "tags": ["安全測試"], "status": "待讀"},
            )
            self.assertEqual(st, 400, f"危險網址未被安全檢查阻擋：{blocked_url} -> {st} {resp}")
            self.assertFalse(resp["ok"])
            self.assertIn("安全檢查", resp["error"])
        after_dirs = {p.name for p in (self.sandbox / "articles").iterdir()}
        self.assertEqual(after_dirs, before_dirs)

    def test_fetch_url_mock_success_and_image_filtering(self) -> None:
        with tempfile.TemporaryDirectory(prefix="article-vault-fetch-mock-") as tmp_str:
            mock_sandbox = Path(tmp_str)
            populate_demo_sandbox(mock_sandbox)

            sample_html = (
                "<!doctype html><html><head>"
                "<title>Mock Web Capture Guide</title>"
                '<meta name="author" content="Mock Author">'
                "</head><body><main>"
                "<h1>Mock Web Capture Guide</h1>"
                "<p>這是一篇模擬公開網頁，包含獨特關鍵字「翡翠抓取測試文」與三張候選圖片。</p>"
                '<img src="https://cdn.example.com/ok.png">'
                '<img src="https://cdn.example.com/evil.svg">'
                '<img src="https://cdn.example.com/too_big.png">'
                "</main></body></html>"
            ).encode("utf-8")

            oversized_png = VALID_PNG_BYTES + (b"\x00" * (8 * 1024 * 1024 + 16))

            def fake_checker(url: str) -> tuple[bool, str]:
                if "127.0.0.1" in url or url.startswith("file://"):
                    return False, f"BLOCKED {url} mocked"
                return True, f"OK {url}"

            def fake_page_fetcher(url: str) -> dict:
                return {
                    "status": 200,
                    "final_url": url,
                    "content_type": "text/html; charset=utf-8",
                    "body": sample_html,
                }

            def fake_image_fetcher(img_url: str) -> bytes | None:
                if img_url.endswith("ok.png"):
                    return VALID_PNG_BYTES
                if img_url.endswith("evil.svg"):
                    return b"<svg onload=alert(1)></svg>"
                if img_url.endswith("too_big.png"):
                    return oversized_png
                return None

            srv = create_server(
                port=0,
                root=mock_sandbox,
                url_checker=fake_checker,
                page_fetcher=fake_page_fetcher,
                image_fetcher=fake_image_fetcher,
            )
            th = threading.Thread(target=srv.serve_forever, daemon=True)
            th.start()
            try:
                st, _, data = self._req_json(
                    srv.server_port,
                    "POST",
                    "/api/articles/fetch-url",
                    {
                        "url": "https://example.com/mock-guide",
                        "tags": ["網頁擷取", "自動化"],
                        "status": "待讀",
                        "download_images": True,
                    },
                )
                self.assertEqual(st, 201, data)
                self.assertTrue(data["ok"])
                self.assertEqual(data["image_count"], 1)
                self.assertEqual(len(data["meta"]["assets"]), 1)
                self.assertTrue(data["meta"]["assets"][0].endswith(".png"))
                self.assertTrue(data["has_raw_html"])
                self.assertIn(data["slug"], data["enrich_prompt"])
                self.assertIn("zh-tw.md", data["enrich_prompt"])

                art_dir = mock_sandbox / "articles" / data["slug"]
                self.assertTrue((art_dir / "raw.html").is_file())
                self.assertTrue((art_dir / "source.md").is_file())
                self.assertTrue((art_dir / "zh-tw.md").is_file())
                self.assertIn("尚未由 AI 補寫深度解析", (art_dir / "zh-tw.md").read_text(encoding="utf-8"))

                hits = search_articles(mock_sandbox / "data" / "index.sqlite", q="翡翠抓取測試文")
                self.assertTrue(any(h["slug"] == data["slug"] for h in hits))
            finally:
                srv.shutdown()
                srv.server_close()
                th.join(timeout=3)

    def test_edit_rollback_moves_new_assets_on_build_index_and_write_failure(self) -> None:
        """編輯附帶新圖時，無論 build_index 或寫檔中途失敗，三文字檔逐位元組還原且新圖移至 backups/edit-*/rollback-assets/。"""
        import web_capture

        slug = DEMO_SLUG_PALETTE
        art_dir = self.sandbox / "articles" / slug
        assets_dir = art_dir / "assets"
        backups_dir = self.sandbox / "backups"

        before_meta = (art_dir / "meta.json").read_bytes()
        before_src = (art_dir / "source.md").read_bytes()
        before_zh = (art_dir / "zh-tw.md").read_bytes()
        before_assets = sorted(p.name for p in assets_dir.iterdir() if p.is_file())
        before_backups = {p.name for p in backups_dir.iterdir()} if backups_dir.is_dir() else set()

        with mock.patch.object(web_capture, "build_index", side_effect=RuntimeError("simulated index failure")):
            st, _, resp = self._req_json(
                self.port,
                "POST",
                f"/api/articles/{slug}/edit",
                {
                    "title_zh": "不應留下的標題修改",
                    "zh_tw_md": "# 不應留下的繁中正文\n",
                    "source_md": "# 不應留下的原文\n",
                    "images": [
                        {
                            "filename": "orphan_build_fail.png",
                            "data_base64": base64.b64encode(VALID_PNG_BYTES).decode("ascii"),
                        }
                    ],
                },
            )
        self.assertEqual(st, 500, resp)
        self.assertFalse(resp["ok"])
        self.assertEqual((art_dir / "meta.json").read_bytes(), before_meta)
        self.assertEqual((art_dir / "source.md").read_bytes(), before_src)
        self.assertEqual((art_dir / "zh-tw.md").read_bytes(), before_zh)
        self.assertEqual(sorted(p.name for p in assets_dir.iterdir() if p.is_file()), before_assets)
        self.assertFalse((assets_dir / "orphan_build_fail.png").exists())

        new_backups = {p.name for p in backups_dir.iterdir()} - before_backups
        self.assertEqual(len(new_backups), 1)
        rb_dir = backups_dir / next(iter(new_backups)) / "rollback-assets"
        self.assertTrue((rb_dir / "orphan_build_fail.png").is_file())

        before_backups_2 = {p.name for p in backups_dir.iterdir()}
        real_atomic_write_text = web_capture.atomic_write_text
        call_count = {"n": 0}

        def flaky_atomic_write_text(path: Path, text: str) -> str:
            call_count["n"] += 1
            if call_count["n"] == 2:
                raise OSError("simulated mid-write disk error")
            return real_atomic_write_text(path, text)

        with mock.patch.object(web_capture, "atomic_write_text", side_effect=flaky_atomic_write_text):
            st2, _, resp2 = self._req_json(
                self.port,
                "POST",
                f"/api/articles/{slug}/edit",
                {
                    "title_zh": "中途失敗不應留下的標題",
                    "zh_tw_md": "# 中途失敗繁中正文\n",
                    "source_md": "# 中途失敗原文\n",
                    "images": [
                        {
                            "filename": "orphan_mid_write.png",
                            "data_base64": base64.b64encode(VALID_PNG_BYTES).decode("ascii"),
                        }
                    ],
                },
            )
        self.assertEqual(st2, 500, resp2)
        self.assertFalse(resp2["ok"])
        self.assertEqual((art_dir / "meta.json").read_bytes(), before_meta)
        self.assertEqual((art_dir / "source.md").read_bytes(), before_src)
        self.assertEqual((art_dir / "zh-tw.md").read_bytes(), before_zh)
        self.assertEqual(sorted(p.name for p in assets_dir.iterdir() if p.is_file()), before_assets)
        self.assertFalse((assets_dir / "orphan_mid_write.png").exists())

        new_backups_2 = {p.name for p in backups_dir.iterdir()} - before_backups_2
        self.assertEqual(len(new_backups_2), 1)
        rb_dir_2 = backups_dir / next(iter(new_backups_2)) / "rollback-assets"
        self.assertTrue((rb_dir_2 / "orphan_mid_write.png").is_file())

    def test_fetch_url_rejects_non_bool_download_images(self) -> None:
        st, _, resp = self._req_json(
            self.port,
            "POST",
            "/api/articles/fetch-url",
            {
                "url": "https://example.com/non-bool-flag",
                "download_images": "false",
            },
        )
        self.assertEqual(st, 400, resp)
        self.assertFalse(resp["ok"])
        self.assertIn("download_images", resp["error"])


class TestYouTubeNativeSupport(unittest.TestCase):
    """驗證 YouTube 影片原生收錄（CLI、索引、HTTP API、yt-dlp 分流、字幕解析與前端/Skill 斷言）。"""

    def _req_json(
        self,
        port: int,
        method: str,
        path: str,
        payload: dict | None = None,
    ) -> tuple[int, dict]:
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        try:
            headers = {"Host": f"127.0.0.1:{port}"}
            body = None
            if payload is not None:
                body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
                headers["Content-Type"] = "application/json"
                headers["Origin"] = f"http://127.0.0.1:{port}"
            conn.request(method, path, body=body, headers=headers)
            resp = conn.getresponse()
            raw = resp.read().decode("utf-8")
            return resp.status, json.loads(raw)
        finally:
            conn.close()

    def test_youtube_cli_ingest_index_search_stats_and_http_filter(self) -> None:
        with tempfile.TemporaryDirectory(prefix="article-vault-yt-cli-") as tmp_str:
            tmp_root = Path(tmp_str)
            (tmp_root / "articles").mkdir(parents=True)
            shutil.copytree(ROOT / "web", tmp_root / "web")

            src_file = tmp_root / "yt_src.md"
            zh_file = tmp_root / "yt_zh.md"
            thumb_file = tmp_root / "cover.jpg"
            src_file.write_text(
                "# 影片測試原文\n\n## 逐字稿（依章節分段）\n\n- [00:00:12] 介紹琥珀脈衝管線架構\n",
                encoding="utf-8",
            )
            zh_file.write_text(
                "# 影片測試繁中解析\n\n## 一句話核心總結（TL;DR）\n\n解析琥珀脈衝管線核心做法。\n\n"
                "## 時間軸分段解析\n\n- [00:00:12] 管線概覽\n",
                encoding="utf-8",
            )
            thumb_file.write_bytes(VALID_JPEG_BYTES)

            slug = "2026-01-25-yt-amber-pipeline"
            add_proc = subprocess.run(
                [
                    sys.executable,
                    str(ROOT / "ingest.py"),
                    "--root",
                    str(tmp_root),
                    "add",
                    "--slug",
                    slug,
                    "--title-zh",
                    "YouTube 影片：琥珀脈衝管線解析",
                    "--title-orig",
                    "Amber Pulse Pipeline Walkthrough",
                    "--author",
                    "Demo Channel",
                    "--source-type",
                    "youtube",
                    "--url",
                    "https://www.youtube.com/watch?v=dQw4w9WgXcQ",
                    "--published-at",
                    "2026-01-25",
                    "--tags",
                    "YouTube,工程實踐",
                    "--status",
                    "待讀",
                    "--source-file",
                    str(src_file),
                    "--zh-file",
                    str(zh_file),
                    "--asset",
                    str(thumb_file),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(add_proc.returncode, 0, add_proc.stderr + add_proc.stdout)

            bi_proc = subprocess.run(
                [sys.executable, str(ROOT / "build_index.py"), "--root", str(tmp_root), "--json"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(bi_proc.returncode, 0, bi_proc.stderr)
            self.assertEqual(json.loads(bi_proc.stdout)["article_count"], 1)

            search_proc = subprocess.run(
                [
                    sys.executable,
                    str(ROOT / "ingest.py"),
                    "--root",
                    str(tmp_root),
                    "search",
                    "琥珀脈衝",
                    "--source-type",
                    "youtube",
                    "--json",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(search_proc.returncode, 0, search_proc.stderr)
            search_json = json.loads(search_proc.stdout)
            self.assertEqual(search_json["count"], 1)
            self.assertEqual(search_json["articles"][0]["slug"], slug)
            self.assertEqual(search_json["articles"][0]["source_type"], "youtube")

            stats_proc = subprocess.run(
                [sys.executable, str(ROOT / "ingest.py"), "--root", str(tmp_root), "stats", "--json"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(stats_proc.returncode, 0, stats_proc.stderr)
            stats_json = json.loads(stats_proc.stdout)
            self.assertTrue(stats_json["integrity_ok"])
            self.assertEqual(stats_json["source_type_counts"]["youtube"], 1)

            srv = create_server(port=0, root=tmp_root)
            th = threading.Thread(target=srv.serve_forever, daemon=True)
            th.start()
            try:
                st, data = self._req_json(srv.server_port, "GET", "/api/articles?source_type=youtube")
                self.assertEqual(st, 200)
                self.assertEqual(data["count"], 1)
                self.assertIn("youtube", data["valid_source_types"])
                self.assertEqual(data["source_type_counts"]["youtube"], 1)
                self.assertEqual(data["articles"][0]["slug"], slug)

                st_other, data_other = self._req_json(srv.server_port, "GET", "/api/articles?source_type=github")
                self.assertEqual(st_other, 200)
                self.assertEqual(data_other["count"], 0)

                st_bad, _ = self._req_json(
                    srv.server_port,
                    "POST",
                    f"/api/articles/{slug}/edit",
                    {"source_type": "invalid_type"},
                )
                self.assertEqual(st_bad, 400)

                st_ok, edit_resp = self._req_json(
                    srv.server_port,
                    "POST",
                    f"/api/articles/{slug}/edit",
                    {"source_type": "youtube", "applied_note": "已驗證編輯 youtube 類型"},
                )
                self.assertEqual(st_ok, 200, edit_resp)
                self.assertEqual(edit_resp["meta"]["source_type"], "youtube")
            finally:
                srv.shutdown()
                srv.server_close()
                th.join(timeout=3)

    def test_youtube_url_detection_and_subtitle_markdown_conversion(self) -> None:
        import web_capture

        for good_url in (
            "https://www.youtube.com/watch?v=abcDEF12345",
            "https://youtu.be/abcDEF12345",
            "https://www.youtube.com/shorts/abcDEF12345",
            "https://m.youtube.com/watch?v=abcDEF12345&t=30s",
            "https://youtube.com/live/abcDEF12345",
        ):
            self.assertTrue(web_capture.is_youtube_url(good_url), f"應辨識為 YouTube：{good_url}")
            self.assertEqual(web_capture.guess_source_type(good_url), "youtube")

        for non_yt_url in (
            "https://example.com/youtube.com/watch?v=123",
            "https://notyoutube.com/watch?v=123",
            "https://www.youtube.com/@SomeChannel",
            "https://www.youtube.com/watch",
            "file:///youtube.com/watch?v=123",
            "https://github.com/example/demo-repo",
        ):
            self.assertFalse(web_capture.is_youtube_url(non_yt_url), f"不應誤判為 YouTube：{non_yt_url}")

        self.assertEqual(
            web_capture.select_youtube_subtitle_lang(
                {"live_chat": [{}], "en": [{"ext": "vtt"}], "zh-Hant": [{"ext": "vtt"}]},
                {"zh-TW": [{"ext": "vtt"}]},
            ),
            ("zh-Hant", False),
        )
        self.assertEqual(
            web_capture.select_youtube_subtitle_lang(
                {"live_chat": [{}]},
                {"ja": [{"ext": "vtt"}], "en-orig": [{"ext": "vtt"}]},
            ),
            ("en-orig", True),
        )
        self.assertIsNone(web_capture.select_youtube_subtitle_lang({}, {}))

        sample_vtt = (
            "WEBVTT\nKind: captions\nLanguage: zh-TW\n\n"
            "00:00:01.000 --> 00:00:03.000\n"
            "<c>歡迎收看</c>第一段介紹\n\n"
            "00:00:03.000 --> 00:00:05.500\n"
            "歡迎收看第一段介紹\n"
            "接下來示範核心架構\n\n"
            "00:01:05.500 --> 00:01:10.000\n"
            "第二章開始談實戰技巧 &amp; 效能最佳化\n"
        )
        cues = web_capture.parse_vtt_or_srt_cues(sample_vtt, is_auto_sub=True)
        self.assertEqual(len(cues), 3)
        self.assertEqual(cues[0][1], "歡迎收看第一段介紹")
        self.assertEqual(cues[1][1], "接下來示範核心架構")
        self.assertEqual(cues[2][1], "第二章開始談實戰技巧 & 效能最佳化")

        manual_repeat_vtt = (
            "WEBVTT\n\n"
            "00:00:01.000 --> 00:00:02.000\n"
            "Thank you.\n\n"
            "00:00:10.000 --> 00:00:11.000\n"
            "Thank you.\n\n"
            "00:00:20.000 --> 00:00:21.000\n"
            "Yes.\n\n"
            "00:00:40.000 --> 00:00:41.000\n"
            "Yes.\n"
        )
        manual_cues = web_capture.parse_vtt_or_srt_cues(manual_repeat_vtt, is_auto_sub=False)
        self.assertEqual(
            [txt for _, txt in manual_cues],
            ["Thank you.", "Thank you.", "Yes.", "Yes."],
        )

        sample_srt = "1\n00:00:02,000 --> 00:00:05,000\n<i>SRT 測試句子</i>\n"
        srt_cues = web_capture.parse_vtt_or_srt_cues(sample_srt, is_auto_sub=False)
        self.assertEqual(len(srt_cues), 1)
        self.assertEqual(srt_cues[0][1], "SRT 測試句子")

        info = {
            "title": "Demo AI Architecture Talk",
            "webpage_url": "https://www.youtube.com/watch?v=demo123",
            "uploader": "Tech Lab",
            "upload_date": "20260120",
            "duration": 125,
            "chapters": [
                {"title": "開場與背景", "start_time": 0},
                {"title": "實戰最佳化", "start_time": 60},
            ],
            "description": "影片重點與參考資源連結。",
        }
        md = web_capture.build_youtube_source_markdown(
            info=info,
            cues=cues,
            subtitle_lang="zh-TW",
            is_auto_sub=False,
            capture_date="2026-01-25",
        )
        self.assertIn("# Demo AI Architecture Talk", md)
        self.assertIn("- 原文連結：https://www.youtube.com/watch?v=demo123", md)
        self.assertIn("- 上傳日期：2026-01-20", md)
        self.assertIn("- 影片時長：00:02:05", md)
        self.assertIn("- 字幕來源：人工字幕（`zh-TW`）", md)
        self.assertIn("### [00:00:00] 開場與背景", md)
        self.assertIn("### [00:01:00] 實戰最佳化", md)
        self.assertIn("[00:00:01]", md)
        self.assertIn("[00:01:05]", md)
        self.assertIn("第二章開始談實戰技巧 & 效能最佳化", md)

    def test_youtube_auto_caption_avoids_machine_translation_with_160_langs(self) -> None:
        import web_capture

        auto_160: dict[str, list[dict[str, str]]] = {
            "zh-TW": [{"ext": "vtt"}],
            "zh-Hant": [{"ext": "vtt"}],
            "zh-Hans": [{"ext": "vtt"}],
            "zh": [{"ext": "vtt"}],
        }
        for idx in range(154):
            auto_160[f"lang-{idx:03d}"] = [{"ext": "vtt"}]
        auto_160["en"] = [{"ext": "vtt"}]
        auto_160["en-orig"] = [{"ext": "vtt"}]
        self.assertEqual(len(auto_160), 160)

        self.assertEqual(
            web_capture.select_youtube_subtitle_lang({}, auto_160, video_language="en"),
            ("en-orig", True),
        )
        self.assertEqual(
            web_capture.select_youtube_subtitle_lang({}, auto_160, video_language=None),
            ("en-orig", True),
        )
        ja_auto = {"zh-TW": [{"ext": "vtt"}], "zh-Hant": [{"ext": "vtt"}], "ja": [{"ext": "vtt"}]}
        self.assertEqual(
            web_capture.select_youtube_subtitle_lang({}, ja_auto, video_language="ja"),
            ("ja", True),
        )
        zh_auto = {"en": [{"ext": "vtt"}], "zh-Hant": [{"ext": "vtt"}], "zh-TW": [{"ext": "vtt"}]}
        self.assertEqual(
            web_capture.select_youtube_subtitle_lang({}, zh_auto, video_language="zh-TW"),
            ("zh-TW", True),
        )
        many_no_orig = {k: v for k, v in auto_160.items() if not k.endswith("-orig")}
        self.assertGreater(len(many_no_orig), 3)
        self.assertIsNone(
            web_capture.select_youtube_subtitle_lang({}, many_no_orig, video_language=None)
        )
        few_auto = {"fr": [{"ext": "vtt"}], "en": [{"ext": "vtt"}]}
        self.assertEqual(
            web_capture.select_youtube_subtitle_lang({}, few_auto, video_language=None),
            ("en", True),
        )

    def test_youtube_auto_vtt_long_rolling_cue_and_blank_space_line(self) -> None:
        import web_capture

        real_yt_vtt = (
            "WEBVTT\nKind: captions\nLanguage: en\n\n"
            "00:00:00.160 --> 00:00:04.650 align:start position:0%\n"
            " \n"
            "Hello<00:00:00.500><c> everyone</c><00:00:01.200><c> welcome</c>\n\n"
            "00:00:04.650 --> 00:00:04.660 align:start position:0%\n"
            "Hello everyone welcome\n"
            " \n\n"
            "00:00:04.660 --> 00:00:09.200 align:start position:0%\n"
            "Hello everyone welcome\n"
            "to<00:00:05.100><c> this</c><00:00:05.800><c> deep</c><00:00:06.200><c> dive</c>\n\n"
            "00:00:09.200 --> 00:00:09.210 align:start position:0%\n"
            "to this deep dive\n"
            " \n\n"
            "00:00:09.210 --> 00:00:12.500 align:start position:0%\n"
            "to this deep dive\n"
            "on<00:00:10.000><c> agent</c><00:00:10.500><c> systems</c>\n"
        )
        cues = web_capture.parse_vtt_or_srt_cues(real_yt_vtt, is_auto_sub=True)
        self.assertEqual(
            [txt for _, txt in cues],
            ["Hello everyone welcome", "to this deep dive", "on agent systems"],
        )
        self.assertAlmostEqual(cues[0][0], 0.16, places=2)
        self.assertAlmostEqual(cues[1][0], 4.66, places=2)
        self.assertAlmostEqual(cues[2][0], 9.21, places=2)

        reappear_vtt = (
            "WEBVTT\nKind: captions\nLanguage: en\n\n"
            "00:00:00.000 --> 00:00:03.000\n"
            " \n"
            "Never gonna give you up\n\n"
            "00:00:03.000 --> 00:00:03.010\n"
            "Never gonna give you up\n"
            " \n\n"
            "00:00:03.010 --> 00:00:06.000\n"
            "Never gonna give you up\n"
            "Never gonna let you down\n\n"
            "00:00:06.000 --> 00:00:06.010\n"
            "Never gonna let you down\n"
            " \n\n"
            "00:00:06.010 --> 00:00:09.000\n"
            "Never gonna let you down\n"
            "Never gonna give you up\n\n"
            "00:00:09.000 --> 00:00:11.000\n"
            " \n"
            "[Music]\n\n"
            "00:00:11.000 --> 00:00:11.010\n"
            "[Music]\n"
            " \n\n"
            "00:00:11.010 --> 00:00:14.000\n"
            "[Music]\n"
            "We're no strangers to love\n\n"
            "00:00:14.000 --> 00:00:15.500\n"
            " \n\n"
            "00:00:15.500 --> 00:00:18.000\n"
            " \n"
            "[Music]\n"
        )
        reappear_cues = web_capture.parse_vtt_or_srt_cues(reappear_vtt, is_auto_sub=True)
        self.assertEqual(
            [txt for _, txt in reappear_cues],
            [
                "Never gonna give you up",
                "Never gonna let you down",
                "Never gonna give you up",
                "[Music]",
                "We're no strangers to love",
                "[Music]",
            ],
        )

    def test_youtube_fetch_via_ytdlp_mock_manual_auto_no_subs_and_errors(self) -> None:
        import web_capture

        sample_vtt = "WEBVTT\n\n00:00:03.000 --> 00:00:07.000\n這是模擬的逐字稿內容。\n"

        def make_fake_run(info_payload: dict, write_sub: bool = True):
            seen_cmds: list[list[str]] = []

            def _fake_run(cmd, capture_output=True, text=True, timeout=None, check=False):
                seen_cmds.append(list(cmd))
                if "--dump-json" in cmd:
                    return subprocess.CompletedProcess(cmd, 0, stdout=json.dumps(info_payload), stderr="")
                if write_sub and "-o" in cmd:
                    out_tpl = cmd[cmd.index("-o") + 1]
                    sub_path = Path(out_tpl.replace("%(ext)s", "zh-TW.vtt"))
                    sub_path.write_text(sample_vtt, encoding="utf-8")
                return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

            return _fake_run, seen_cmds

        url_a = "https://www.youtube.com/watch?v=manual01"
        info_manual = {
            "title": "Manual Sub Video",
            "webpage_url": url_a,
            "uploader": "Channel A",
            "upload_date": "20260120",
            "duration": 90,
            "language": "zh-TW",
            "subtitles": {"zh-TW": [{"ext": "vtt"}]},
            "automatic_captions": {"en-orig": [{"ext": "vtt"}]},
            "thumbnail": "https://i.ytimg.com/vi/manual01/maxresdefault.jpg",
        }
        fake_run_a, cmds_a = make_fake_run(info_manual)
        with mock.patch.object(web_capture.subprocess, "run", side_effect=fake_run_a):
            res_a = web_capture.fetch_youtube_via_ytdlp(url_a, ytdlp_bin="/usr/bin/yt-dlp")
        self.assertEqual(res_a["subtitle_lang"], "zh-TW")
        self.assertFalse(res_a["is_auto_sub"])
        self.assertEqual(res_a["published_at"], "2026-01-20")
        self.assertEqual(len(cmds_a), 2)
        for cmd in cmds_a:
            self.assertIn("--ignore-config", cmd)
            self.assertIn("--no-exec", cmd)
            self.assertEqual(cmd[-2], "--")
            self.assertEqual(cmd[-1], url_a)
        self.assertIn("--write-subs", cmds_a[1])
        self.assertIn("這是模擬的逐字稿內容", res_a["source_md"])

        url_b = "https://www.youtube.com/watch?v=auto02"
        info_auto = {
            "title": "Auto Sub Video",
            "webpage_url": url_b,
            "uploader": "Channel B",
            "upload_date": "20260121",
            "duration": 60,
            "language": "en",
            "subtitles": {},
            "automatic_captions": {"zh-Hant": [{"ext": "vtt"}], "en-orig": [{"ext": "vtt"}]},
        }
        fake_run_b, cmds_b = make_fake_run(info_auto)
        with mock.patch.object(web_capture.subprocess, "run", side_effect=fake_run_b):
            res_b = web_capture.fetch_youtube_via_ytdlp(url_b, ytdlp_bin="/usr/bin/yt-dlp")
        self.assertEqual(res_b["subtitle_lang"], "en-orig")
        self.assertTrue(res_b["is_auto_sub"])
        self.assertIn("--write-auto-subs", cmds_b[1])
        self.assertIn("--ignore-config", cmds_b[1])
        self.assertEqual(cmds_b[1][-2:], ["--", url_b])

        info_nosub = {
            "title": "No Sub Video",
            "webpage_url": "https://www.youtube.com/watch?v=nosub03",
            "uploader": "Channel C",
            "subtitles": {},
            "automatic_captions": {},
        }
        fake_run_c, _ = make_fake_run(info_nosub, write_sub=False)
        with mock.patch.object(web_capture.subprocess, "run", side_effect=fake_run_c):
            with self.assertRaises(web_capture.CaptureError) as ctx:
                web_capture.fetch_youtube_via_ytdlp("https://www.youtube.com/watch?v=nosub03", ytdlp_bin="/usr/bin/yt-dlp")
        self.assertEqual(ctx.exception.status_code, 422)
        self.assertEqual(ctx.exception.details.get("reason"), "no_subtitles")
        self.assertIn("字幕", ctx.exception.message)

        with mock.patch.object(web_capture, "find_ytdlp_bin", return_value=None):
            with self.assertRaises(web_capture.CaptureError) as ctx_bin:
                web_capture.fetch_youtube_via_ytdlp("https://www.youtube.com/watch?v=abc")
        self.assertEqual(ctx_bin.exception.status_code, 502)

        with mock.patch.object(
            web_capture.subprocess,
            "run",
            side_effect=subprocess.TimeoutExpired(cmd=["yt-dlp"], timeout=30),
        ):
            with self.assertRaises(web_capture.CaptureError) as ctx_t1:
                web_capture.fetch_youtube_via_ytdlp(url_a, ytdlp_bin="/usr/bin/yt-dlp")
        self.assertEqual(ctx_t1.exception.status_code, 502)
        self.assertIn("逾時", ctx_t1.exception.message)

        def timeout_on_subs(cmd, capture_output=True, text=True, timeout=None, check=False):
            if "--dump-json" in cmd:
                return subprocess.CompletedProcess(cmd, 0, stdout=json.dumps(info_manual), stderr="")
            raise subprocess.TimeoutExpired(cmd=cmd, timeout=45)

        with mock.patch.object(web_capture.subprocess, "run", side_effect=timeout_on_subs):
            with self.assertRaises(web_capture.CaptureError) as ctx_t2:
                web_capture.fetch_youtube_via_ytdlp(url_a, ytdlp_bin="/usr/bin/yt-dlp")
        self.assertEqual(ctx_t2.exception.status_code, 502)
        self.assertIn("逾時", ctx_t2.exception.message)

    def test_fetch_url_youtube_routing_thumbnail_non_youtube_and_security_guard(self) -> None:
        import web_capture

        with tempfile.TemporaryDirectory(prefix="article-vault-yt-http-") as tmp_str:
            tmp_root = Path(tmp_str)
            (tmp_root / "articles").mkdir(parents=True)
            shutil.copytree(ROOT / "web", tmp_root / "web")
            build_index(tmp_root)

            calls = {"page": 0, "yt": 0}

            def fake_checker(url: str) -> tuple[bool, str]:
                if "127.0.0.1" in url or url.startswith("file://") or "169.254.169.254" in url:
                    return False, f"BLOCKED {url} private/local"
                return True, f"OK {url}"

            def fake_page_fetcher(url: str) -> dict:
                calls["page"] += 1
                return {
                    "status": 200,
                    "final_url": url,
                    "content_type": "text/html; charset=utf-8",
                    "body": b"<html><head><title>Regular Web Page</title></head><body><p>Regular article body content.</p></body></html>",
                }

            def fake_yt_fetcher(url: str) -> dict:
                calls["yt"] += 1
                if "nosub" in url:
                    raise web_capture.CaptureError(
                        422,
                        "此 YouTube 影片沒有可用的人工字幕或自動字幕",
                        details={"reason": "no_subtitles"},
                    )
                return {
                    "title": "YouTube Mock Speech",
                    "author": "Mock Creator",
                    "published_at": "2026-01-22",
                    "final_url": "https://www.youtube.com/watch?v=mockyt99",
                    "source_md": "# YouTube Mock Speech\n\n## 逐字稿（時間軸）\n\n- [00:00:05] 專屬紅寶石字幕檢索詞\n",
                    "thumbnail_url": "https://i.ytimg.com/vi/mockyt99/hqdefault.jpg",
                    "subtitle_lang": "zh-TW",
                    "is_auto_sub": False,
                    "chapter_count": 0,
                }

            def fake_img_fetcher(img_url: str) -> bytes | None:
                if "hqdefault.jpg" in img_url:
                    return VALID_JPEG_BYTES
                return None

            srv = create_server(
                port=0,
                root=tmp_root,
                url_checker=fake_checker,
                page_fetcher=fake_page_fetcher,
                image_fetcher=fake_img_fetcher,
                youtube_fetcher=fake_yt_fetcher,
            )
            th = threading.Thread(target=srv.serve_forever, daemon=True)
            th.start()
            try:
                for bad_url in (
                    "http://127.0.0.1/youtube.com/watch?v=abc",
                    "file:///etc/passwd",
                    "http://169.254.169.254/latest/meta-data/",
                ):
                    st_bad, resp_bad = self._req_json(
                        srv.server_port,
                        "POST",
                        "/api/articles/fetch-url",
                        {"url": bad_url},
                    )
                    self.assertEqual(st_bad, 400, resp_bad)
                    self.assertFalse(resp_bad["ok"])
                self.assertEqual(calls["yt"], 0)
                self.assertEqual(calls["page"], 0)

                st_yt, resp_yt = self._req_json(
                    srv.server_port,
                    "POST",
                    "/api/articles/fetch-url",
                    {
                        "url": "https://youtu.be/mockyt99",
                        "tags": ["YouTube", "測試"],
                        "status": "待讀",
                        "download_images": True,
                    },
                )
                self.assertEqual(st_yt, 201, resp_yt)
                self.assertTrue(resp_yt["ok"])
                self.assertEqual(resp_yt["meta"]["source_type"], "youtube")
                self.assertEqual(resp_yt["meta"]["published_at"], "2026-01-22")
                self.assertEqual(resp_yt["image_count"], 1)
                self.assertFalse(resp_yt["has_raw_html"])
                self.assertEqual(calls["yt"], 1)
                self.assertEqual(calls["page"], 0)

                hits = search_articles(tmp_root / "data" / "index.sqlite", q="紅寶石字幕檢索詞", source_type="youtube")
                self.assertEqual(len(hits), 1)
                self.assertEqual(hits[0]["slug"], resp_yt["slug"])

                dirs_before = {p.name for p in (tmp_root / "articles").iterdir()}
                st_nosub, resp_nosub = self._req_json(
                    srv.server_port,
                    "POST",
                    "/api/articles/fetch-url",
                    {"url": "https://www.youtube.com/watch?v=nosub123"},
                )
                self.assertEqual(st_nosub, 422, resp_nosub)
                self.assertFalse(resp_nosub["ok"])
                self.assertEqual({p.name for p in (tmp_root / "articles").iterdir()}, dirs_before)

                yt_calls_before = calls["yt"]
                st_web, resp_web = self._req_json(
                    srv.server_port,
                    "POST",
                    "/api/articles/fetch-url",
                    {"url": "https://example.com/regular-guide", "download_images": False},
                )
                self.assertEqual(st_web, 201, resp_web)
                self.assertEqual(resp_web["meta"]["source_type"], "web_guide")
                self.assertEqual(calls["page"], 1)
                self.assertEqual(calls["yt"], yt_calls_before)
            finally:
                srv.shutdown()
                srv.server_close()
                th.join(timeout=3)

    def test_youtube_thumbnail_failures_never_abort_ingest(self) -> None:
        with tempfile.TemporaryDirectory(prefix="article-vault-yt-thumb-fail-") as tmp_str:
            tmp_root = Path(tmp_str)
            (tmp_root / "articles").mkdir(parents=True)
            shutil.copytree(ROOT / "web", tmp_root / "web")
            build_index(tmp_root)

            oversized_jpg = VALID_JPEG_BYTES + (b"\x00" * (8 * 1024 * 1024 + 32))
            cases = [
                ("blocked_thumb", "http://127.0.0.1/private.jpg"),
                ("svg_thumb", "https://i.ytimg.com/vi/t2/evil.svg"),
                ("oversized_thumb", "https://i.ytimg.com/vi/t3/huge.jpg"),
                ("raising_thumb", "https://i.ytimg.com/vi/t4/crash.jpg"),
            ]

            def fake_checker(url: str) -> tuple[bool, str]:
                if "127.0.0.1" in url:
                    return False, f"BLOCKED {url}"
                return True, f"OK {url}"

            def fake_yt_fetcher(url: str) -> dict:
                for key, thumb in cases:
                    if key in url:
                        return {
                            "title": f"YT {key}",
                            "author": "Thumb Test",
                            "published_at": "2026-01-25",
                            "final_url": url,
                            "source_md": f"# YT {key}\n\n- [00:00:01] 測試縮圖容錯 {key}\n",
                            "thumbnail_url": thumb,
                            "subtitle_lang": "en-orig",
                            "is_auto_sub": True,
                            "chapter_count": 0,
                        }
                raise AssertionError(f"unexpected url: {url}")

            def fake_img_fetcher(img_url: str) -> bytes | None:
                if img_url.endswith("evil.svg"):
                    return b"<svg onload=alert(1)></svg>"
                if img_url.endswith("huge.jpg"):
                    return oversized_jpg
                if img_url.endswith("crash.jpg"):
                    raise RuntimeError("simulated thumbnail network crash")
                return VALID_JPEG_BYTES

            srv = create_server(
                port=0,
                root=tmp_root,
                url_checker=fake_checker,
                image_fetcher=fake_img_fetcher,
                youtube_fetcher=fake_yt_fetcher,
            )
            th = threading.Thread(target=srv.serve_forever, daemon=True)
            th.start()
            try:
                for key, _thumb in cases:
                    st, resp = self._req_json(
                        srv.server_port,
                        "POST",
                        "/api/articles/fetch-url",
                        {
                            "url": f"https://www.youtube.com/watch?v={key}",
                            "download_images": True,
                        },
                    )
                    self.assertEqual(st, 201, f"{key} 應回 201 而不因縮圖失敗中斷：{resp}")
                    self.assertTrue(resp["ok"])
                    self.assertEqual(resp["image_count"], 0, f"{key} 不應收入無效縮圖")
                    self.assertEqual(resp["meta"]["assets"], [])
            finally:
                srv.shutdown()
                srv.server_close()
                th.join(timeout=3)

    def test_frontend_and_save_skill_youtube_assertions(self) -> None:
        index_html = (ROOT / "web" / "index.html").read_text(encoding="utf-8")
        app_js = (ROOT / "web" / "app.js").read_text(encoding="utf-8")
        skill_md = (ROOT / "skill" / "save" / "SKILL.md").read_text(encoding="utf-8")

        self.assertGreaterEqual(index_html.count('<option value="youtube">YouTube 影片</option>'), 3)
        self.assertIn('id="sourceFilter"', index_html)
        self.assertIn('id="manualSourceType"', index_html)
        self.assertIn('id="editSourceType"', index_html)
        self.assertIn("youtube.com/watch", index_html)
        self.assertIn('youtube: "YouTube 影片"', app_js)

        self.assertLessEqual(len(skill_md.splitlines()), 200)
        self.assertIn("yt-dlp", skill_md)
        self.assertIn("youtube", skill_md)
        self.assertIn("時間軸分段解析", skill_md)
        self.assertIn("no_subtitles", skill_md)
        self.assertIn("CaptureError", skill_md)
        self.assertIn("HTTP 429", skill_md)


if __name__ == "__main__":
    unittest.main()
