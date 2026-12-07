/* 文章收藏庫原生前端邏輯（零外部依賴、嚴格防 XSS Markdown 渲染） */
(() => {
  "use strict";

  const SOURCE_LABELS = {
    x_article: "X 長文",
    x_post: "X 貼文",
    web_guide: "網頁指南",
    github: "GitHub",
    youtube: "YouTube 影片",
    note: "內部筆記",
  };

  const TOKEN_START = "\uE000";
  const TOKEN_END = "\uE001";
  const TOKEN_RE = /\uE000(\d+)\uE001/g;

  function escapeHtml(str) {
    return String(str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function sanitizeUrl(rawUrl) {
    const trimmed = String(rawUrl || "").trim();
    if (!trimmed || /[\s<>"'\x00-\x1f\uE000\uE001]/.test(trimmed)) {
      return "";
    }
    if (/^https?:\/\//i.test(trimmed) || (trimmed.startsWith("/") && !trimmed.startsWith("//"))) {
      return trimmed;
    }
    return "";
  }

  function stripPlaceholders(str) {
    return String(str || "").replace(TOKEN_RE, "").replace(/[\uE000\uE001]/g, "");
  }

  function applyBasicEmphasis(escapedText) {
    let out = escapedText.replace(/\*\*([^*\n]+)\*\*/g, "<strong>$1</strong>");
    out = out.replace(/(^|[^*])\*([^*\n]+)\*(?!\*)/g, "$1<em>$2</em>");
    return out;
  }

  function renderInline(raw, slug) {
    // 先清掉私有佔位字元，避免外部輸入偽造佔位符
    let text = String(raw || "").replace(/[\uE000\uE001]/g, "");
    const slots = [];
    const stash = (html) => {
      const idx = slots.length;
      slots.push(html);
      return `${TOKEN_START}${idx}${TOKEN_END}`;
    };

    // 步驟 1：行內程式碼優先提取並以佔位符保護
    text = text.replace(/`([^`]+)`/g, (_, code) => stash(`<code>${escapeHtml(code)}</code>`));

    // 步驟 2：圖片語法 ![alt](src) 在原始文字階段提取並立即以佔位符保護，
    // 清除 alt 中的佔位符，防止後續展開破壞屬性或造成 XSS
    text = text.replace(/!\[([^\]]*)\]\(([^)\s]+)(?:\s+"[^"]*")?\)/g, (_, alt, src) => {
      const cleanSrc = src.trim();
      const plainAlt = stripPlaceholders(alt);
      if (cleanSrc.startsWith("assets/") && !/[\uE000\uE001]/.test(cleanSrc) && slug) {
        const fname = cleanSrc.slice("assets/".length);
        if (fname && !fname.includes("..") && !fname.includes("/") && !fname.includes("\\")) {
          const assetUrl = `/assets/${encodeURIComponent(slug)}/${encodeURIComponent(fname)}`;
          const safeUrl = escapeHtml(assetUrl);
          const safeAlt = escapeHtml(plainAlt || fname);
          return stash(
            `<img class="inline-asset" src="${safeUrl}" data-asset-url="${safeUrl}" alt="${safeAlt}" loading="lazy">`
          );
        }
      }
      return stash(
        `<span class="embed-note">外部圖片（已離線略過）：${escapeHtml(plainAlt || stripPlaceholders(cleanSrc))}</span>`
      );
    });

    // 步驟 3：連結語法 [label](url) 提取並立即以佔位符保護，
    // 無論連結接受或拒絕皆透過 stash 保護，避免二次跳脫或破壞 HTML 標籤
    text = text.replace(/\[([^\]]+)\]\(([^)\s]+)(?:\s+"[^"]*")?\)/g, (_, label, href) => {
      const safeHref = sanitizeUrl(href);
      const renderedLabel = applyBasicEmphasis(escapeHtml(label));
      if (!safeHref) return stash(renderedLabel);
      return stash(
        `<a href="${escapeHtml(safeHref)}" target="_blank" rel="noopener noreferrer">${renderedLabel}</a>`
      );
    });

    // 步驟 4：跳脫剩餘純文字後，將裸 URL 轉為安全 <a> 並立刻以佔位符保護
    text = escapeHtml(text);
    text = text.replace(/(^|[\s（(])(https?:\/\/[^\s<>"'）)\uE000\uE001]+)/g, (_, prefix, escapedUrl) => {
      const unescaped = escapedUrl.replace(/&amp;/g, "&");
      const safe = sanitizeUrl(unescaped);
      if (!safe) return `${prefix}${escapedUrl}`;
      const attrUrl = escapeHtml(safe);
      return `${prefix}${stash(`<a href="${attrUrl}" target="_blank" rel="noopener noreferrer">${attrUrl}</a>`)}`;
    });

    // 步驟 5：僅對剩餘純文字套用粗體與斜體，絕不接觸任何 HTML 標籤與屬性
    text = applyBasicEmphasis(text);

    // 步驟 6：還原佔位符（兩輪展開，支援連結文字內含行內 code）
    for (let pass = 0; pass < 2 && text.includes(TOKEN_START); pass += 1) {
      text = text.replace(TOKEN_RE, (_, idx) => slots[Number(idx)] || "");
    }
    return text;
  }

  function renderMarkdown(md, slug) {
    const lines = String(md || "").replace(/\r\n/g, "\n").split("\n");
    const out = [];
    let i = 0;

    function isTableSep(line) {
      return /^\s*\|?(\s*:?-{3,}:?\s*\|)+\s*:?-{3,}:?\s*\|?\s*$/.test(line);
    }

    function splitRow(line) {
      return line
        .trim()
        .replace(/^\|/, "")
        .replace(/\|$/, "")
        .split("|")
        .map((c) => c.trim());
    }

    while (i < lines.length) {
      const line = lines[i];
      const trimmed = line.trim();

      if (!trimmed) {
        i += 1;
        continue;
      }

      // 略過 HTML 註解行
      if (trimmed.startsWith("<!--") && trimmed.endsWith("-->")) {
        i += 1;
        continue;
      }

      // 程式碼區塊
      if (trimmed.startsWith("```")) {
        const lang = trimmed.slice(3).trim();
        const buf = [];
        i += 1;
        while (i < lines.length && !lines[i].trim().startsWith("```")) {
          buf.push(lines[i]);
          i += 1;
        }
        i += 1;
        const langAttr = lang ? ` data-lang="${escapeHtml(lang)}"` : "";
        out.push(`<pre${langAttr}><code>${escapeHtml(buf.join("\n"))}</code></pre>`);
        continue;
      }

      // 特殊 X Article 佔位標記友善化
      if (/^\[ATOMIC DIVIDER:/.test(trimmed) || /^(-{3,}|\*{3,}|={6,})$/.test(trimmed)) {
        out.push("<hr>");
        i += 1;
        continue;
      }
      if (/^\[(MEDIA|TWEET):/.test(trimmed)) {
        const kind = trimmed.startsWith("[TWEET:") ? "原文引用推文" : "原文內嵌媒體";
        out.push(`<div class="embed-note">${kind}：${escapeHtml(trimmed.slice(0, 140))}${trimmed.length > 140 ? "…" : ""}</div>`);
        i += 1;
        continue;
      }

      // 標題
      const hMatch = trimmed.match(/^(#{1,4})\s+(.+)$/);
      if (hMatch) {
        const level = hMatch[1].length;
        out.push(`<h${level}>${renderInline(hMatch[2], slug)}</h${level}>`);
        i += 1;
        continue;
      }

      // 表格
      if (line.includes("|") && i + 1 < lines.length && isTableSep(lines[i + 1])) {
        const headers = splitRow(line);
        i += 2;
        const bodyRows = [];
        while (i < lines.length && lines[i].includes("|") && lines[i].trim()) {
          bodyRows.push(splitRow(lines[i]));
          i += 1;
        }
        const th = headers.map((h) => `<th>${renderInline(h, slug)}</th>`).join("");
        const trs = bodyRows
          .map((r) => "<tr>" + headers.map((_, idx) => `<td>${renderInline(r[idx] || "", slug)}</td>`).join("") + "</tr>")
          .join("");
        out.push(`<table><thead><tr>${th}</tr></thead><tbody>${trs}</tbody></table>`);
        continue;
      }

      // 引用區塊
      if (trimmed.startsWith(">")) {
        const qLines = [];
        while (i < lines.length && lines[i].trim().startsWith(">")) {
          qLines.push(lines[i].trim().replace(/^>\s?/, ""));
          i += 1;
        }
        out.push(`<blockquote>${qLines.map((l) => renderInline(l, slug)).join("<br>")}</blockquote>`);
        continue;
      }

      // 無序清單
      if (/^[-*+]\s+/.test(trimmed)) {
        const items = [];
        while (i < lines.length && /^[-*+]\s+/.test(lines[i].trim())) {
          items.push(lines[i].trim().replace(/^[-*+]\s+/, ""));
          i += 1;
        }
        out.push("<ul>" + items.map((it) => `<li>${renderInline(it, slug)}</li>`).join("") + "</ul>");
        continue;
      }

      // 有序清單
      if (/^\d+\.\s+/.test(trimmed)) {
        const items = [];
        while (i < lines.length && /^\d+\.\s+/.test(lines[i].trim())) {
          items.push(lines[i].trim().replace(/^\d+\.\s+/, ""));
          i += 1;
        }
        out.push("<ol>" + items.map((it) => `<li>${renderInline(it, slug)}</li>`).join("") + "</ol>");
        continue;
      }

      // 一般段落
      const pLines = [];
      while (
        i < lines.length &&
        lines[i].trim() &&
        !/^(#{1,4}\s|```|>|[-*+]\s|\d+\.\s|\[MEDIA:|\[TWEET:|\[ATOMIC DIVIDER:|-{3,}$|={6,}$)/.test(lines[i].trim())
      ) {
        if (lines[i].includes("|") && i + 1 < lines.length && isTableSep(lines[i + 1])) break;
        pLines.push(lines[i].trim());
        i += 1;
      }
      out.push(`<p>${pLines.map((l) => renderInline(l, slug)).join("<br>")}</p>`);
    }

    return out.join("\n");
  }

  // 允許 Node 環境直接載入純函式進行 XSS 與 Markdown 回歸測試
  if (typeof module !== "undefined" && module.exports) {
    module.exports = { escapeHtml, sanitizeUrl, renderInline, renderMarkdown };
  }
  if (typeof document === "undefined") {
    return;
  }

  const state = {
    q: "",
    status: "",
    tag: "",
    sourceType: "",
    viewMode: localStorage.getItem("articleLib.viewMode") || "split",
    articles: [],
    totalCount: 0,
    validStatuses: ["待讀", "已讀", "待落地", "已落地", "純參考"],
    statusCounts: {},
    tagCounts: {},
    currentSlug: "",
    currentDetail: null,
    lightboxList: [],
    lightboxIndex: 0,
    manualImages: [],
    editImages: [],
  };

  const ALLOWED_IMAGE_EXTS = [".png", ".jpg", ".jpeg", ".webp", ".gif"];
  const MAX_SINGLE_IMG_BYTES = 8 * 1024 * 1024;
  const MAX_TOTAL_IMG_BYTES = 20 * 1024 * 1024;
  const MAX_UPLOAD_IMG_COUNT = 16;

  const el = {
    statsSummary: document.getElementById("statsSummary"),
    searchInput: document.getElementById("searchInput"),
    clearSearchBtn: document.getElementById("clearSearchBtn"),
    sourceFilter: document.getElementById("sourceFilter"),
    themeToggle: document.getElementById("themeToggle"),
    statusPills: document.getElementById("statusPills"),
    tagStrip: document.getElementById("tagStrip"),
    listCountLabel: document.getElementById("listCountLabel"),
    resetFiltersBtn: document.getElementById("resetFiltersBtn"),
    articleList: document.getElementById("articleList"),
    readerEmpty: document.getElementById("readerEmpty"),
    readerContent: document.getElementById("readerContent"),
    detailSourceType: document.getElementById("detailSourceType"),
    detailAuthor: document.getElementById("detailAuthor"),
    detailDates: document.getElementById("detailDates"),
    detailSourceUrl: document.getElementById("detailSourceUrl"),
    detailRawLink: document.getElementById("detailRawLink"),
    detailTitleZh: document.getElementById("detailTitleZh"),
    detailTitleOrig: document.getElementById("detailTitleOrig"),
    detailTags: document.getElementById("detailTags"),
    offlineRefBanner: document.getElementById("offlineRefBanner"),
    offlineRefPath: document.getElementById("offlineRefPath"),
    detailStatusSelect: document.getElementById("detailStatusSelect"),
    openEditBtn: document.getElementById("openEditBtn"),
    toggleNoteEditorBtn: document.getElementById("toggleNoteEditorBtn"),
    copyEnrichBtn: document.getElementById("copyEnrichBtn"),
    copyAiRefBtn: document.getElementById("copyAiRefBtn"),
    appliedNoteText: document.getElementById("appliedNoteText"),
    noteEditor: document.getElementById("noteEditor"),
    appliedNoteInput: document.getElementById("appliedNoteInput"),
    saveNoteBtn: document.getElementById("saveNoteBtn"),
    cancelNoteBtn: document.getElementById("cancelNoteBtn"),
    gallerySection: document.getElementById("gallerySection"),
    galleryCount: document.getElementById("galleryCount"),
    galleryGrid: document.getElementById("galleryGrid"),
    readingGrid: document.getElementById("readingGrid"),
    zhBody: document.getElementById("zhBody"),
    sourceBody: document.getElementById("sourceBody"),
    openCaptureBtn: document.getElementById("openCaptureBtn"),
    captureModal: document.getElementById("captureModal"),
    closeCaptureBtn: document.getElementById("closeCaptureBtn"),
    tabFetchUrl: document.getElementById("tabFetchUrl"),
    tabManualNote: document.getElementById("tabManualNote"),
    fetchUrlForm: document.getElementById("fetchUrlForm"),
    fetchUrlInput: document.getElementById("fetchUrlInput"),
    fetchTagsInput: document.getElementById("fetchTagsInput"),
    fetchStatusSelect: document.getElementById("fetchStatusSelect"),
    fetchNoteInput: document.getElementById("fetchNoteInput"),
    fetchDownloadImages: document.getElementById("fetchDownloadImages"),
    fetchErrorBox: document.getElementById("fetchErrorBox"),
    cancelFetchBtn: document.getElementById("cancelFetchBtn"),
    submitFetchBtn: document.getElementById("submitFetchBtn"),
    manualNoteForm: document.getElementById("manualNoteForm"),
    manualTitleZh: document.getElementById("manualTitleZh"),
    manualTitleOrig: document.getElementById("manualTitleOrig"),
    manualAuthor: document.getElementById("manualAuthor"),
    manualSourceType: document.getElementById("manualSourceType"),
    manualStatus: document.getElementById("manualStatus"),
    manualSourceUrl: document.getElementById("manualSourceUrl"),
    manualTags: document.getElementById("manualTags"),
    manualNote: document.getElementById("manualNote"),
    manualZhMd: document.getElementById("manualZhMd"),
    manualSourceMd: document.getElementById("manualSourceMd"),
    manualDropZone: document.getElementById("manualDropZone"),
    manualImagesInput: document.getElementById("manualImagesInput"),
    manualPickImagesBtn: document.getElementById("manualPickImagesBtn"),
    manualImagePreview: document.getElementById("manualImagePreview"),
    manualErrorBox: document.getElementById("manualErrorBox"),
    cancelManualBtn: document.getElementById("cancelManualBtn"),
    submitManualBtn: document.getElementById("submitManualBtn"),
    editModal: document.getElementById("editModal"),
    closeEditBtn: document.getElementById("closeEditBtn"),
    editArticleForm: document.getElementById("editArticleForm"),
    editModalSub: document.getElementById("editModalSub"),
    editTitleZh: document.getElementById("editTitleZh"),
    editTitleOrig: document.getElementById("editTitleOrig"),
    editAuthor: document.getElementById("editAuthor"),
    editSourceType: document.getElementById("editSourceType"),
    editStatus: document.getElementById("editStatus"),
    editTags: document.getElementById("editTags"),
    editSourceUrl: document.getElementById("editSourceUrl"),
    editAppliedNote: document.getElementById("editAppliedNote"),
    editZhMd: document.getElementById("editZhMd"),
    editSourceMd: document.getElementById("editSourceMd"),
    editExistingAssetsInfo: document.getElementById("editExistingAssetsInfo"),
    editDropZone: document.getElementById("editDropZone"),
    editImagesInput: document.getElementById("editImagesInput"),
    editPickImagesBtn: document.getElementById("editPickImagesBtn"),
    editImagePreview: document.getElementById("editImagePreview"),
    editErrorBox: document.getElementById("editErrorBox"),
    cancelEditBtn: document.getElementById("cancelEditBtn"),
    submitEditBtn: document.getElementById("submitEditBtn"),
    lightbox: document.getElementById("lightbox"),
    lightboxImg: document.getElementById("lightboxImg"),
    lightboxCaption: document.getElementById("lightboxCaption"),
    lightboxClose: document.getElementById("lightboxClose"),
    lightboxPrev: document.getElementById("lightboxPrev"),
    lightboxNext: document.getElementById("lightboxNext"),
    toast: document.getElementById("toast"),
  };

  let toastTimer = null;
  function showToast(msg) {
    el.toast.textContent = msg;
    el.toast.classList.remove("hidden");
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => el.toast.classList.add("hidden"), 2400);
  }

  function applyTheme(theme) {
    document.documentElement.setAttribute("data-theme", theme);
    localStorage.setItem("articleLib.theme", theme);
    el.themeToggle.textContent = theme === "dark" ? "淺色模式" : "深色模式";
  }

  function initTheme() {
    const saved = localStorage.getItem("articleLib.theme");
    if (saved === "dark" || saved === "light") {
      applyTheme(saved);
    } else {
      const prefersDark = window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches;
      applyTheme(prefersDark ? "dark" : "light");
    }
  }

  function applyViewMode(mode) {
    state.viewMode = mode;
    localStorage.setItem("articleLib.viewMode", mode);
    el.readingGrid.classList.remove("mode-split", "mode-zh", "mode-source");
    el.readingGrid.classList.add(`mode-${mode}`);
    document.querySelectorAll(".seg-btn").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.mode === mode);
    });
  }

  function renderStatusPills() {
    el.statusPills.innerHTML = "";
    const allBtn = document.createElement("button");
    allBtn.type = "button";
    allBtn.className = "status-pill" + (state.status === "" ? " active" : "");
    allBtn.innerHTML = `全部 <span class="pill-count">${state.totalCount}</span>`;
    allBtn.addEventListener("click", () => {
      state.status = "";
      fetchArticles();
    });
    el.statusPills.appendChild(allBtn);

    state.validStatuses.forEach((st) => {
      const cnt = state.statusCounts[st] || 0;
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "status-pill" + (state.status === st ? " active" : "");
      btn.innerHTML = `${escapeHtml(st)} <span class="pill-count">${cnt}</span>`;
      btn.addEventListener("click", () => {
        state.status = state.status === st ? "" : st;
        fetchArticles();
      });
      el.statusPills.appendChild(btn);
    });
  }

  function renderTagStrip() {
    el.tagStrip.innerHTML = "";
    const entries = Object.entries(state.tagCounts || {});
    entries.forEach(([tag, cnt]) => {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "tag-chip" + (state.tag === tag ? " active" : "");
      btn.textContent = `${tag} (${cnt})`;
      btn.addEventListener("click", () => {
        state.tag = state.tag === tag ? "" : tag;
        fetchArticles();
      });
      el.tagStrip.appendChild(btn);
    });
  }

  function renderArticleList() {
    el.articleList.innerHTML = "";
    const hasFilter = Boolean(state.q || state.status || state.tag || state.sourceType);
    el.resetFiltersBtn.classList.toggle("hidden", !hasFilter);
    el.listCountLabel.textContent = hasFilter
      ? `符合 ${state.articles.length} / 共 ${state.totalCount} 篇`
      : `共 ${state.articles.length} 篇文章`;

    if (!state.articles.length) {
      const empty = document.createElement("div");
      empty.className = "reader-empty";
      empty.style.margin = "16px 4px";
      empty.innerHTML = `<p class="empty-title">沒有符合條件的文章</p><p class="empty-sub">試試放寬關鍵字或清除篩選條件。</p>`;
      el.articleList.appendChild(empty);
      return;
    }

    state.articles.forEach((item) => {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "article-card" + (item.slug === state.currentSlug ? " active" : "");
      const assetBadge = item.assets && item.assets.length ? ` · 附圖 ${item.assets.length}` : "";
      btn.innerHTML = `
        <div class="card-top">
          <span class="status-badge" data-status="${escapeHtml(item.status)}">${escapeHtml(item.status)}</span>
          <span class="card-date">${escapeHtml(item.published_at)}</span>
        </div>
        <h3 class="card-title">${escapeHtml(item.title_zh)}</h3>
        <p class="card-excerpt">${escapeHtml(item.excerpt || item.summary_zh || "")}</p>
        <div class="card-footer">
          <span>${escapeHtml(SOURCE_LABELS[item.source_type] || item.source_type)}${assetBadge}</span>
          <span>${escapeHtml(item.author.split("(")[0].trim())}</span>
        </div>
      `;
      btn.addEventListener("click", () => selectArticle(item.slug, true));
      el.articleList.appendChild(btn);
    });
  }

  async function fetchArticles() {
    const params = new URLSearchParams();
    if (state.q) params.set("q", state.q);
    if (state.status) params.set("status", state.status);
    if (state.tag) params.set("tag", state.tag);
    if (state.sourceType) params.set("source_type", state.sourceType);

    const resp = await fetch(`/api/articles?${params.toString()}`);
    if (!resp.ok) {
      showToast("讀取文章清單失敗");
      return;
    }
    const data = await resp.json();
    state.articles = data.articles || [];
    state.totalCount = data.total_count || state.articles.length;
    state.validStatuses = data.valid_statuses || state.validStatuses;
    state.statusCounts = data.status_counts || {};
    state.tagCounts = data.tag_counts || {};

    const doneCnt = state.statusCounts["已落地"] || 0;
    const waitCnt = state.statusCounts["待落地"] || 0;
    el.statsSummary.textContent = `共 ${state.totalCount} 篇 · 已落地 ${doneCnt} · 待落地 ${waitCnt}`;

    renderStatusPills();
    renderTagStrip();
    renderArticleList();

    // 若 URL hash 指定文章且尚未載入，優先開啟；否則開啟第一篇
    const hashSlug = decodeURIComponent((location.hash || "").replace(/^#/, ""));
    if (!state.currentSlug) {
      if (hashSlug) {
        selectArticle(hashSlug, false);
      } else if (state.articles.length) {
        selectArticle(state.articles[0].slug, false);
      }
    }
  }

  async function selectArticle(slug, updateHash) {
    if (!slug) return;
    const resp = await fetch(`/api/articles/${encodeURIComponent(slug)}`);
    if (!resp.ok) {
      showToast(`找不到文章：${slug}`);
      return;
    }
    const detail = await resp.json();
    state.currentSlug = slug;
    state.currentDetail = detail;
    if (updateHash) {
      history.replaceState(null, "", `#${slug}`);
    }
    renderDetail(detail);
    renderArticleList();
  }

  function openLightbox(urls, index) {
    state.lightboxList = urls;
    state.lightboxIndex = index;
    updateLightbox();
    el.lightbox.classList.remove("hidden");
  }

  function updateLightbox() {
    const item = state.lightboxList[state.lightboxIndex];
    if (!item) return;
    el.lightboxImg.src = item.url;
    el.lightboxImg.alt = item.name;
    el.lightboxCaption.textContent = `${item.name}（${state.lightboxIndex + 1} / ${state.lightboxList.length}）`;
    const multi = state.lightboxList.length > 1;
    el.lightboxPrev.classList.toggle("hidden", !multi);
    el.lightboxNext.classList.toggle("hidden", !multi);
  }

  function closeLightbox() {
    el.lightbox.classList.add("hidden");
    el.lightboxImg.src = "";
  }

  function renderDetail(detail) {
    const m = detail.meta;
    el.readerEmpty.classList.add("hidden");
    el.readerContent.classList.remove("hidden");
    el.noteEditor.classList.add("hidden");

    el.detailSourceType.textContent = SOURCE_LABELS[m.source_type] || m.source_type;
    el.detailAuthor.textContent = m.author;
    el.detailDates.textContent = `發布 ${m.published_at} · 收錄 ${m.saved_at}`;

    const safeUrl = sanitizeUrl(m.source_url);
    if (safeUrl) {
      el.detailSourceUrl.href = safeUrl;
      el.detailSourceUrl.classList.remove("hidden");
    } else {
      el.detailSourceUrl.classList.add("hidden");
    }

    if (detail.has_raw_html && detail.raw_url) {
      el.detailRawLink.href = detail.raw_url;
      el.detailRawLink.classList.remove("hidden");
    } else {
      el.detailRawLink.classList.add("hidden");
    }

    el.detailTitleZh.textContent = m.title_zh;
    el.detailTitleOrig.textContent = m.title_orig && m.title_orig !== m.title_zh ? m.title_orig : "";

    el.detailTags.innerHTML = "";
    (m.tags || []).forEach((t) => {
      const span = document.createElement("button");
      span.type = "button";
      span.className = "tag-chip";
      span.textContent = `#${t}`;
      span.addEventListener("click", () => {
        state.tag = t;
        fetchArticles();
      });
      el.detailTags.appendChild(span);
    });

    if (m.offline_ref) {
      el.offlineRefPath.textContent = m.offline_ref;
      el.offlineRefBanner.classList.remove("hidden");
    } else {
      el.offlineRefBanner.classList.add("hidden");
    }

    el.detailStatusSelect.innerHTML = "";
    state.validStatuses.forEach((st) => {
      const opt = document.createElement("option");
      opt.value = st;
      opt.textContent = st;
      opt.selected = st === m.status;
      el.detailStatusSelect.appendChild(opt);
    });

    el.appliedNoteText.textContent = m.applied_note || "（尚未填寫本機落地關聯）";
    el.appliedNoteInput.value = m.applied_note || "";

    // 附圖畫廊
    const assets = detail.assets || [];
    if (assets.length) {
      el.gallerySection.classList.remove("hidden");
      el.galleryCount.textContent = `共 ${assets.length} 張`;
      el.galleryGrid.innerHTML = "";
      assets.forEach((a, idx) => {
        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = "gallery-thumb";
        btn.innerHTML = `<img src="${escapeHtml(a.url)}" alt="${escapeHtml(a.name)}" loading="lazy"><span>${escapeHtml(a.name)}</span>`;
        btn.addEventListener("click", () => openLightbox(assets, idx));
        el.galleryGrid.appendChild(btn);
      });
    } else {
      el.gallerySection.classList.add("hidden");
    }

    // 渲染 Markdown
    el.zhBody.innerHTML = renderMarkdown(detail.zh_tw_md, m.slug);
    el.sourceBody.innerHTML = renderMarkdown(detail.source_md, m.slug);

    // 綁定正文內圖片點擊放大
    [el.zhBody, el.sourceBody].forEach((container) => {
      container.querySelectorAll("img.inline-asset").forEach((img) => {
        img.addEventListener("click", () => {
          const targetUrl = img.getAttribute("data-asset-url");
          const idx = assets.findIndex((a) => a.url === targetUrl);
          if (idx >= 0) {
            openLightbox(assets, idx);
          } else if (targetUrl) {
            openLightbox([{ url: targetUrl, name: img.alt || "附圖" }], 0);
          }
        });
      });
    });

    applyViewMode(state.viewMode);
    document.getElementById("readerPane").scrollTop = 0;
  }

  async function saveStatusUpdate(payload) {
    if (!state.currentSlug) return;
    const resp = await fetch(`/api/articles/${encodeURIComponent(state.currentSlug)}/status`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    const data = await resp.json();
    if (!resp.ok || !data.ok) {
      showToast(`更新失敗：${data.error || resp.status}`);
      return false;
    }
    if (state.currentDetail) {
      state.currentDetail.meta = data.meta;
      el.appliedNoteText.textContent = data.meta.applied_note || "（尚未填寫本機落地關聯）";
    }
    showToast(`已更新狀態：${data.meta.status}`);
    await fetchArticles();
    return true;
  }

  function buildAiReferenceText(detail) {
    const m = detail.meta;
    const firstSummary = (detail.zh_tw_md.split("## 核心重點拆解")[0] || "").trim().slice(0, 420);
    return [
      `【文章收藏庫引用】${m.title_zh}`,
      `- Slug：${m.slug}`,
      `- 狀態：${m.status}｜作者：${m.author}｜日期：${m.published_at}`,
      `- 原文連結：${m.source_url || "（本機筆記）"}`,
      `- 繁中解析路徑：${detail.local_dir}/zh-tw.md`,
      `- 原文快照路徑：${detail.local_dir}/source.md`,
      m.offline_ref ? `- 本機離線大檔：${m.offline_ref}` : "",
      `- 落地關聯：${m.applied_note || "無"}`,
      "",
      firstSummary,
    ]
      .filter(Boolean)
      .join("\n");
  }

  function buildEnrichPromptText(detail) {
    if (detail && detail.enrich_prompt) return detail.enrich_prompt;
    const m = detail.meta;
    return [
      `請幫我為文章收藏庫中的待讀篇 \`${m.slug}\` 補寫繁體中文深度解析：`,
      `- 標題：${m.title_zh}`,
      `- 原文連結：${m.source_url || "（本機手動筆記）"}`,
      `- 原文路徑：${detail.local_dir}/source.md`,
      `- 目標解析路徑：${detail.local_dir}/zh-tw.md`,
      `- 中繼資料：${detail.local_dir}/meta.json`,
      "",
      "請先閱讀上述 `source.md`，再以繁體中文撰寫結構化深度解析覆寫 `zh-tw.md`（含 `## 一句話核心總結`、`## 核心重點拆解`、`## 實戰啟發與可落地點`），更新標籤後執行 `python3 build_index.py` 重建索引。",
    ].join("\n");
  }

  async function copyTextToClipboard(text, successMsg) {
    try {
      await navigator.clipboard.writeText(text);
      showToast(successMsg);
    } catch {
      const ta = document.createElement("textarea");
      ta.value = text;
      document.body.appendChild(ta);
      ta.select();
      document.execCommand("copy");
      ta.remove();
      showToast(successMsg);
    }
  }

  function populateStatusSelect(selectEl, selectedVal) {
    selectEl.innerHTML = "";
    state.validStatuses.forEach((st) => {
      const opt = document.createElement("option");
      opt.value = st;
      opt.textContent = st;
      opt.selected = st === selectedVal;
      selectEl.appendChild(opt);
    });
  }

  function showFormError(boxEl, msg) {
    if (!msg) {
      boxEl.textContent = "";
      boxEl.classList.add("hidden");
    } else {
      boxEl.textContent = msg;
      boxEl.classList.remove("hidden");
    }
  }

  function formatBytes(n) {
    if (n < 1024) return `${n} B`;
    if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
    return `${(n / (1024 * 1024)).toFixed(2)} MB`;
  }

  function readFileAsDataUrl(file) {
    return new Promise((resolve, reject) => {
      const reader = new FileReader();
      reader.onload = () => resolve(String(reader.result || ""));
      reader.onerror = () => reject(new Error(`無法讀取檔案：${file.name}`));
      reader.readAsDataURL(file);
    });
  }

  async function addFilesToQueue(fileList, queueKey, previewEl, errorBoxEl) {
    showFormError(errorBoxEl, "");
    const files = Array.from(fileList || []);
    if (!files.length) return;
    const queue = state[queueKey];
    let currentTotal = queue.reduce((sum, item) => sum + item.size, 0);
    const errors = [];

    for (const file of files) {
      const nameLower = (file.name || "").toLowerCase();
      const dotIdx = nameLower.lastIndexOf(".");
      const ext = dotIdx >= 0 ? nameLower.slice(dotIdx) : "";
      if (!ALLOWED_IMAGE_EXTS.includes(ext)) {
        errors.push(`略過 ${file.name}：僅支援 PNG / JPG / WebP / GIF 光柵圖片`);
        continue;
      }
      if (queue.length >= MAX_UPLOAD_IMG_COUNT) {
        errors.push(`單次最多選擇 ${MAX_UPLOAD_IMG_COUNT} 張圖片`);
        break;
      }
      if (file.size <= 0 || file.size > MAX_SINGLE_IMG_BYTES) {
        errors.push(`略過 ${file.name}：單張大小需在 8 MB 以內`);
        continue;
      }
      if (currentTotal + file.size > MAX_TOTAL_IMG_BYTES) {
        errors.push(`略過 ${file.name}：單次圖片總量不可超過 20 MB`);
        continue;
      }
      try {
        const dataUrl = await readFileAsDataUrl(file);
        const comma = dataUrl.indexOf(",");
        const base64 = comma >= 0 ? dataUrl.slice(comma + 1) : dataUrl;
        queue.push({
          filename: file.name,
          size: file.size,
          previewUrl: dataUrl,
          data_base64: base64,
        });
        currentTotal += file.size;
      } catch (err) {
        errors.push(err.message || `無法讀取 ${file.name}`);
      }
    }

    renderImageQueue(queueKey, previewEl);
    if (errors.length) {
      showFormError(errorBoxEl, errors.join("\n"));
    }
  }

  function renderImageQueue(queueKey, previewEl) {
    const queue = state[queueKey];
    previewEl.innerHTML = "";
    queue.forEach((item, idx) => {
      const card = document.createElement("div");
      card.className = "upload-preview-item";
      card.innerHTML = `
        <img src="${escapeHtml(item.previewUrl)}" alt="${escapeHtml(item.filename)}">
        <div class="upload-preview-meta">
          <span class="upload-preview-name">${escapeHtml(item.filename)}</span>
          <span class="upload-preview-size">${formatBytes(item.size)}</span>
        </div>
        <button type="button" class="upload-remove-btn" title="移除此圖">✕</button>
      `;
      card.querySelector(".upload-remove-btn").addEventListener("click", () => {
        queue.splice(idx, 1);
        renderImageQueue(queueKey, previewEl);
      });
      previewEl.appendChild(card);
    });
  }

  function bindDropZone(dropZoneEl, fileInputEl, pickBtnEl, queueKey, previewEl, errorBoxEl) {
    pickBtnEl.addEventListener("click", () => fileInputEl.click());
    fileInputEl.addEventListener("change", () => {
      addFilesToQueue(fileInputEl.files, queueKey, previewEl, errorBoxEl);
      fileInputEl.value = "";
    });
    ["dragenter", "dragover"].forEach((evt) => {
      dropZoneEl.addEventListener(evt, (e) => {
        e.preventDefault();
        dropZoneEl.classList.add("drag-over");
      });
    });
    ["dragleave", "drop"].forEach((evt) => {
      dropZoneEl.addEventListener(evt, (e) => {
        e.preventDefault();
        dropZoneEl.classList.remove("drag-over");
      });
    });
    dropZoneEl.addEventListener("drop", (e) => {
      if (e.dataTransfer && e.dataTransfer.files) {
        addFilesToQueue(e.dataTransfer.files, queueKey, previewEl, errorBoxEl);
      }
    });
  }

  function switchCaptureTab(tab) {
    const isFetch = tab === "fetch";
    el.tabFetchUrl.classList.toggle("active", isFetch);
    el.tabFetchUrl.setAttribute("aria-selected", String(isFetch));
    el.tabManualNote.classList.toggle("active", !isFetch);
    el.tabManualNote.setAttribute("aria-selected", String(!isFetch));
    el.fetchUrlForm.classList.toggle("hidden", !isFetch);
    el.manualNoteForm.classList.toggle("hidden", isFetch);
    if (isFetch) {
      el.fetchUrlInput.focus();
    } else {
      el.manualTitleZh.focus();
    }
  }

  function openCaptureModal(defaultTab) {
    populateStatusSelect(el.fetchStatusSelect, "待讀");
    populateStatusSelect(el.manualStatus, "待讀");
    showFormError(el.fetchErrorBox, "");
    showFormError(el.manualErrorBox, "");
    el.captureModal.classList.remove("hidden");
    switchCaptureTab(defaultTab || "fetch");
  }

  function closeCaptureModal() {
    el.captureModal.classList.add("hidden");
  }

  function openEditModal() {
    if (!state.currentDetail) return;
    const m = state.currentDetail.meta;
    el.editModalSub.textContent = `編輯 ${m.slug}：儲存前自動備份既有檔案至 backups/，保留所有原有附圖不刪舊檔。`;
    el.editTitleZh.value = m.title_zh || "";
    el.editTitleOrig.value = m.title_orig || "";
    el.editAuthor.value = m.author || "";
    el.editSourceType.value = m.source_type || "note";
    populateStatusSelect(el.editStatus, m.status || "待讀");
    el.editTags.value = (m.tags || []).join(", ");
    el.editSourceUrl.value = m.source_url || "";
    el.editAppliedNote.value = m.applied_note || "";
    el.editZhMd.value = state.currentDetail.zh_tw_md || "";
    el.editSourceMd.value = state.currentDetail.source_md || "";
    const existingCount = (state.currentDetail.assets || []).length;
    el.editExistingAssetsInfo.textContent = existingCount ? `（目前已附 ${existingCount} 張圖）` : "（目前無附圖）";
    state.editImages = [];
    renderImageQueue("editImages", el.editImagePreview);
    showFormError(el.editErrorBox, "");
    el.editModal.classList.remove("hidden");
    el.editTitleZh.focus();
  }

  function closeEditModal() {
    el.editModal.classList.add("hidden");
  }

  function clearAllFiltersQuietly() {
    state.q = "";
    state.status = "";
    state.tag = "";
    state.sourceType = "";
    el.searchInput.value = "";
    el.sourceFilter.value = "";
    el.clearSearchBtn.classList.add("hidden");
  }

  // 事件綁定
  let searchDebounce = null;
  el.searchInput.addEventListener("input", () => {
    state.q = el.searchInput.value.trim();
    el.clearSearchBtn.classList.toggle("hidden", !state.q);
    clearTimeout(searchDebounce);
    searchDebounce = setTimeout(fetchArticles, 180);
  });

  el.clearSearchBtn.addEventListener("click", () => {
    el.searchInput.value = "";
    state.q = "";
    el.clearSearchBtn.classList.add("hidden");
    fetchArticles();
    el.searchInput.focus();
  });

  el.sourceFilter.addEventListener("change", () => {
    state.sourceType = el.sourceFilter.value;
    fetchArticles();
  });

  el.resetFiltersBtn.addEventListener("click", () => {
    state.q = "";
    state.status = "";
    state.tag = "";
    state.sourceType = "";
    el.searchInput.value = "";
    el.sourceFilter.value = "";
    el.clearSearchBtn.classList.add("hidden");
    fetchArticles();
  });

  el.themeToggle.addEventListener("click", () => {
    const cur = document.documentElement.getAttribute("data-theme") === "dark" ? "dark" : "light";
    applyTheme(cur === "dark" ? "light" : "dark");
  });

  document.querySelectorAll(".seg-btn").forEach((btn) => {
    btn.addEventListener("click", () => applyViewMode(btn.dataset.mode));
  });

  el.detailStatusSelect.addEventListener("change", () => {
    saveStatusUpdate({ status: el.detailStatusSelect.value });
  });

  el.toggleNoteEditorBtn.addEventListener("click", () => {
    el.noteEditor.classList.toggle("hidden");
    if (!el.noteEditor.classList.contains("hidden")) {
      el.appliedNoteInput.focus();
    }
  });

  el.cancelNoteBtn.addEventListener("click", () => {
    el.noteEditor.classList.add("hidden");
  });

  el.saveNoteBtn.addEventListener("click", async () => {
    const ok = await saveStatusUpdate({
      status: el.detailStatusSelect.value,
      applied_note: el.appliedNoteInput.value.trim(),
    });
    if (ok) el.noteEditor.classList.add("hidden");
  });

  el.copyAiRefBtn.addEventListener("click", () => {
    if (!state.currentDetail) return;
    copyTextToClipboard(
      buildAiReferenceText(state.currentDetail),
      "已複製給 AI 引用的摘要與檔案路徑"
    );
  });

  el.copyEnrichBtn.addEventListener("click", () => {
    if (!state.currentDetail) return;
    copyTextToClipboard(
      buildEnrichPromptText(state.currentDetail),
      "已複製補寫深度解析指令，可貼進任一 AI Session"
    );
  });

  // 收錄專區事件
  el.openCaptureBtn.addEventListener("click", () => openCaptureModal("fetch"));
  el.closeCaptureBtn.addEventListener("click", closeCaptureModal);
  el.cancelFetchBtn.addEventListener("click", closeCaptureModal);
  el.cancelManualBtn.addEventListener("click", closeCaptureModal);
  el.captureModal.addEventListener("click", (e) => {
    if (e.target === el.captureModal) closeCaptureModal();
  });
  el.tabFetchUrl.addEventListener("click", () => switchCaptureTab("fetch"));
  el.tabManualNote.addEventListener("click", () => switchCaptureTab("manual"));

  bindDropZone(
    el.manualDropZone,
    el.manualImagesInput,
    el.manualPickImagesBtn,
    "manualImages",
    el.manualImagePreview,
    el.manualErrorBox
  );

  el.fetchUrlForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    showFormError(el.fetchErrorBox, "");
    const url = el.fetchUrlInput.value.trim();
    if (!url) {
      showFormError(el.fetchErrorBox, "請輸入要擷取的公開網址");
      return;
    }
    el.submitFetchBtn.disabled = true;
    const origText = el.submitFetchBtn.textContent;
    el.submitFetchBtn.textContent = "安全檢查與擷取中…";
    try {
      const resp = await fetch("/api/articles/fetch-url", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          url,
          tags: el.fetchTagsInput.value.trim(),
          status: el.fetchStatusSelect.value || "待讀",
          applied_note: el.fetchNoteInput.value.trim(),
          download_images: el.fetchDownloadImages.checked,
        }),
      });
      const data = await resp.json().catch(() => ({ ok: false, error: `HTTP ${resp.status}` }));
      if (!resp.ok || !data.ok) {
        showFormError(el.fetchErrorBox, data.error || `擷取失敗（HTTP ${resp.status}）`);
        return;
      }
      el.fetchUrlForm.reset();
      el.fetchDownloadImages.checked = true;
      closeCaptureModal();
      clearAllFiltersQuietly();
      await fetchArticles();
      await selectArticle(data.slug, true);
      showToast(`已入庫：${data.meta.title_zh}（附圖 ${data.image_count || 0} 張）`);
    } catch (err) {
      showFormError(el.fetchErrorBox, `連線失敗：${err.message || err}`);
    } finally {
      el.submitFetchBtn.disabled = false;
      el.submitFetchBtn.textContent = origText;
    }
  });

  el.manualNoteForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    showFormError(el.manualErrorBox, "");
    const titleZh = el.manualTitleZh.value.trim();
    const zhMd = el.manualZhMd.value;
    const sourceMd = el.manualSourceMd.value;
    if (!titleZh) {
      showFormError(el.manualErrorBox, "請填寫繁體中文標題");
      return;
    }
    if (!zhMd.trim() && !sourceMd.trim()) {
      showFormError(el.manualErrorBox, "繁體中文筆記與原文至少須填寫一項");
      return;
    }
    el.submitManualBtn.disabled = true;
    const origText = el.submitManualBtn.textContent;
    el.submitManualBtn.textContent = "寫入與重建索引中…";
    try {
      const resp = await fetch("/api/articles", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          title_zh: titleZh,
          title_orig: el.manualTitleOrig.value.trim(),
          author: el.manualAuthor.value.trim() || "未知作者",
          source_type: el.manualSourceType.value || "note",
          source_url: el.manualSourceUrl.value.trim(),
          tags: el.manualTags.value.trim(),
          status: el.manualStatus.value || "待讀",
          applied_note: el.manualNote.value.trim(),
          zh_tw_md: zhMd,
          source_md: sourceMd,
          images: state.manualImages.map((img) => ({
            filename: img.filename,
            data_base64: img.data_base64,
          })),
        }),
      });
      const data = await resp.json().catch(() => ({ ok: false, error: `HTTP ${resp.status}` }));
      if (!resp.ok || !data.ok) {
        showFormError(el.manualErrorBox, data.error || `新增失敗（HTTP ${resp.status}）`);
        return;
      }
      el.manualNoteForm.reset();
      el.manualAuthor.value = "";
      state.manualImages = [];
      renderImageQueue("manualImages", el.manualImagePreview);
      closeCaptureModal();
      clearAllFiltersQuietly();
      await fetchArticles();
      await selectArticle(data.slug, true);
      showToast(`已新增筆記：${data.meta.title_zh}`);
    } catch (err) {
      showFormError(el.manualErrorBox, `連線失敗：${err.message || err}`);
    } finally {
      el.submitManualBtn.disabled = false;
      el.submitManualBtn.textContent = origText;
    }
  });

  // 編輯既有文章事件
  el.openEditBtn.addEventListener("click", openEditModal);
  el.closeEditBtn.addEventListener("click", closeEditModal);
  el.cancelEditBtn.addEventListener("click", closeEditModal);
  el.editModal.addEventListener("click", (e) => {
    if (e.target === el.editModal) closeEditModal();
  });

  bindDropZone(
    el.editDropZone,
    el.editImagesInput,
    el.editPickImagesBtn,
    "editImages",
    el.editImagePreview,
    el.editErrorBox
  );

  el.editArticleForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    if (!state.currentSlug) return;
    showFormError(el.editErrorBox, "");
    el.submitEditBtn.disabled = true;
    const origText = el.submitEditBtn.textContent;
    el.submitEditBtn.textContent = "備份與儲存中…";
    try {
      const resp = await fetch(`/api/articles/${encodeURIComponent(state.currentSlug)}/edit`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          title_zh: el.editTitleZh.value.trim(),
          title_orig: el.editTitleOrig.value.trim(),
          author: el.editAuthor.value.trim(),
          source_type: el.editSourceType.value,
          source_url: el.editSourceUrl.value.trim(),
          tags: el.editTags.value.trim(),
          status: el.editStatus.value,
          applied_note: el.editAppliedNote.value.trim(),
          zh_tw_md: el.editZhMd.value,
          source_md: el.editSourceMd.value,
          images: state.editImages.map((img) => ({
            filename: img.filename,
            data_base64: img.data_base64,
          })),
        }),
      });
      const data = await resp.json().catch(() => ({ ok: false, error: `HTTP ${resp.status}` }));
      if (!resp.ok || !data.ok) {
        showFormError(el.editErrorBox, data.error || `儲存失敗（HTTP ${resp.status}）`);
        return;
      }
      state.editImages = [];
      renderImageQueue("editImages", el.editImagePreview);
      closeEditModal();
      await fetchArticles();
      await selectArticle(state.currentSlug, false);
      showToast(`已儲存文章變更（已備份至 ${data.backup_dir}）`);
    } catch (err) {
      showFormError(el.editErrorBox, `連線失敗：${err.message || err}`);
    } finally {
      el.submitEditBtn.disabled = false;
      el.submitEditBtn.textContent = origText;
    }
  });

  el.lightboxClose.addEventListener("click", closeLightbox);
  el.lightbox.addEventListener("click", (e) => {
    if (e.target === el.lightbox) closeLightbox();
  });
  el.lightboxPrev.addEventListener("click", () => {
    state.lightboxIndex = (state.lightboxIndex - 1 + state.lightboxList.length) % state.lightboxList.length;
    updateLightbox();
  });
  el.lightboxNext.addEventListener("click", () => {
    state.lightboxIndex = (state.lightboxIndex + 1) % state.lightboxList.length;
    updateLightbox();
  });

  document.addEventListener("keydown", (e) => {
    if (!el.lightbox.classList.contains("hidden")) {
      if (e.key === "Escape") closeLightbox();
      if (e.key === "ArrowLeft" && state.lightboxList.length > 1) el.lightboxPrev.click();
      if (e.key === "ArrowRight" && state.lightboxList.length > 1) el.lightboxNext.click();
      return;
    }
    if (!el.captureModal.classList.contains("hidden")) {
      if (e.key === "Escape") closeCaptureModal();
      return;
    }
    if (!el.editModal.classList.contains("hidden")) {
      if (e.key === "Escape") closeEditModal();
      return;
    }
    const activeTag = (document.activeElement && document.activeElement.tagName) || "";
    if (e.key === "/" && !["INPUT", "TEXTAREA", "SELECT"].includes(activeTag)) {
      e.preventDefault();
      el.searchInput.focus();
    }
  });

  window.addEventListener("hashchange", () => {
    const hashSlug = decodeURIComponent((location.hash || "").replace(/^#/, ""));
    if (hashSlug && hashSlug !== state.currentSlug) {
      selectArticle(hashSlug, false);
    }
  });

  initTheme();
  applyViewMode(state.viewMode);
  fetchArticles();
})();
