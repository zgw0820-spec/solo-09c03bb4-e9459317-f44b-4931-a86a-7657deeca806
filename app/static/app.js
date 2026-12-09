/* Android sparse v1.0 · GPT 扇区规格核验 —— 前端（原生 JS，无外部依赖） */
(function () {
  "use strict";

  const $ = (id) => document.getElementById(id);

  const els = {
    dropzone: $("dropzone"),
    fileInput: $("fileInput"),
    selectedFile: $("selectedFile"),
    selectedName: $("selectedName"),
    selectedSize: $("selectedSize"),
    clearFile: $("clearFile"),
    analyzeBtn: $("analyzeBtn"),
    analyzeSpinner: $("analyzeSpinner"),
    trySampleBtn: $("trySampleBtn"),
    errorBox: $("errorBox"),
    errorTitle: $("errorTitle"),
    errorMessage: $("errorMessage"),
    errorDetail: $("errorDetail"),
    resultCard: $("resultCard"),
    verdictBanner: $("verdictBanner"),
    verdictIcon: $("verdictIcon"),
    verdictTitle: $("verdictTitle"),
    verdictSub: $("verdictSub"),
    verdictText: $("verdictText"),
    summaryGrid: $("summaryGrid"),
    sectorGrid: $("sectorGrid"),
    partitionSection: $("partitionSection"),
    partitionCount: $("partitionCount"),
    partitionTbody: $("partitionTbody"),
    downloadSourceBtn: $("downloadSourceBtn"),
    deleteBatchBtn: $("deleteBatchBtn"),
    newBatchBtn: $("newBatchBtn"),
    storageNote: $("storageNote"),
    toast: $("toast"),
    healthBadge: $("healthBadge"),
    footerMeta: $("footerMeta"),
  };

  /** @type {File|null} */
  let selectedFile = null;
  /** @type {any|null} */
  let currentBatch = null;
  let toastTimer = null;

  // ---------- 工具 ----------
  function humanBytes(n) {
    if (n == null || Number.isNaN(n)) return "-";
    let v = Number(n);
    const units = ["B", "KiB", "MiB", "GiB", "TiB"];
    let u = 0;
    while (v >= 1024 && u < units.length - 1) { v /= 1024; u++; }
    return u === 0 ? `${v} B` : `${v.toFixed(2)} ${units[u]}`;
  }

  function num(n) {
    return n == null ? "-" : Number(n).toLocaleString("zh-CN");
  }

  function escapeHtml(s) {
    return String(s == null ? "" : s)
      .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;").replace(/'/g, "&#39;");
  }

  function toast(msg, isErr) {
    els.toast.textContent = msg;
    els.toast.classList.toggle("toast-err", !!isErr);
    els.toast.hidden = false;
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => { els.toast.hidden = true; }, 3400);
  }

  function showError(title, message, detail) {
    els.errorTitle.textContent = title || "核验失败";
    els.errorMessage.textContent = message || "未知错误";
    if (detail && (typeof detail === "object" ? Object.keys(detail).length : String(detail))) {
      els.errorDetail.hidden = false;
      els.errorDetail.textContent = typeof detail === "string"
        ? detail : JSON.stringify(detail, null, 2);
    } else {
      els.errorDetail.hidden = true;
      els.errorDetail.textContent = "";
    }
    els.errorBox.hidden = false;
    els.resultCard.hidden = true;
    els.errorBox.scrollIntoView({ behavior: "smooth", block: "nearest" });
  }

  function clearError() {
    els.errorBox.hidden = true;
    els.errorDetail.hidden = true;
  }

  function setAnalyzing(on) {
    els.analyzeBtn.disabled = on || !selectedFile;
    els.analyzeSpinner.hidden = !on;
    els.analyzeBtn.querySelector(".btn-label").textContent =
      on ? "正在核验…" : "上传并核验扇区规格";
    els.trySampleBtn.disabled = on;
  }

  // ---------- 文件选择 ----------
  function setFile(file) {
    selectedFile = file || null;
    if (file) {
      els.selectedFile.hidden = false;
      els.selectedName.textContent = file.name;
      els.selectedSize.textContent =
        `${humanBytes(file.size)}（${file.size.toLocaleString("zh-CN")} 字节）`;
    } else {
      els.selectedFile.hidden = true;
      els.fileInput.value = "";
    }
    clearError();
    setAnalyzing(false);
  }

  els.dropzone.addEventListener("click", (e) => {
    if (e.target.closest("#clearFile")) return;
    els.fileInput.click();
  });
  els.dropzone.addEventListener("keydown", (e) => {
    if (e.key === "Enter" || e.key === " ") { e.preventDefault(); els.fileInput.click(); }
  });
  els.fileInput.addEventListener("change", () => {
    setFile(els.fileInput.files && els.fileInput.files[0]);
  });
  els.clearFile.addEventListener("click", (e) => {
    e.stopPropagation();
    setFile(null);
  });
  ["dragenter", "dragover"].forEach((ev) =>
    els.dropzone.addEventListener(ev, (e) => {
      e.preventDefault();
      els.dropzone.classList.add("dragover");
    }));
  ["dragleave", "drop"].forEach((ev) =>
    els.dropzone.addEventListener(ev, (e) => {
      e.preventDefault();
      els.dropzone.classList.remove("dragover");
    }));
  els.dropzone.addEventListener("drop", (e) => {
    const f = e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0];
    if (f) setFile(f);
  });

  // ---------- 上传核验 ----------
  const ERROR_TITLES = {
    truncated_header: "外层包已截断",
    truncated_chunk_header: "外层包已截断",
    truncated_chunk: "外层包已截断",
    bad_magic: "不是 Android sparse 包",
    unsupported_version: "不支持的 sparse 版本",
    crc_mismatch: "外层包 CRC32 校验失败",
    checksum_missing: "外层包缺少 CRC32",
    trailing_bytes: "外层包结构异常",
    bad_chunk_size: "外层包结构异常",
    bad_chunk: "外层包结构异常",
    block_overflow: "外层包结构异常",
    block_count_mismatch: "外层包结构异常",
    unsupported_chunk_type: "不支持的块类型",
    upload_too_large: "上传包过大",
    image_too_large: "逻辑镜像过大",
    empty_file: "上传文件为空",
    missing_file: "缺少上传文件",
  };

  async function analyze(file) {
    clearError();
    setAnalyzing(true);
    try {
      const fd = new FormData();
      fd.append("file", file, file.name || "upload.sparse");
      const res = await fetch("/api/batches", { method: "POST", body: fd });
      let data = null;
      try { data = await res.json(); } catch (_) { /* 非 JSON */ }
      if (!res.ok || !data || !data.sector_checks) {
        const err = data && data.error ? data.error : {
          code: `http_${res.status}`,
          message: `服务返回 ${res.status}，且无法解析错误信息。`,
        };
        showError(ERROR_TITLES[err.code] || "无法完成核验", err.message, err.detail);
        currentBatch = null;
        return false;
      }
      currentBatch = data;
      renderResult(data);
      const v = data.verdict;
      if (v === "recommend") toast(`核验完成：推荐 ${data.recommended_sector_size} B 扇区`);
      else if (v === "ambiguous") toast("核验完成：两种规格均有效，存在歧义", true);
      else toast("核验完成：未能给出扇区规格结论", true);
      return true;
    } catch (netErr) {
      showError("网络或服务异常",
        `无法连接核验服务：${netErr.message}。请确认应用已通过 Docker Compose 启动。`);
      currentBatch = null;
      return false;
    } finally {
      setAnalyzing(false);
    }
  }

  els.analyzeBtn.addEventListener("click", async () => {
    if (!selectedFile) { toast("请先选择 sparse 烧录包", true); return; }
    await analyze(selectedFile);
  });

  els.trySampleBtn.addEventListener("click", async () => {
    els.trySampleBtn.disabled = true;
    try {
      const res = await fetch("/api/sample", { cache: "no-store" });
      if (!res.ok) throw new Error(`样包下载失败（HTTP ${res.status}）`);
      const blob = await res.blob();
      const sample = new File([blob], "sample-gpt-4k-sparse-v1.sparse",
        { type: "application/octet-stream" });
      setFile(sample);
      const ok = await analyze(sample);
      if (ok) els.resultCard.scrollIntoView({ behavior: "smooth", block: "start" });
    } catch (e) {
      showError("样包加载失败", e.message);
    } finally {
      els.trySampleBtn.disabled = false;
    }
  });

  // ---------- 渲染 ----------
  const STATUS_STYLE = {
    valid: { cls: "valid", icon: "✓", text: "有效" },
    invalid: { cls: "invalid", icon: "✕", text: "无效" },
    unverifiable: { cls: "unverifiable", icon: "?", text: "无法核实" },
  };

  function summaryItem(k, v, opts) {
    return `<div class="summary-item">
      <div class="k">${escapeHtml(k)}</div>
      <div class="v ${opts && opts.text ? "text" : ""} ${opts && opts.cls ? opts.cls : ""}">${v}</div>
    </div>`;
  }

  function renderVerdict(b) {
    const map = {
      recommend: { cls: "valid", icon: "✓", title: "已推荐扇区规格" },
      ambiguous: { cls: "unverifiable", icon: "⚠", title: "存在歧义" },
      undetermined: { cls: "unverifiable", icon: "?", title: "无法给出规格结论" },
      neither: { cls: "invalid", icon: "✕", title: "两种规格均无效" },
    };
    const m = map[b.verdict] || map.undetermined;
    els.verdictBanner.className = "verdict-banner state-" + m.cls;
    els.verdictIcon.textContent = m.icon;
    els.verdictTitle.textContent = m.title;
    els.verdictSub.textContent = b.recommendation_text || b.message || "";
    els.verdictText.textContent = (b.verdict === "recommend" && b.recommendation)
      ? `推荐扇区规格：${b.recommended_sector_size} B（${b.recommendation.label}）。下方分区名与字节范围按该规格读取。`
      : "两种规格分别给出可核实程度；只有一种有效、另一种确认无效时才推荐。";
  }

  function renderSummary(b) {
    const o = b.outer;
    const cs = o.chunk_type_counts || {};
    const typeTags = Object.keys(cs).map(
      (t) => `<span class="tag tag-${t}">${t}×${cs[t]}</span>`).join("");
    const checksumBadge = o.checksum_status === "valid"
      ? `<span class="crc-ok">✓ ${escapeHtml(o.image_checksum)}</span>
         <br><span class="small-mono">${escapeHtml(o.checksum_scheme || "")}</span>`
      : `<span class="crc-warn">未携带校验值</span>`;
    els.summaryGrid.innerHTML = [
      summaryItem("原包文件",
        `${escapeHtml(b.source_name)}<br><span class="small-mono">${num(b.source_size)} B · ${escapeHtml(b.source_sha256.slice(0, 12))}…</span>`,
        { text: true }),
      summaryItem("sparse 版本 / 块大小",
        `${escapeHtml(o.version)} · ${num(o.block_size)} B`, { text: true }),
      summaryItem("逻辑镜像长度",
        `${num(o.logical_size)} B<br><span class="small-mono">${escapeHtml(o.logical_size_human)} · ${num(o.total_blocks)} 块</span>`),
      summaryItem("sparse 块数", num(o.total_chunks), { text: true }),
      summaryItem("外层头部 CRC32", checksumBadge),
      summaryItem("块类型", typeTags || "-", { text: true }),
      summaryItem("结论", escapeHtml(b.recommended_sector_size
        ? `推荐 ${b.recommended_sector_size} B` : "未给出"), { text: true }),
      summaryItem("本批额外落盘",
        `<span class="crc-ok">0 B</span><br><span class="small-mono">仅保存上传包 ${num(b.source_size)} B</span>`),
    ].join("");
  }

  function renderSectorChecks(b) {
    els.sectorGrid.innerHTML = b.sector_checks.map((c) => {
      const st = STATUS_STYLE[c.status] || STATUS_STYLE.unverifiable;
      const h = c.header;
      const t = c.table;
      const headerRows = h ? [
        ["头部偏移", `${num(c.header_offset)} B（LBA 1）`],
        ["签名", `EFI PART`],
        ["头部长度", `${num(h.header_size)} B`],
        ["current_lba", num(h.current_lba)],
        ["备份头 LBA", num(h.backup_lba)],
        ["磁盘 GUID", escapeHtml(h.disk_guid)],
        ["头部 CRC32", `${escapeHtml(h.header_crc32)}${h.computed_header_crc32 ? ` → 计算 ${escapeHtml(h.computed_header_crc32)}` : ""}`],
      ] : [];
      const tableRows = t ? [
        ["分区项表 LBA", num(t.partition_entry_lba)],
        ["分区项数 / 项大小", `${num(t.num_partition_entries)} × ${num(t.partition_entry_size)} B`],
        ["表字节范围", `[${num(t.byte_offset)}, ${num(t.byte_offset + t.byte_length)})`],
        ["表 CRC32", `${escapeHtml(h.partition_entry_array_crc32)}${t.computed_crc32 ? ` → 计算 ${escapeHtml(t.computed_crc32)}` : ""}`],
      ] : [];
      const star = (!h && !t) ? "" : "";
      return `<div class="sector-card state-${st.cls}">
        <div class="sector-card-head">
          <div class="sector-size">${escapeHtml(c.label)}</div>
          <span class="status-pill pill-${st.cls}">${st.icon} ${st.text}</span>
        </div>
        <p class="sector-reason">${escapeHtml(c.reason)}</p>
        ${headerRows.length || tableRows.length ? `<div class="kv">
          ${headerRows.concat(tableRows).map(([k, v]) =>
            `<div class="kv-row"><span class="kv-k">${escapeHtml(k)}</span><span class="kv-v">${v}</span></div>`).join("")}
        </div>` : ""}
        ${c.flags && c.flags.length ? `<div class="flag-row">${c.flags.map((f) =>
          `<span class="flag flag-${f.status}">${escapeHtml(f.name)}: ${escapeHtml(f.status === "pass" ? "通过" : f.status === "fail" ? "不通过" : "无法核实")}</span>`).join("")}</div>` : ""}
        ${c.missing_ranges && c.missing_ranges.length
          ? `<div class="missing-note">DONT_CARE 缺失区间：${c.missing_ranges.slice(0, 4).map((r) =>
              `[${num(r[0])}, ${num(r[1])})`).join("、")}${c.missing_ranges.length > 4 ? " …" : ""}</div>` : ""}
      </div>`;
    }).join("");
  }

  function renderPartitions(b) {
    const list = b.partitions || [];
    const recommended = b.verdict === "recommend" && b.recommendation;
    if (!recommended || list.length === 0) {
      els.partitionSection.hidden = true;
      return;
    }
    els.partitionSection.hidden = false;
    els.partitionCount.textContent = String(list.length);
    els.partitionTbody.innerHTML = list.map((p) => `
      <tr>
        <td class="col-idx"><span class="vol-index">${String(p.index + 1).padStart(2, "0")}</span></td>
        <td class="col-name"><span class="p-name">${escapeHtml(p.name)}</span>
          ${p.named ? "" : '<span class="p-unnamed">未命名</span>'}</td>
        <td class="small-mono">${num(p.first_lba)}–${num(p.last_lba)}</td>
        <td class="small-mono">[${num(p.start_byte)}, ${num(p.end_byte)})</td>
        <td class="small-mono">${num(p.size_bytes)} B<span class="human">${escapeHtml(p.size_bytes_human)}</span></td>
      </tr>`).join("");

    const s = b.recommendation;
    els.storageNote.innerHTML =
      `以上分区按 <strong>${s.sector_size} B</strong> 扇区规格从分区项表读取：` +
      `名称、LBA 范围与字节范围均来自实际 GPT 字节。` +
      (list.length === 0 ? "（分区项表未声明任何非空分区。）" : "") +
      ` 本批服务端仅保存上传包本身（${num(b.source_size)} B），核验期间不展开逻辑镜像、` +
      `不写临时文件，额外落盘合计 <strong>0 B</strong>。`;
    els.downloadSourceBtn.href = `/api/batches/${b.batch_id}/download/source`;
    els.downloadSourceBtn.setAttribute("download", b.source_name || "source.sparse");
  }

  function renderResult(b) {
    renderVerdict(b);
    renderSummary(b);
    renderSectorChecks(b);
    renderPartitions(b);
    els.resultCard.hidden = false;
  }

  // ---------- 清理 / 新包 ----------
  els.deleteBatchBtn.addEventListener("click", async () => {
    if (!currentBatch) return;
    els.deleteBatchBtn.disabled = true;
    try {
      const res = await fetch(`/api/batches/${currentBatch.batch_id}`, { method: "DELETE" });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      toast("本批上传包已删除，服务端不再保留该文件");
      els.deleteBatchBtn.disabled = true;
      els.deleteBatchBtn.textContent = "已清理";
    } catch (e) {
      toast(`清理失败：${e.message}`, true);
      els.deleteBatchBtn.disabled = false;
    }
  });

  els.newBatchBtn.addEventListener("click", () => {
    els.resultCard.hidden = true;
    currentBatch = null;
    els.deleteBatchBtn.textContent = "清理本批文件";
    els.deleteBatchBtn.disabled = false;
    setFile(null);
    els.uploadCard.scrollIntoView({ behavior: "smooth", block: "start" });
  });

  // ---------- 健康检查 ----------
  async function checkHealth() {
    try {
      const res = await fetch("/api/health", { cache: "no-store" });
      if (!res.ok) throw new Error(String(res.status));
      const j = await res.json();
      els.healthBadge.textContent = `服务在线 · 批次 ${j.batch_count}`;
      els.healthBadge.classList.remove("badge-err");
      els.healthBadge.classList.add("badge-ok");
      els.footerMeta.textContent =
        `API /api/health · 扇区规格 ${j.sector_sizes.join(" / ")} B`;
    } catch (_) {
      els.healthBadge.textContent = "服务未连接";
      els.healthBadge.classList.remove("badge-ok");
      els.healthBadge.classList.add("badge-err");
      els.footerMeta.textContent = "无法连接 /api/health";
    }
  }

  setAnalyzing(false);
  checkHealth();
  setInterval(checkHealth, 15000);
})();
