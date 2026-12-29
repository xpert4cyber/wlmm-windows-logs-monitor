/* WLMM EventPrism Knowledge Base Explorer — 4,631 verified records from data/*.json */
(function () {
  "use strict";
  const DATASETS = [
    { key: "rules",   label: "WLMM Rules",    file: "data/wlmm-rules.json",       count: 159,  sev: true },
    { key: "mitre",   label: "MITRE ATT&CK",  file: "data/mitre-techniques.json", count: 706,  sev: false },
    { key: "kev",     label: "CISA KEV CVEs", file: "data/cisa-kev.json",         count: 1870, sev: false },
    { key: "lolbas",  label: "LOLBAS",        file: "data/lolbas.json",           count: 259,  sev: false },
    { key: "lolrmm",  label: "LOLRMM",        file: "data/lolrmm.json",           count: 263,  sev: false },
    { key: "hijack",  label: "HijackLibs",    file: "data/hijacklibs.json",       count: 623,  sev: false },
    { key: "drivers", label: "LOLDrivers",    file: "data/loldrivers.json",       count: 699,  sev: false },
    { key: "sources", label: "Intel Sources", file: "data/intel-sources.json",    count: 52,   sev: false }
  ];
  const PAGE = 24;
  const cache = {};
  let active = DATASETS[0];
  let page = 1;
  const tabsEl = document.getElementById("kbTabs");
  const searchEl = document.getElementById("kbSearch");
  const sevEl = document.getElementById("kbSev");
  const statusEl = document.getElementById("kbStatus");
  const gridEl = document.getElementById("kbGrid");
  const pagerEl = document.getElementById("kbPager");
  if (!tabsEl || !gridEl) return;

  const esc = (s) => String(s ?? "").replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;").replace(/"/g,"&quot;");

  function drawTabs() {
    tabsEl.innerHTML = DATASETS.map(d => `<button type="button" class="kb-tab${d.key===active.key?" active":""}" data-k="${d.key}">${esc(d.label)} <span>${d.count.toLocaleString()}</span></button>`).join("");
    tabsEl.querySelectorAll(".kb-tab").forEach(b => b.addEventListener("click", () => {
      active = DATASETS.find(d => d.key === b.dataset.k) || DATASETS[0];
      page = 1;
      if (sevEl) { sevEl.style.display = active.sev ? "" : "none"; sevEl.value = ""; }
      drawTabs(); load();
    }));
    if (sevEl) sevEl.style.display = active.sev ? "" : "none";
  }

  function card(k, it) {
    if (k === "rules") return `<article class="kb-item"><div class="kb-item-top"><span class="kb-id">${esc(it.id)} · ${esc(it.mitre)}</span><span class="sev sev-${esc(it.severity)}">${esc(it.severity)}</span></div><h3>${esc(it.title)}</h3><p>${esc(it.desc)}</p><p style="margin-top:8px;font-size:0.81rem;"><strong>Tactic:</strong> ${esc(it.tactic)} · <code>${esc(it.indicator)}</code></p><p style="margin-top:5px;font-size:0.81rem;color:#055b66;"><strong>Response:</strong> ${esc(it.remediation)}</p></article>`;
    if (k === "mitre") return `<article class="kb-item"><div class="kb-item-top"><span class="kb-id">${esc(it.id)}</span>${it.url && /^https:\/\//.test(it.url) ? `<a href="${esc(it.url)}" target="_blank" rel="noopener noreferrer" style="font-size:0.78rem;font-weight:700;">ATT&amp;CK ↗</a>` : ""}</div><h3>${esc(it.name)}</h3><p>${esc(it.desc)}</p>${it.tactic ? `<p style="margin-top:7px;font-size:0.79rem;"><strong>Tactics:</strong> ${esc(it.tactic)}</p>`:""}</article>`;
    if (k === "kev") return `<article class="kb-item"><div class="kb-item-top"><span class="kb-id">${esc(it.cve)}</span><span class="sev ${/known/i.test(it.ransomware||"")?"sev-Critical":"sev-High"}">${/known/i.test(it.ransomware||"")?"Ransomware":"KEV"}</span></div><h3>${esc(it.vendor)} ${esc(it.product)}</h3><p>${esc(it.name)}</p><p style="margin-top:7px;font-size:0.79rem;"><strong>Added:</strong> ${esc(it.added)} · <strong>Due:</strong> ${esc(it.due)}</p></article>`;
    if (k === "lolbas") return `<article class="kb-item"><div class="kb-item-top"><span class="kb-id">${esc(it.mitre||"LOLBAS")}</span><span class="sev sev-Medium">${esc(it.category)}</span></div><h3>${esc(it.name)}</h3><p>${esc(it.desc)}</p>${it.cmd?`<p style="margin-top:7px;font-size:0.78rem;"><code>${esc(it.cmd)}</code></p>`:""}</article>`;
    if (k === "lolrmm") return `<article class="kb-item"><div class="kb-item-top"><span class="kb-id">RMM TOOL</span><span class="sev sev-Medium">${esc(it.category)}</span></div><h3>${esc(it.name)}</h3><p>${esc(it.desc)}</p>${(it.procs||[]).length?`<p style="margin-top:7px;font-size:0.78rem;">${it.procs.slice(0,4).map(p=>`<code>${esc(p)}</code>`).join(" ")}</p>`:""}</article>`;
    if (k === "hijack") return `<article class="kb-item"><div class="kb-item-top"><span class="kb-id">DLL HIJACK</span><span class="sev sev-High">${esc(it.vendor||"Windows")}</span></div><h3>${esc(it.dll)}</h3><p><strong>EXEs:</strong> ${esc(it.exes)}</p><p style="margin-top:6px;font-size:0.78rem;"><code>${esc(it.locs)}</code></p></article>`;
    if (k === "drivers") return `<article class="kb-item"><div class="kb-item-top"><span class="kb-id">${esc(it.mitre||"T1068")}</span><span class="sev ${/malicious/i.test(it.category)?"sev-Critical":"sev-High"}">${esc(it.category)}</span></div><h3>${esc(it.name)}</h3>${it.sha256?`<p style="font-size:0.75rem;word-break:break-all;"><code>${esc(it.sha256)}</code></p>`:""}</article>`;
    return `<article class="kb-item"><div class="kb-item-top"><span class="kb-id">${esc(it.category)}</span><span class="sev sev-Low">${esc(it.size)}</span></div><h3>${esc(it.name)}</h3><p>${esc(it.role)}</p></article>`;
  }

  function draw() {
    const q = (searchEl?.value || "").trim().toLowerCase();
    const s = active.sev && sevEl ? sevEl.value : "";
    const list = (cache[active.key] || []).filter(it => (!s || it.severity === s) && (!q || JSON.stringify(it).toLowerCase().includes(q)));
    const pages = Math.max(1, Math.ceil(list.length / PAGE));
    if (page > pages) page = pages;
    const start = (page - 1) * PAGE;
    const slice = list.slice(start, start + PAGE);
    if (statusEl) statusEl.textContent = `Showing ${slice.length ? start+1 : 0}–${start+slice.length} of ${list.length.toLocaleString()} records in ${active.label}`;
    gridEl.innerHTML = slice.length ? slice.map(it => card(active.key, it)).join("") : `<div class="kb-item" style="grid-column:1/-1;text-align:center;"><p>No matching records found.</p></div>`;
    if (pagerEl) {
      pagerEl.innerHTML = `<button type="button" class="btn-sm" id="kbP" ${page<=1?"disabled":""}>← Prev</button><span style="font-family:var(--mono);font-size:0.84rem;">Page ${page} / ${pages}</span><button type="button" class="btn-sm" id="kbN" ${page>=pages?"disabled":""}>Next →</button>`;
      document.getElementById("kbP")?.addEventListener("click", () => { if (page > 1) { page--; draw(); gridEl.scrollIntoView({ behavior:"smooth" }); } });
      document.getElementById("kbN")?.addEventListener("click", () => { if (page < pages) { page++; draw(); gridEl.scrollIntoView({ behavior:"smooth" }); } });
    }
  }

  async function load() {
    if (cache[active.key]) { draw(); return; }
    if (statusEl) statusEl.textContent = `Loading ${active.label}…`;
    try {
      const r = await fetch(active.file);
      if (!r.ok) throw new Error("HTTP " + r.status);
      cache[active.key] = await r.json();
      draw();
    } catch (e) { if (statusEl) statusEl.textContent = `Unable to load ${active.file} (${e.message}).`; }
  }

  let t;
  searchEl?.addEventListener("input", () => { clearTimeout(t); t = setTimeout(() => { page = 1; draw(); }, 150); });
  sevEl?.addEventListener("change", () => { page = 1; draw(); });
  drawTabs(); load();
})();
