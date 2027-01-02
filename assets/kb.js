/* WLMM EventPrism Knowledge Base Explorer — 5,269 verified records across 9 data/*.json datasets */
(function () {
  "use strict";
  const DATASETS = [
    { key: "rules",   label: "WLMM Rules",        file: "data/wlmm-rules.json",        count: 159,  sev: true,  cat: false },
    { key: "eids",    label: "Windows Event IDs", file: "data/windows-event-ids.json", count: 638,  sev: true,  cat: true  },
    { key: "mitre",   label: "MITRE ATT&CK",      file: "data/mitre-techniques.json",  count: 706,  sev: false, cat: false },
    { key: "kev",     label: "CISA KEV CVEs",     file: "data/cisa-kev.json",          count: 1870, sev: false, cat: false },
    { key: "lolbas",  label: "LOLBAS",            file: "data/lolbas.json",            count: 259,  sev: false, cat: false },
    { key: "lolrmm",  label: "LOLRMM",            file: "data/lolrmm.json",            count: 263,  sev: false, cat: false },
    { key: "hijack",  label: "HijackLibs",        file: "data/hijacklibs.json",        count: 623,  sev: false, cat: false },
    { key: "drivers", label: "LOLDrivers",        file: "data/loldrivers.json",        count: 699,  sev: false, cat: false },
    { key: "sources", label: "Intel Sources",     file: "data/intel-sources.json",     count: 52,   sev: false, cat: false }
  ];
  const PAGE = 24;
  const cache = {};
  const params = new URLSearchParams(location.search);
  let active = DATASETS.find(d => d.key === params.get("tab")) || DATASETS[0];
  let page = 1;
  const tabsEl = document.getElementById("kbTabs");
  const searchEl = document.getElementById("kbSearch");
  const sevEl = document.getElementById("kbSev");
  const catEl = document.getElementById("kbCat");
  const statusEl = document.getElementById("kbStatus");
  const gridEl = document.getElementById("kbGrid");
  const pagerEl = document.getElementById("kbPager");
  if (!tabsEl || !gridEl) return;
  if (params.get("q") && searchEl) searchEl.value = params.get("q");

  const esc = (s) => String(s ?? "").replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;").replace(/"/g,"&quot;");
  const slugify = (s) => (String(s ?? "").toLowerCase().trim().replace(/[^a-z0-9]+/g,"-").replace(/-+/g,"-").replace(/^-|-$/g,"").slice(0,88) || "item");

  function populateCats(items) {
    if (!catEl) return;
    if (!active.cat) { catEl.style.display = "none"; catEl.value = ""; return; }
    const cats = [...new Set(items.map(it => it.category).filter(Boolean))].sort();
    catEl.innerHTML = `<option value="">All categories (${cats.length})</option>` + cats.map(c => `<option value="${esc(c)}">${esc(c)}</option>`).join("");
    catEl.style.display = "";
  }

  function drawTabs() {
    tabsEl.innerHTML = DATASETS.map(d => `<button type="button" class="kb-tab${d.key===active.key?" active":""}" data-k="${d.key}">${esc(d.label)} <span>${d.count.toLocaleString()}</span></button>`).join("");
    tabsEl.querySelectorAll(".kb-tab").forEach(b => b.addEventListener("click", () => {
      active = DATASETS.find(d => d.key === b.dataset.k) || DATASETS[0];
      page = 1;
      if (sevEl) { sevEl.style.display = active.sev ? "" : "none"; sevEl.value = ""; }
      if (catEl) { catEl.style.display = active.cat ? "" : "none"; catEl.value = ""; }
      drawTabs(); load();
    }));
    if (sevEl) sevEl.style.display = active.sev ? "" : "none";
    if (catEl) catEl.style.display = active.cat ? "" : "none";
  }

  function card(k, it) {
    if (k === "rules") {
      const rHref = `rules/${slugify(it.id)}.html`;
      return `<article class="kb-item"><div class="kb-item-top"><span class="kb-id">${esc(it.id)} · ${esc(it.mitre)}</span><span class="sev sev-${esc(it.severity)}">${esc(it.severity)}</span></div><h3><a href="${rHref}" style="color:inherit;text-decoration:none;">${esc(it.title)}</a></h3><p>${esc(it.desc)}</p><p style="margin-top:8px;font-size:0.81rem;"><strong>Tactic:</strong> ${esc(it.tactic)} · <code>${esc(it.indicator)}</code></p><p style="margin-top:5px;font-size:0.81rem;color:#055b66;"><strong>Response:</strong> ${esc(it.remediation)}</p><p style="margin-top:9px;"><a href="${rHref}" style="font-size:0.8rem;font-weight:700;">Full rule page &amp; playbook →</a></p></article>`;
    }
    if (k === "eids") {
      const eHref = `event-ids/${slugify(it.key)}.html`;
      const meta = [
        it.mitre ? `<strong>MITRE:</strong> <code>${esc(it.mitre)}</code>` : "",
        it.rulesCount ? `<strong>External rules:</strong> ${Number(it.rulesCount).toLocaleString()}` : "",
        (it.wlmmRules || []).length ? `<strong>WLMM:</strong> ${it.wlmmRules.slice(0,4).map(r => `<a href="rules/${slugify(r)}.html" style="text-decoration:none;"><code>${esc(r)}</code></a>`).join(" ")}` : ""
      ].filter(Boolean).join(" · ");
      const guid = it.guid ? ` · <code>{${esc(it.guid)}}</code>` : "";
      const flds = it.fields ? `<p style="margin-top:6px;font-size:0.78rem;word-break:break-word;"><strong>Fields:</strong> <code>${esc(it.fields)}</code></p>` : "";
      const rec = it.auditRec ? `<p style="margin-top:5px;font-size:0.78rem;"><strong>Baseline:</strong> ${esc(it.auditRec)}</p>` : "";
      return `<article class="kb-item"><div class="kb-item-top"><span class="kb-id">EVENT ID ${esc(it.id)} · ${esc(it.category)}</span><span class="sev sev-${esc(it.severity)}">${esc(it.severity)}</span></div><h3><a href="${eHref}" style="color:inherit;text-decoration:none;">${esc(it.title)}</a></h3><p style="font-size:0.79rem;color:#475569;margin-bottom:6px;"><strong>Channel:</strong> <code>${esc(it.channel)}</code><br><strong>Subcategory:</strong> ${esc(it.subcategory)}${guid}</p><p>${esc(it.desc)}</p>${flds}${meta ? `<p style="margin-top:6px;font-size:0.79rem;">${meta}</p>` : ""}${rec}${it.guidance ? `<p style="margin-top:5px;font-size:0.79rem;color:#055b66;"><strong>Guidance:</strong> ${esc(it.guidance)}</p>` : ""}<p style="margin-top:9px;"><a href="${eHref}" style="font-size:0.8rem;font-weight:700;">Full Event ID reference &amp; XML →</a></p></article>`;
    }
    if (k === "mitre") return `<article class="kb-item"><div class="kb-item-top"><span class="kb-id">${esc(it.id)}</span>${it.url && /^https:\/\//.test(it.url) ? `<a href="${esc(it.url)}" target="_blank" rel="noopener noreferrer" style="font-size:0.78rem;font-weight:700;">ATT&amp;CK ↗</a>` : ""}</div><h3>${esc(it.name)}</h3><p>${esc(it.desc)}</p>${it.tactic ? `<p style="margin-top:7px;font-size:0.79rem;"><strong>Tactics:</strong> ${esc(it.tactic)}</p>`:""}</article>`;
    if (k === "kev") return `<article class="kb-item"><div class="kb-item-top"><span class="kb-id">${esc(it.cve)}</span><span class="sev ${/known/i.test(it.ransomware||"")?"sev-Critical":"sev-High"}">${/known/i.test(it.ransomware||"")?"Ransomware":"KEV"}</span></div><h3>${esc(it.vendor)} ${esc(it.product)}</h3><p>${esc(it.name)}</p><p style="margin-top:7px;font-size:0.79rem;"><strong>Added:</strong> ${esc(it.added)} · <strong>Due:</strong> ${esc(it.due)}</p></article>`;
    if (k === "lolbas") {
      const lHref = `lolbas/${slugify(it.name)}.html`;
      return `<article class="kb-item"><div class="kb-item-top"><span class="kb-id">${esc(it.mitre||"LOLBAS")}</span><span class="sev sev-Medium">${esc(it.category)}</span></div><h3><a href="${lHref}" style="color:inherit;text-decoration:none;">${esc(it.name)}</a></h3><p>${esc(it.desc)}</p>${it.cmd?`<p style="margin-top:7px;font-size:0.78rem;"><code>${esc(it.cmd)}</code></p>`:""}<p style="margin-top:9px;"><a href="${lHref}" style="font-size:0.8rem;font-weight:700;">Full LOLBAS detection guide →</a></p></article>`;
    }
    if (k === "lolrmm") return `<article class="kb-item"><div class="kb-item-top"><span class="kb-id">RMM TOOL</span><span class="sev sev-Medium">${esc(it.category)}</span></div><h3>${esc(it.name)}</h3><p>${esc(it.desc)}</p>${(it.procs||[]).length?`<p style="margin-top:7px;font-size:0.78rem;">${it.procs.slice(0,4).map(p=>`<code>${esc(p)}</code>`).join(" ")}</p>`:""}</article>`;
    if (k === "hijack") return `<article class="kb-item"><div class="kb-item-top"><span class="kb-id">DLL HIJACK</span><span class="sev sev-High">${esc(it.vendor||"Windows")}</span></div><h3>${esc(it.dll)}</h3><p><strong>EXEs:</strong> ${esc(it.exes)}</p><p style="margin-top:6px;font-size:0.78rem;"><code>${esc(it.locs)}</code></p></article>`;
    if (k === "drivers") return `<article class="kb-item"><div class="kb-item-top"><span class="kb-id">${esc(it.mitre||"T1068")}</span><span class="sev ${/malicious/i.test(it.category)?"sev-Critical":"sev-High"}">${esc(it.category)}</span></div><h3>${esc(it.name)}</h3>${it.sha256?`<p style="font-size:0.75rem;word-break:break-all;"><code>${esc(it.sha256)}</code></p>`:""}</article>`;
    return `<article class="kb-item"><div class="kb-item-top"><span class="kb-id">${esc(it.category)}</span><span class="sev sev-Low">${esc(it.size)}</span></div><h3>${esc(it.name)}</h3><p>${esc(it.role)}</p></article>`;
  }

  function draw() {
    const q = (searchEl?.value || "").trim().toLowerCase();
    const s = active.sev && sevEl ? sevEl.value : "";
    const c = active.cat && catEl ? catEl.value : "";
    const list = (cache[active.key] || []).filter(it =>
      (!s || it.severity === s) &&
      (!c || it.category === c) &&
      (!q || JSON.stringify(it).toLowerCase().includes(q))
    );
    if (q && active.key === "eids") {
      list.sort((a, b) => {
        const ax = String(a.id) === q ? 0 : (String(a.id).startsWith(q) ? 1 : 2);
        const bx = String(b.id) === q ? 0 : (String(b.id).startsWith(q) ? 1 : 2);
        return ax - bx || (b.rulesCount || 0) - (a.rulesCount || 0) || a.id - b.id;
      });
    }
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
    if (cache[active.key]) { populateCats(cache[active.key]); draw(); return; }
    if (statusEl) statusEl.textContent = `Loading ${active.label}…`;
    try {
      const r = await fetch(active.file);
      if (!r.ok) throw new Error("HTTP " + r.status);
      cache[active.key] = await r.json();
      populateCats(cache[active.key]);
      draw();
    } catch (e) { if (statusEl) statusEl.textContent = `Unable to load ${active.file} (${e.message}).`; }
  }

  let t;
  searchEl?.addEventListener("input", () => { clearTimeout(t); t = setTimeout(() => { page = 1; draw(); }, 150); });
  sevEl?.addEventListener("change", () => { page = 1; draw(); });
  catEl?.addEventListener("change", () => { page = 1; draw(); });
  drawTabs(); load();
})();
