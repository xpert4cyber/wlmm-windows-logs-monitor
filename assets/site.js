/* WLMM EventPrism (wlmm.org) — Mega-Menu, Mobile Drawer, Carousel, Scroll-Progress Go-To-Top */
(function () {
  "use strict";

  // 1. Desktop Mega-Menus (hover + click + Escape)
  const items = Array.from(document.querySelectorAll(".nav-item[data-mega]"));
  let closeTimer;
  function closeAll() {
    items.forEach((it) => {
      it.classList.remove("open");
      const btn = it.querySelector(".nav-trigger");
      if (btn) btn.setAttribute("aria-expanded", "false");
    });
  }
  items.forEach((it) => {
    const btn = it.querySelector(".nav-trigger");
    it.addEventListener("mouseenter", () => {
      clearTimeout(closeTimer);
      closeAll();
      it.classList.add("open");
      if (btn) btn.setAttribute("aria-expanded", "true");
    });
    it.addEventListener("mouseleave", () => {
      closeTimer = setTimeout(closeAll, 160);
    });
    if (btn) {
      btn.addEventListener("click", (e) => {
        e.stopPropagation();
        const isOpen = it.classList.contains("open");
        closeAll();
        if (!isOpen) { it.classList.add("open"); btn.setAttribute("aria-expanded", "true"); }
      });
    }
  });
  document.addEventListener("click", closeAll);
  document.addEventListener("keydown", (e) => { if (e.key === "Escape") closeAll(); });

  // 2. Mobile Drawer
  const menuBtn = document.getElementById("menuToggle");
  const drawer = document.getElementById("mobileDrawer");
  if (menuBtn && drawer) {
    menuBtn.addEventListener("click", () => {
      const open = drawer.classList.toggle("open");
      menuBtn.setAttribute("aria-expanded", String(open));
      menuBtn.textContent = open ? "✕" : "☰";
      document.body.style.overflow = open ? "hidden" : "";
    });
  }

  // 3. Circular Scroll-Progress Go-To-Top Button
  const goTop = document.getElementById("goTopBtn");
  const ring = document.getElementById("goTopRing");
  const pctEl = document.getElementById("goTopPct");
  const CIRC = 2 * Math.PI * 23;
  if (ring) {
    ring.style.strokeDasharray = CIRC.toFixed(2);
    ring.style.strokeDashoffset = CIRC.toFixed(2);
  }
  function onScroll() {
    if (!goTop || !ring) return;
    const top = window.scrollY || document.documentElement.scrollTop;
    const max = Math.max(1, document.documentElement.scrollHeight - window.innerHeight);
    const pct = Math.min(100, Math.max(0, Math.round((top / max) * 100)));
    ring.style.strokeDashoffset = (CIRC * (1 - pct / 100)).toFixed(2);
    if (pctEl) pctEl.textContent = pct + "%";
    goTop.classList.toggle("visible", top > 180);
  }
  window.addEventListener("scroll", onScroll, { passive: true });
  window.addEventListener("resize", onScroll, { passive: true });
  onScroll();
  if (goTop) goTop.addEventListener("click", () => window.scrollTo({ top: 0, behavior: "smooth" }));

  // 4. Guides / Highlights Carousel (shows 3 cards at a time on desktop)
  const carCards = Array.from(document.querySelectorAll(".car-card"));
  const prevBtn = document.getElementById("carPrev");
  const nextBtn = document.getElementById("carNext");
  let offset = 0;
  function renderCar() {
    if (!carCards.length) return;
    const visible = 3;
    carCards.forEach((c, idx) => {
      const show = idx >= offset && idx < offset + visible;
      c.classList.toggle("hidden", !show);
    });
    if (prevBtn) prevBtn.classList.toggle("active", offset > 0);
    if (nextBtn) nextBtn.classList.toggle("active", offset + visible < carCards.length);
  }
  if (prevBtn) prevBtn.addEventListener("click", () => { if (offset > 0) { offset--; renderCar(); } });
  if (nextBtn) nextBtn.addEventListener("click", () => { if (offset + 3 < carCards.length) { offset++; renderCar(); } });
  renderCar();

  // 5. One-Click Copy Buttons on <pre> Code Blocks
  document.querySelectorAll("pre").forEach((pre) => {
    if (pre.querySelector(".copy-btn")) return;
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "copy-btn";
    btn.textContent = "Copy";
    btn.addEventListener("click", async () => {
      const text = (pre.querySelector("code")?.innerText || pre.innerText).trim();
      try {
        await navigator.clipboard.writeText(text);
        btn.textContent = "Copied!";
        setTimeout(() => (btn.textContent = "Copy"), 1500);
      } catch {
        btn.textContent = "Select";
        setTimeout(() => (btn.textContent = "Copy"), 1500);
      }
    });
    pre.appendChild(btn);
  });

  // 6. Active Nav Highlight
  const cur = (location.pathname.split("/").pop() || "index.html").toLowerCase();
  document.querySelectorAll(".nav-link").forEach((a) => {
    const h = (a.getAttribute("href") || "").split("/").pop().toLowerCase();
    if (h === cur) a.classList.add("active");
  });

  // 7. Reliable Anchor Navigation & Target Spotlight (closes mega-menu & clears sticky header)
  function highlightTarget(id) {
    if (!id) return;
    document.querySelectorAll(".is-targeted").forEach((el) => el.classList.remove("is-targeted"));
    const el = document.getElementById(id);
    if (!el) return;
    el.classList.add("is-targeted");
    setTimeout(() => el.classList.remove("is-targeted"), 2600);
  }
  document.querySelectorAll(".mega-link, .feat-jump a, .footer-summary a").forEach((a) => {
    a.addEventListener("click", (e) => {
      closeAll();
      if (drawer && drawer.classList.contains("open")) {
        drawer.classList.remove("open");
        if (menuBtn) { menuBtn.setAttribute("aria-expanded", "false"); menuBtn.textContent = "☰"; }
        document.body.style.overflow = "";
      }
      const href = a.getAttribute("href") || "";
      const hashIdx = href.indexOf("#");
      if (hashIdx === -1) return;
      const pathPart = href.slice(0, hashIdx).replace(/^\/+/, "").toLowerCase();
      const frag = href.slice(hashIdx + 1);
      const curPage = (location.pathname.split("/").pop() || "index.html").toLowerCase();
      if ((!pathPart || pathPart === curPage) && frag && document.getElementById(frag)) {
        e.preventDefault();
        history.pushState(null, "", "#" + frag);
        document.getElementById(frag).scrollIntoView({ behavior: "smooth", block: "start" });
        highlightTarget(frag);
      }
    });
  });
  window.addEventListener("hashchange", () => highlightTarget(location.hash.slice(1)));
  if (location.hash) setTimeout(() => highlightTarget(location.hash.slice(1)), 120);

  // 8. Privacy-Enhanced Click-to-Load YouTube Tutorial Facade (zero cookies until clicked)
  document.querySelectorAll(".video-frame[data-yt-id]").forEach((frame) => {
    const btn = frame.querySelector(".video-facade");
    if (!btn) return;
    btn.addEventListener("click", () => {
      const id = frame.getAttribute("data-yt-id") || "";
      if (!/^[A-Za-z0-9_-]{11}$/.test(id)) return;
      const title = frame.getAttribute("data-yt-title") || "Tutorial Video";
      const iframe = document.createElement("iframe");
      iframe.src = `https://www.youtube-nocookie.com/embed/${id}?autoplay=1&rel=0&modestbranding=1`;
      iframe.title = title;
      iframe.allow = "accelerometer; autoplay; clipboard-write; encrypted-media; gyroscope; picture-in-picture; web-share";
      iframe.referrerPolicy = "strict-origin-when-cross-origin";
      iframe.allowFullscreen = true;
      frame.innerHTML = "";
      frame.appendChild(iframe);
    });
  });
})();