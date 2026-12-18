// Confirmation prompts for destructive forms and the rollback countdown.
document.addEventListener("submit", (e) => {
  const msg = e.target.dataset.confirm;
  if (msg && !confirm(msg)) e.preventDefault();
});

document.querySelectorAll("[data-countdown]").forEach((el) => {
  let left = parseInt(el.dataset.countdown, 10);
  const t = setInterval(() => {
    left = Math.max(0, left - 1);
    el.textContent = left;
    if (left === 0) { clearInterval(t); setTimeout(() => location.reload(), 2000); }
  }, 1000);
});

// Copy / download buttons for generated configs.
document.addEventListener("click", (e) => {
  if (e.target.closest("[data-print]")) window.print();
  const copy = e.target.closest("[data-copy]");
  if (copy) {
    const text = document.getElementById(copy.dataset.copy).textContent;
    navigator.clipboard.writeText(text).then(() => {
      copy.textContent = "Tersalin";
      setTimeout(() => (copy.textContent = "Salin"), 1500);
    });
  }
  const dl = e.target.closest("[data-download]");
  if (dl) {
    const text = document.getElementById(dl.dataset.download).textContent;
    const a = document.createElement("a");
    a.href = URL.createObjectURL(new Blob([text], { type: "text/plain" }));
    a.download = dl.dataset.filename;
    a.click();
    URL.revokeObjectURL(a.href);
  }
});

// WireGuard "add peer": show the public key field only for own keys.
const wgMode = document.getElementById("wg-mode");
if (wgMode) {
  const own = document.getElementById("wg-own");
  const sync = () => { own.hidden = wgMode.value !== "own"; own.querySelector("input").required = !own.hidden; };
  wgMode.addEventListener("change", sync);
  sync();
}

// Light/dark switch; without a saved choice the system setting applies.
document.querySelectorAll("[data-theme-toggle]").forEach((btn) => {
  btn.addEventListener("click", () => {
    const root = document.documentElement;
    const dark = root.dataset.theme ? root.dataset.theme === "dark" : matchMedia("(prefers-color-scheme: dark)").matches;
    root.dataset.theme = dark ? "light" : "dark";
    try { localStorage.setItem("fwos-theme", root.dataset.theme); } catch (e) {}
  });
});

// Phone layout: the menu button opens the sidebar.
const menuBtn = document.querySelector("[data-menu]");
if (menuBtn) {
  menuBtn.addEventListener("click", () => {
    const open = document.body.classList.toggle("menu-open");
    menuBtn.setAttribute("aria-expanded", open);
  });
}

// Sidebar: groups fold and stay folded (the current page's group is
// always open); "Cari menu" filters the links.
(() => {
  const nav = document.querySelector(".side nav");
  if (!nav) return;
  const groups = [...nav.querySelectorAll(".nav-grp")];
  let closed = [];
  try { closed = JSON.parse(localStorage.getItem("fwos-nav-closed") || "[]"); } catch {}
  groups.forEach((g) => {
    if (closed.includes(g.dataset.grp) && !g.querySelector("a.on")) g.open = false;
    g.addEventListener("toggle", () => {
      if (nav.classList.contains("finding")) return;
      const now = groups.filter((x) => !x.open).map((x) => x.dataset.grp);
      try { localStorage.setItem("fwos-nav-closed", JSON.stringify(now)); } catch {}
    });
  });
  const find = document.getElementById("nav-find");
  const none = document.createElement("p");
  none.className = "nav-none";
  none.textContent = "Tidak ada menu yang cocok.";
  none.hidden = true;
  nav.append(none);
  let saved = null;
  find.addEventListener("input", () => {
    const q = find.value.trim().toLowerCase();
    if (q && !saved) saved = groups.map((g) => g.open);
    nav.classList.toggle("finding", !!q);
    let any = false;
    groups.forEach((g, i) => {
      let hit = false;
      g.querySelectorAll("a").forEach((a) => {
        const m = !q || a.textContent.toLowerCase().includes(q) || g.dataset.grp.includes(q);
        a.classList.toggle("miss", !m);
        hit ||= m;
      });
      g.classList.toggle("hit", hit);
      any ||= hit;
      if (q) g.open = true;
      else if (saved) g.open = saved[i];
    });
    if (!q) saved = null;
    none.hidden = any;
  });
  find.addEventListener("keydown", (e) => {
    if (e.key === "Enter") {
      const a = nav.querySelector(".nav-grp.hit a:not(.miss)");
      if (a) location.href = a.href;
    } else if (e.key === "Escape") {
      find.value = "";
      find.dispatchEvent(new Event("input"));
    }
  });
  document.addEventListener("keydown", (e) => {
    if (e.key === "/" && !/^(INPUT|TEXTAREA|SELECT)$/.test(document.activeElement.tagName)) {
      e.preventDefault();
      document.body.classList.add("menu-open");
      find.focus();
    }
  });
})();

// Phones show table rows as stacked "label value" lines: each cell gets
// its column's header text. Tables of one or two columns stay as they are.
document.querySelectorAll(".table-wrap table").forEach((t) => {
  const heads = [...t.querySelectorAll("thead th")].map((th) => th.textContent.trim());
  if (heads.length < 3 || t.classList.contains("logs")) return;
  t.classList.add("stack");
  t.querySelectorAll("tbody tr").forEach((tr) => {
    let col = 0;
    [...tr.children].forEach((td) => {
      if (heads[col] && td.colSpan === 1) td.dataset.label = heads[col];
      col += td.colSpan || 1;
    });
  });
});
