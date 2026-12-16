// Per-interface throughput charts: inline SVG line charts with a shared
// crosshair tooltip and a table view. Data comes from /api/traffic.
(() => {
  const root = document.getElementById("charts");
  if (!root) return;

  const SVG = "http://www.w3.org/2000/svg";
  const H = 220, M = { top: 14, right: 44, bottom: 26, left: 64 };
  const SERIES = [
    { key: 1, label: "Masuk (RX)", short: "RX", cls: "s1" },
    { key: 2, label: "Keluar (TX)", short: "TX", cls: "s2" },
  ];
  let range = "1h", data = null, timer = null;
  const tableOpen = new Set();

  const el = (tag, attrs = {}, text) => {
    const n = tag.startsWith("svg:") ? document.createElementNS(SVG, tag.slice(4)) : document.createElement(tag);
    for (const [k, v] of Object.entries(attrs)) n.setAttribute(k, v);
    if (text != null) n.textContent = text;
    return n;
  };

  const fmtRate = (bps) => {
    const u = ["b/s", "kb/s", "Mb/s", "Gb/s", "Tb/s"];
    let i = 0;
    while (bps >= 1000 && i < u.length - 1) { bps /= 1000; i++; }
    const s = bps >= 100 || i === 0 ? bps.toFixed(0) : bps.toFixed(1);
    return s.replace(/\.0$/, "") + " " + u[i];
  };
  const pad = (n) => String(n).padStart(2, "0");
  const fmtTime = (t, sec) => {
    const d = new Date(t * 1000);
    return pad(d.getHours()) + ":" + pad(d.getMinutes()) + (sec ? ":" + pad(d.getSeconds()) : "");
  };

  // Round up to 1, 2 or 5 × 10^n so the axis gets clean ticks.
  const niceMax = (v) => {
    if (v <= 0) return 1000;
    const p = Math.pow(10, Math.floor(Math.log10(v)));
    for (const m of [1, 2, 2.5, 5, 10]) if (m * p >= v) return m * p;
    return 10 * p;
  };

  function chart(card, s, step) {
    const wrap = card.querySelector(".plot");
    wrap.replaceChildren();
    const W = Math.max(280, wrap.clientWidth);
    const iw = W - M.left - M.right, ih = H - M.top - M.bottom;
    const now = Date.now() / 1000;
    const span = range === "24h" ? 86400 : 3600;
    const x0 = now - span;
    const pts = s.points.filter((p) => p[0] >= x0);

    const svg = el("svg:svg", { viewBox: `0 0 ${W} ${H}`, width: W, height: H, role: "img",
      "aria-label": `Grafik trafik ${s.name} (${s.dev})` });
    wrap.append(svg);

    if (pts.length < 2) {
      const t = el("svg:text", { x: W / 2, y: H / 2, "text-anchor": "middle", class: "empty" },
        "Belum ada data. Sampel pertama muncul dalam ±10 detik.");
      svg.append(t);
      return;
    }

    const ymax = niceMax(Math.max(...pts.map((p) => Math.max(p[1], p[2]))) * 1.08);
    const X = (t) => M.left + ((t - x0) / span) * iw;
    const Y = (v) => M.top + ih - (v / ymax) * ih;

    // Grid + y axis (recessive).
    const g = el("svg:g", { class: "axis" });
    for (let i = 0; i <= 4; i++) {
      const v = (ymax / 4) * i, y = Y(v);
      g.append(el("svg:line", { x1: M.left, x2: M.left + iw, y1: y, y2: y, class: i === 0 ? "base" : "grid" }));
      g.append(el("svg:text", { x: M.left - 8, y: y + 4, "text-anchor": "end" }, fmtRate(v)));
    }
    // Roughly one time label per 90px so narrow screens don't overlap.
    const xticks = Math.max(2, Math.min(6, Math.floor(iw / 90)));
    for (let i = 0; i <= xticks; i++) {
      const t = x0 + (span / xticks) * i;
      g.append(el("svg:text", { x: X(t), y: H - 6, "text-anchor": i === 0 ? "start" : i === xticks ? "end" : "middle" }, fmtTime(t)));
    }
    svg.append(g);

    // Lines; a gap longer than 3 steps (service down) breaks the line.
    for (const ser of SERIES) {
      let d = "", prev = null;
      for (const p of pts) {
        d += (prev && p[0] - prev[0] <= step * 3 ? "L" : "M") + X(p[0]).toFixed(1) + "," + Y(p[ser.key]).toFixed(1);
        prev = p;
      }
      svg.append(el("svg:path", { d, class: "line " + ser.cls }));
    }

    // Direct labels at the line ends, nudged apart when they would collide.
    const last = pts[pts.length - 1];
    let ly = SERIES.map((ser) => Y(last[ser.key]));
    if (Math.abs(ly[0] - ly[1]) < 13) {
      const mid = (ly[0] + ly[1]) / 2, up = ly[0] <= ly[1] ? 0 : 1;
      ly[up] = mid - 7; ly[1 - up] = mid + 7;
    }
    SERIES.forEach((ser, i) => {
      svg.append(el("svg:circle", { cx: X(last[0]), cy: Y(last[ser.key]), r: 4, class: "end " + ser.cls }));
      svg.append(el("svg:text", { x: X(last[0]) + 8, y: ly[i] + 4, class: "endlabel" }, ser.short));
    });

    // Hover layer: crosshair, focus dots and tooltip.
    const cross = el("svg:line", { y1: M.top, y2: M.top + ih, class: "cross", visibility: "hidden" });
    const dots = SERIES.map((ser) => el("svg:circle", { r: 5, class: "focus " + ser.cls, visibility: "hidden" }));
    svg.append(cross, ...dots);
    const hit = el("svg:rect", { x: M.left, y: M.top, width: iw, height: ih, class: "hit" });
    svg.append(hit);
    const tip = card.querySelector(".tip");

    const show = (ev) => {
      const r = svg.getBoundingClientRect();
      const t = x0 + ((ev.clientX - r.left) * (W / r.width) - M.left) / iw * span;
      let lo = 0, hi = pts.length - 1;
      while (hi - lo > 1) { const m = (lo + hi) >> 1; if (pts[m][0] < t) lo = m; else hi = m; }
      const p = Math.abs(pts[lo][0] - t) < Math.abs(pts[hi][0] - t) ? pts[lo] : pts[hi];
      const x = X(p[0]);
      cross.setAttribute("x1", x); cross.setAttribute("x2", x); cross.setAttribute("visibility", "visible");
      SERIES.forEach((ser, i) => {
        dots[i].setAttribute("cx", x); dots[i].setAttribute("cy", Y(p[ser.key])); dots[i].setAttribute("visibility", "visible");
      });
      tip.replaceChildren(el("div", { class: "tip-time" }, fmtTime(p[0], range === "1h")));
      for (const ser of SERIES) {
        const row = el("div", { class: "tip-row" });
        row.append(el("span", { class: "sw " + ser.cls }), el("span", {}, ser.label), el("b", {}, fmtRate(p[ser.key])));
        tip.append(row);
      }
      tip.hidden = false;
      const px = x * (r.width / W);
      const left = px + 14 + tip.offsetWidth > r.width ? px - 14 - tip.offsetWidth : px + 14;
      tip.style.left = left + "px";
      tip.style.top = M.top + "px";
    };
    const hide = () => {
      cross.setAttribute("visibility", "hidden");
      dots.forEach((d) => d.setAttribute("visibility", "hidden"));
      tip.hidden = true;
    };
    hit.addEventListener("pointermove", show);
    hit.addEventListener("pointerdown", show);
    hit.addEventListener("pointerleave", hide);
  }

  function table(card, s) {
    const box = card.querySelector(".tbl");
    box.hidden = !tableOpen.has(s.dev);
    if (box.hidden) return;
    const t = el("table");
    const hr = el("tr");
    ["Waktu", "Masuk (RX)", "Keluar (TX)"].forEach((h, i) => hr.append(el("th", i ? { class: "num" } : {}, h)));
    t.append(el("thead")).append(hr);
    const tb = el("tbody");
    for (const p of s.points.slice(-60).reverse()) {
      const tr = el("tr");
      tr.append(el("td", {}, fmtTime(p[0], range === "1h")), el("td", { class: "num" }, fmtRate(p[1])), el("td", { class: "num" }, fmtRate(p[2])));
      tb.append(tr);
    }
    t.append(tb);
    box.replaceChildren(el("div", { class: "table-wrap" }));
    box.firstChild.append(t);
  }

  function card(s) {
    const c = el("section", { class: "card chart", "data-dev": s.dev });
    const head = el("div", { class: "chart-head" });
    const title = el("div");
    title.append(el("h2", {}, s.name), el("span", { class: "muted" }, ` ${s.dev} · zona ${s.zone}`));
    const now = el("div", { class: "now" });
    const legend = el("div", { class: "legend" });
    for (const ser of SERIES) {
      const item = el("span", { class: "legend-item" });
      item.append(el("span", { class: "sw " + ser.cls }), el("span", {}, ser.label));
      legend.append(item);
    }
    const tbtn = el("button", { type: "button", class: "ghost" }, "Tabel");
    tbtn.addEventListener("click", () => {
      tableOpen.has(s.dev) ? tableOpen.delete(s.dev) : tableOpen.add(s.dev);
      draw();
    });
    head.append(title, now, legend, tbtn);
    const plot = el("div", { class: "plot-wrap" });
    plot.append(el("div", { class: "plot" }), el("div", { class: "tip", hidden: "" }));
    c.append(head, plot, el("div", { class: "tbl", hidden: "" }));
    return c;
  }

  function draw() {
    if (!data) return;
    if (!data.series || !data.series.length) {
      root.replaceChildren(el("p", { class: "muted" }, "Tidak ada interface di konfigurasi."));
      return;
    }
    for (const s of data.series) {
      let c = root.querySelector(`[data-dev="${CSS.escape(s.dev)}"]`);
      if (!c) {
        if (root.querySelector("p")) root.replaceChildren();
        c = card(s);
        root.append(c);
      }
      const last = s.points[s.points.length - 1];
      const now = c.querySelector(".now");
      now.replaceChildren();
      if (last) {
        for (const ser of SERIES) {
          const v = el("span", { class: "now-v" });
          v.append(el("small", { class: "muted" }, ser.short + " "), el("b", {}, fmtRate(last[ser.key])));
          now.append(v);
        }
      }
      chart(c, s, data.step);
      table(c, s);
    }
  }

  async function load() {
    try {
      const r = await fetch("/api/traffic?range=" + range, { credentials: "same-origin" });
      if (r.redirected || !r.ok) throw new Error(r.status);
      data = await r.json();
      draw();
    } catch (e) {
      root.replaceChildren(el("p", { class: "flash err" }, "Gagal memuat data trafik (" + e.message + ")."));
    }
  }

  function schedule() {
    clearInterval(timer);
    timer = setInterval(load, range === "24h" ? 60000 : 5000);
  }

  document.querySelectorAll(".seg [data-range]").forEach((b) =>
    b.addEventListener("click", () => {
      range = b.dataset.range;
      document.querySelectorAll(".seg [data-range]").forEach((o) => o.setAttribute("aria-pressed", o === b));
      load();
      schedule();
    }));
  let rt;
  window.addEventListener("resize", () => { clearTimeout(rt); rt = setTimeout(draw, 150); });
  load();
  schedule();
})();
