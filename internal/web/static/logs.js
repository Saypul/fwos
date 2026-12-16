// Live firewall log viewer: polls /api/logs with a journald cursor and
// filters/aggregates entirely in the browser.
(() => {
  const body = document.getElementById("log-body");
  if (!body) return;

  const MAX = 500, POLL = 3000;
  let entries = [], cursor = "", paused = false;
  const $ = (id) => document.getElementById(id);
  const q = $("q"), fAction = $("f-action"), fChain = $("f-chain");

  const el = (tag, attrs = {}, text) => {
    const n = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs)) n.setAttribute(k, v);
    if (text != null) n.textContent = text;
    return n;
  };
  const pad = (n) => String(n).padStart(2, "0");
  const fmtTime = (ms) => {
    const d = new Date(ms);
    return `${pad(d.getDate())}/${pad(d.getMonth() + 1)} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
  };
  const ep = (ip, port) => (port ? (ip.includes(":") ? `[${ip}]:${port}` : `${ip}:${port}`) : ip || "-");

  function filtered() {
    const needle = q.value.trim().toLowerCase();
    return entries.filter((e) =>
      (!fAction.value || e.action === fAction.value) &&
      (!fChain.value || e.chain === fChain.value) &&
      (!needle || [e.src, e.dst, e.spt, e.dpt, e.in, e.out, e.rule, e.proto].some((v) => v && v.toLowerCase().includes(needle))));
  }

  function topList(ol, list, key, label) {
    const counts = new Map();
    for (const e of list) {
      const k = key(e);
      if (k) counts.set(k, (counts.get(k) || 0) + 1);
    }
    const top = [...counts].sort((a, b) => b[1] - a[1]).slice(0, 5);
    ol.replaceChildren();
    if (!top.length) { ol.append(el("li", { class: "muted" }, "Belum ada data")); return; }
    const max = top[0][1];
    for (const [k, n] of top) {
      const li = el("li");
      const btn = el("button", { type: "button", class: "linkish", title: "Filter " + k }, label(k));
      btn.addEventListener("click", () => { q.value = k; render(); });
      const bar = el("span", { class: "bar" });
      bar.style.width = Math.max(4, (n / max) * 100) + "%";
      const track = el("span", { class: "track" });
      track.append(bar);
      li.append(btn, track, el("b", { class: "num" }, String(n)));
      ol.append(li);
    }
  }

  function render() {
    const list = filtered();
    const frag = document.createDocumentFragment();
    for (let i = list.length - 1; i >= 0; i--) {
      const e = list[i];
      const tr = el("tr");
      tr.append(
        el("td", { class: "mono" }, fmtTime(e.time)),
        el("td", {}, e.chain),
        el("td", {}, e.rule === "default" ? "default" : e.rule),
      );
      const act = el("td");
      act.append(el("span", { class: "pill " + e.action }, e.action));
      tr.append(act,
        el("td", { class: "mono" }, `${e.in || "-"} → ${e.out || (e.chain === "blocklist" ? "–" : "fw")}`),
        el("td", { class: "mono" }, ep(e.src, e.spt)),
        el("td", { class: "mono" }, ep(e.dst, e.dpt)),
        el("td", {}, e.proto || "-"),
        el("td", { class: "num" }, e.len || ""));
      const op = el("td");
      if (e.src && !e.rule.startsWith("bl-")) {
        const b = el("button", { type: "button", class: "ghost blk", "data-ip": e.src, title: "Blokir " + e.src + " selama 24 jam" }, "Blokir");
        if (blocked.has(e.src)) { b.disabled = true; b.textContent = "Diblokir"; }
        op.append(b);
      }
      tr.append(op);
      frag.append(tr);
    }
    body.replaceChildren(frag);
    if (!list.length) {
      const tr = el("tr");
      tr.append(el("td", { colspan: 10, class: "muted" }, entries.length ? "Tidak ada entri yang cocok dengan filter." : "Belum ada paket yang tercatat."));
      body.append(tr);
    }
    $("count").textContent = `${list.length} dari ${entries.length} entri terakhir`;
    topList($("top-src"), list, (e) => e.src, (k) => k);
    topList($("top-dpt"), list, (e) => (e.dpt ? `${e.proto}/${e.dpt}` : ""), (k) => k);
    topList($("top-rule"), list, (e) => e.rule, (k) => k);
  }

  function status(ok, text) {
    $("live").classList.toggle("off", !ok);
    $("live-text").textContent = text;
  }

  async function poll() {
    if (paused) return;
    try {
      const r = await fetch("/api/logs?after=" + encodeURIComponent(cursor), { credentials: "same-origin" });
      if (r.redirected) { location.href = "/login"; return; }
      if (!r.ok) throw new Error((await r.text()).trim() || r.status);
      const d = await r.json();
      cursor = d.cursor || cursor;
      if (d.entries.length) {
        entries = entries.concat(d.entries).slice(-MAX);
        render();
      }
      status(true, "Live · diperbarui tiap 3 detik");
    } catch (e) {
      status(false, "Gagal membaca log: " + e.message);
    }
  }

  const blocked = new Set();
  const csrf = document.querySelector('meta[name="csrf"]')?.content || "";
  body.addEventListener("click", async (ev) => {
    const b = ev.target.closest("button[data-ip]");
    if (!b) return;
    const ip = b.dataset.ip;
    if (!confirm(`Blokir ${ip} selama 24 jam (dua arah, semua zona)?`)) return;
    b.disabled = true;
    const form = new URLSearchParams({ csrf, addr: ip, duration: "24h", comment: "dari halaman log" });
    try {
      const r = await fetch("/api/block", { method: "POST", body: form, credentials: "same-origin" });
      const d = await r.json();
      if (!r.ok) throw new Error(d.error || r.status);
      blocked.add(ip);
      render();
    } catch (e) {
      b.disabled = false;
      alert("Gagal memblokir " + ip + ": " + e.message);
    }
  });

  let t;
  [q, fAction, fChain].forEach((c) => c.addEventListener("input", () => { clearTimeout(t); t = setTimeout(render, 120); }));
  $("pause").addEventListener("click", (ev) => {
    paused = !paused;
    ev.target.textContent = paused ? "Lanjutkan" : "Jeda";
    status(!paused, paused ? "Dijeda" : "Live · diperbarui tiap 3 detik");
    if (!paused) poll();
  });
  $("clear").addEventListener("click", () => { entries = []; render(); });

  render();
  poll();
  setInterval(poll, POLL);
})();
