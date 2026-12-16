// Live Suricata alert viewer: polls /api/ids/alerts with an eve.json
// cursor; filtering and the top lists are computed in the browser.
(() => {
  const body = document.getElementById("alert-body");
  if (!body) return;

  const MAX = 500, POLL = 5000;
  let alerts = [], cursor = "";
  const disabled = new Set(), blocked = new Set();
  const $ = (id) => document.getElementById(id);
  const q = $("q"), fSev = $("f-sev"), fAction = $("f-action");
  const csrf = document.querySelector('meta[name="csrf"]')?.content || "";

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
  const ep = (ip, port) => (port ? (ip.includes(":") ? `[${ip}]:${port}` : `${ip}:${port}`) : ip);
  const fmtNum = (n) => n.toLocaleString("id-ID");
  const SEV = { 1: ["bad", "tinggi"], 2: ["warn", "sedang"] };

  function filtered() {
    const needle = q.value.trim().toLowerCase();
    return alerts.filter((a) =>
      (!fSev.value || (fSev.value === "3" ? a.severity >= 3 : String(a.severity) === fSev.value)) &&
      (!fAction.value || a.action === fAction.value) &&
      (!needle || [a.signature, a.src, a.dst, String(a.sid), String(a.dpt), a.category, a.app].some((v) => v && v.toLowerCase().includes(needle))));
  }

  function topList(ol, list, key, label) {
    const counts = new Map();
    for (const a of list) {
      const k = key(a);
      if (k) counts.set(k, (counts.get(k) || 0) + 1);
    }
    const top = [...counts].sort((x, y) => y[1] - x[1]).slice(0, 5);
    ol.replaceChildren();
    if (!top.length) { ol.append(el("li", { class: "muted" }, "Belum ada alert")); return; }
    const max = top[0][1];
    for (const [k, n] of top) {
      const li = el("li");
      const btn = el("button", { type: "button", class: "linkish", title: k }, label(k));
      btn.addEventListener("click", () => { q.value = k; render(); });
      const track = el("span", { class: "track" });
      const bar = el("span", { class: "bar" });
      bar.style.width = Math.max(4, (n / max) * 100) + "%";
      track.append(bar);
      li.append(btn, track, el("b", { class: "num" }, String(n)));
      ol.append(li);
    }
  }

  function render() {
    const list = filtered();
    const frag = document.createDocumentFragment();
    for (let i = list.length - 1; i >= 0; i--) {
      const a = list[i];
      const tr = el("tr");
      const [cls, label] = SEV[a.severity] || ["", "rendah"];
      const sev = el("td"); sev.append(el("span", { class: "pill " + cls }, label));
      const sig = el("td", { class: "sig" });
      sig.append(el("div", {}, a.signature), el("small", { class: "muted" }, `SID ${a.sid}${a.category ? " · " + a.category : ""}`));
      const act = el("td");
      act.append(el("span", { class: "pill " + (a.action === "blocked" ? "drop" : "") }, a.action === "blocked" ? "diblokir" : "alert"));
      const ops = el("td", { class: "ops" });
      const off = el("button", { type: "button", class: "ghost blk", "data-sid": a.sid, "data-sig": a.signature, title: "Matikan signature ini (false positive)" }, disabled.has(a.sid) ? "Dimatikan" : "Matikan");
      off.disabled = disabled.has(a.sid);
      const blk = el("button", { type: "button", class: "ghost blk", "data-ip": a.src, title: "Blokir " + a.src + " selama 24 jam" }, blocked.has(a.src) ? "Diblokir" : "Blokir sumber");
      blk.disabled = blocked.has(a.src);
      ops.append(off, blk);
      tr.append(el("td", { class: "mono" }, fmtTime(a.time)), sev, sig,
        el("td", { class: "mono" }, ep(a.src, a.spt)), el("td", { class: "mono" }, ep(a.dst, a.dpt)),
        el("td", {}, a.app && a.app !== "failed" ? `${a.proto}/${a.app}` : a.proto), act, ops);
      frag.append(tr);
    }
    body.replaceChildren(frag);
    if (!list.length) {
      const tr = el("tr");
      tr.append(el("td", { colspan: 8, class: "muted" }, alerts.length ? "Tidak ada alert yang cocok dengan filter." : "Belum ada alert."));
      body.append(tr);
    }
    $("count").textContent = `${list.length} dari ${alerts.length} alert terakhir`;
    topList($("top-sig"), list, (a) => a.signature, (k) => k);
    topList($("top-src"), list, (a) => a.src, (k) => k);
  }

  function stats(s) {
    if (!s) return;
    $("st-pkts").textContent = fmtNum(s.packets);
    $("st-alerts").textContent = fmtNum(s.alerts);
    $("st-drops").textContent = s.kernel_drops ? `${fmtNum(s.kernel_drops)} paket terlewat (kernel drop)` : "tanpa paket terlewat";
    if (s.blocked) $("st-blocked").textContent = `${fmtNum(s.blocked)} paket diblokir`;
  }

  function status(ok, text) {
    $("live").classList.toggle("off", !ok);
    $("live-text").textContent = text;
  }

  async function poll() {
    try {
      const r = await fetch("/api/ids/alerts?after=" + encodeURIComponent(cursor), { credentials: "same-origin" });
      if (r.redirected) { location.href = "/login"; return; }
      if (!r.ok) throw new Error((await r.text()).trim() || r.status);
      const d = await r.json();
      cursor = d.cursor || cursor;
      stats(d.stats);
      if (d.alerts.length) { alerts = alerts.concat(d.alerts).slice(-MAX); render(); }
      status(true, "Live · diperbarui tiap 5 detik");
    } catch (e) {
      status(false, "Gagal membaca eve.json: " + e.message);
    }
  }

  async function post(url, data) {
    const r = await fetch(url, { method: "POST", body: new URLSearchParams({ csrf, ...data }), credentials: "same-origin" });
    const d = await r.json();
    if (!r.ok) throw new Error(d.error || r.status);
  }

  body.addEventListener("click", async (ev) => {
    const off = ev.target.closest("button[data-sid]");
    const blk = ev.target.closest("button[data-ip]");
    try {
      if (off) {
        const sid = Number(off.dataset.sid);
        if (!confirm(`Matikan signature ${sid}?\n${off.dataset.sig}\n\nRule dibangun ulang di latar belakang.`)) return;
        off.disabled = true;
        await post("/api/ids/disable", { sid, note: off.dataset.sig });
        disabled.add(sid);
      } else if (blk) {
        const ip = blk.dataset.ip;
        if (!confirm(`Blokir ${ip} selama 24 jam (dua arah, semua zona)?`)) return;
        blk.disabled = true;
        await post("/api/block", { addr: ip, duration: "24h", comment: "dari alert IDS" });
        blocked.add(ip);
      } else return;
      render();
    } catch (e) {
      if (off) off.disabled = false;
      if (blk) blk.disabled = false;
      alert("Gagal: " + e.message);
    }
  });

  let t;
  [q, fSev, fAction].forEach((c) => c.addEventListener("input", () => { clearTimeout(t); t = setTimeout(render, 120); }));
  render();
  poll();
  setInterval(poll, POLL);
})();
