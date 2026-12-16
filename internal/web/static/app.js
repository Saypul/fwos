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
