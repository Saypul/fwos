// Applies the saved light/dark choice before the page paints.
try {
  const t = localStorage.getItem("fwos-theme");
  if (t === "light" || t === "dark") document.documentElement.dataset.theme = t;
} catch (e) {}
