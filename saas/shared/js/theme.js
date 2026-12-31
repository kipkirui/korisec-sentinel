const STORAGE_THEME = "korisec-theme";

export function initTheme() {
  const root = document.documentElement;
  const saved = localStorage.getItem(STORAGE_THEME);
  const theme =
    saved === "light" || saved === "dark"
      ? saved
      : window.matchMedia("(prefers-color-scheme: dark)").matches
      ? "dark"
      : "light";
  applyTheme(root, theme);
}

export function applyTheme(root, theme) {
  root.setAttribute("data-bs-theme", theme);
  root.setAttribute("data-theme", theme);
  localStorage.setItem(STORAGE_THEME, theme);
  const logos = document.querySelectorAll("[data-logo]");
  const lightLogo = "/assets/vector/default-monochrome-black.svg";
  const darkLogo = "/assets/vector/default-monochrome-white.svg";
  logos.forEach((img) => {
    img.src = theme === "dark" ? darkLogo : lightLogo;
  });
  const meta = document.querySelector('meta[name="theme-color"]');
  if (meta) {
    meta.setAttribute("content", theme === "dark" ? "#0a0a0a" : "#fafafa");
  }
  document.querySelectorAll("#theme-toggle").forEach((btn) => {
    btn.setAttribute(
      "aria-label",
      theme === "dark" ? "Switch to light mode" : "Switch to dark mode"
    );
  });
}

export function themeToggleButton(label) {
  const btn = document.createElement("button");
  btn.type = "button";
  btn.className = "btn btn-outline-secondary btn-sm ks-theme-toggle";
  btn.setAttribute("aria-label", label || "Switch theme");
  btn.innerHTML = `
    <svg class="icon-sun" width="18" height="18" viewBox="0 0 24 24" fill="none" aria-hidden="true"><circle cx="12" cy="12" r="4" stroke="currentColor" stroke-width="1.75"/><path d="M12 2.5v2.2M12 19.3v2.2M2.5 12h2.2M19.3 12h2.2" stroke="currentColor" stroke-width="1.75" stroke-linecap="round"/></svg>
    <svg class="icon-moon" width="18" height="18" viewBox="0 0 24 24" fill="none" aria-hidden="true"><path d="M20.5 13.4A8.2 8.2 0 0 1 10.6 3.5 7.4 7.4 0 1 0 20.5 13.4Z" stroke="currentColor" stroke-width="1.75"/></svg>
  `;
  const root = document.documentElement;
  btn.addEventListener("click", () => {
    const next = root.getAttribute("data-bs-theme") === "dark" ? "light" : "dark";
    applyTheme(root, next);
    btn.setAttribute("aria-label", next === "dark" ? "Switch to light mode" : "Switch to dark mode");
  });
  return btn;
}

export function esc(text) {
  return String(text ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

export function fmtDate(value) {
  if (!value) return "—";
  const d = new Date(value);
  return Number.isNaN(d.getTime()) ? String(value) : d.toLocaleString();
}
