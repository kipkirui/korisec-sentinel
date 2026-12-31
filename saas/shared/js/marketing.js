/** Shared marketing site behavior (nav, theme, footer). */
import { initTheme, applyTheme } from "/shared/js/theme.js";

export async function initMarketing() {
  initTheme();

  const [{ initCookieConsent }, { mountVersionFooter }] = await Promise.all([
    import("/shared/js/cookie-consent.js"),
    import("/shared/js/version-footer.js"),
  ]);
  initCookieConsent();
  mountVersionFooter(document.getElementById("site-version-foot"));

  document.querySelectorAll("#theme-toggle").forEach((btn) => {
    btn.addEventListener("click", () => {
      const root = document.documentElement;
      const current = root.getAttribute("data-bs-theme") || root.getAttribute("data-theme") || "light";
      const next = current === "dark" ? "light" : "dark";
      applyTheme(root, next);
    });
  });

  const yearEl = document.getElementById("year");
  if (yearEl) yearEl.textContent = String(new Date().getFullYear());

  document.querySelectorAll(".protected-email[data-u][data-d]").forEach((el) => {
    const email = `${el.dataset.u}@${el.dataset.d}`;
    el.href = `mailto:${email}`;
    if (el.dataset.show === "1") el.textContent = email;
  });

  const navToggle = document.getElementById("nav-toggle");
  const siteNav = document.getElementById("site-nav");
  navToggle?.addEventListener("click", () => {
    const open = siteNav?.classList.toggle("open");
    navToggle.setAttribute("aria-expanded", open ? "true" : "false");
  });
}