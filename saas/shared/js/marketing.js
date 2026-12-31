/** Shared marketing site behavior (nav, theme, footer). */
import { initTheme, applyTheme } from "/shared/js/theme.js";

export async function initMarketing() {
  initTheme();

  const [{ initCookieConsent }, { mountVersionFooter }] = await Promise.all([
    import("/shared/js/cookie-consent.js"),
    import("/shared/js/version-footer.js"),
  ]);
  initCookieConsent();

  const { mountMarketingFooter } = await import("/shared/js/marketing-footer.js");
  const { mountMarketingNav } = await import("/shared/js/marketing-nav.js");
  document.querySelectorAll("[data-marketing-nav]").forEach((el) => {
    mountMarketingNav(el);
  });
  document.querySelectorAll("[data-marketing-footer]").forEach((el) => {
    mountMarketingFooter(el);
  });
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
    if (el.dataset.show === "1") {
      el.textContent = el.dataset.label || email;
    }
  });

  const navToggle = document.getElementById("nav-toggle");
  const siteNav = document.getElementById("site-nav");
  navToggle?.addEventListener("click", () => {
    const open = siteNav?.classList.toggle("open");
    navToggle.setAttribute("aria-expanded", open ? "true" : "false");
  });
  siteNav?.querySelectorAll("a").forEach((link) => {
    link.addEventListener("click", () => {
      siteNav.classList.remove("open");
      navToggle?.setAttribute("aria-expanded", "false");
    });
  });

  document.querySelectorAll("[data-faq-accordion]").forEach((root) => {
    const items = [...root.querySelectorAll("details.faq-disclosure")];
    items.forEach((item) => {
      item.addEventListener("toggle", () => {
        if (!item.open) return;
        items.forEach((other) => {
          if (other !== item) other.open = false;
        });
      });
    });
  });
}