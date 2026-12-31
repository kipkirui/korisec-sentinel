/** Shared primary navigation (landing + marketing pages). */

const LINKS = [
  { key: "product", label: "Product", href: ({ home }) => (home ? "#product" : "/#product") },
  { key: "how", label: "How it works", href: ({ home }) => (home ? "#how-it-works" : "/#how-it-works") },
  { key: "pricing", label: "Pricing", href: ({ home }) => (home ? "#pricing" : "/#pricing") },
  { key: "faq", label: "FAQ", href: ({ home }) => (home ? "#faq" : "/#faq") },
  { key: "docs", label: "Docs", href: () => "/docs/" },
  { key: "deploy", label: "Self-host", href: () => "/deploy/" },
];

/**
 * @param {HTMLElement} nav
 * @param {{ active?: string, home?: boolean }} opts
 */
export function mountMarketingNav(nav, opts = {}) {
  if (!nav) return;
  const active = nav.dataset.navActive || opts.active || "";
  const home = nav.dataset.navHome === "true" || opts.home === true;
  const ctx = { home };

  nav.innerHTML = LINKS.map((link) => {
    const href = link.href(ctx);
    const isActive = active === link.key;
    return `<a href="${href}"${isActive ? ' class="active" aria-current="page"' : ""}>${link.label}</a>`;
  }).join("");
}