import { requirePlatformAdmin, esc, getStoredUser } from "./api.js";
import { initTheme, themeToggleButton } from "/shared/js/theme.js";

const NAV = [
  { href: "/dashboard/", label: "Overview", key: "overview" },
  { href: "/dashboard/sites.html", label: "Sites", key: "sites" },
  { href: "/dashboard/scans.html", label: "Scans", key: "scans" },
  { href: "/dashboard/billing.html", label: "Billing", key: "billing" },
];

export function renderStatSkeleton(count = 6) {
  return `<div class="stat-grid is-skeleton">${Array.from({ length: count }, () => `
    <div class="stat-card">
      <div class="skeleton skeleton-label"></div>
      <div class="skeleton skeleton-value"></div>
    </div>`).join("")}</div>`;
}

export function renderTableSkeleton(rows = 8, cols = 5) {
  return `<div class="panel is-skeleton">
    <div class="panel-head"><div class="skeleton skeleton-title"></div></div>
    <div class="table-wrap">
      <table class="dash-table"><tbody>
        ${Array.from({ length: rows }, () => `
          <tr>${Array.from({ length: cols }, () => `<td><div class="skeleton skeleton-cell"></div></td>`).join("")}</tr>`).join("")}
      </tbody></table>
    </div>
  </div>`;
}

export function mountShell({ page, title, eyebrow = "Korisec dashboard" }) {
  const root = document.getElementById("dash-root");
  if (!root) return;
  const user = getStoredUser();
  root.innerHTML = `
    <div class="dash-layout">
      <aside class="dash-sidebar">
        <div class="dash-brand">
          <img data-logo src="/assets/vector/default-monochrome-black.svg" alt="Korisec">
          <div class="dash-brand-name">Korisec</div>
        </div>
        <nav class="dash-nav" aria-label="Admin">
          ${NAV.map((item) => `
            <a href="${item.href}" class="${item.key === page ? "active" : ""}">${esc(item.label)}</a>
          `).join("")}
        </nav>
        <div class="dash-sidebar-foot">
          <div class="dash-user-email">${esc(user?.email || "")}</div>
          <button class="btn btn-ghost dash-logout" type="button" id="dash-logout">Sign out</button>
        </div>
      </aside>
      <main class="dash-main">
        <div class="dash-top">
          <div>
            <p class="dash-eyebrow">${esc(eyebrow)}</p>
            <h1>${esc(title)}</h1>
          </div>
          <div class="dash-actions">
            ${themeToggleButton("Switch theme")}
          </div>
        </div>
        <div id="dash-content"></div>
      </main>
    </div>`;

  document.getElementById("dash-logout")?.addEventListener("click", () => {
    localStorage.removeItem("korisec_api_key");
    location.replace("/auth/login");
  });

  initTheme();
}

export async function bootPage(config) {
  const token = localStorage.getItem("korisec_api_key");
  if (!token) {
    location.replace("/auth/login");
    return null;
  }
  mountShell(config);
  return { token };
}

export function contentEl() {
  return document.getElementById("dash-content");
}

export function showContentSkeleton({ stats = 0, tables = 1, cols = 5 } = {}) {
  const el = contentEl();
  if (!el) return;
  el.innerHTML = `${stats ? renderStatSkeleton(stats) : ""}${Array.from({ length: tables }, () => renderTableSkeleton(8, cols)).join("")}`;
}
