// Shared KoriSec dashboard module.
// Postiz-inspired shell: dark sidebar, top bar, connected AI models + repos.
// Wraps the control-plane HTTP API (§20) with bearer-token auth (§20 auth).

import { apiDetail } from "/shared/js/api-key.js";
import { initTheme, themeToggleButton, esc, fmtDate } from "/shared/js/theme.js";
export { esc, fmtDate };

export const API_BASE = (window.KORISEC_API_BASE || "http://127.0.0.1:18080").replace(/\/$/, "");

const TOKEN_KEY = "korisec_token";

export function getToken() {
  return localStorage.getItem(TOKEN_KEY);
}

export function setToken(key) {
  if (key) localStorage.setItem(TOKEN_KEY, key);
  else localStorage.removeItem(TOKEN_KEY);
}

export function clearToken() {
  localStorage.removeItem(TOKEN_KEY);
}

async function parseBody(res) {
  const text = await res.text();
  if (!text) return null;
  try {
    return JSON.parse(text);
  } catch {
    return { detail: text };
  }
}

export async function api(path, { method = "GET", body, auth = true } = {}) {
  const headers = {};
  if (body !== undefined) headers["Content-Type"] = "application/json";
  if (auth) {
    const token = getToken();
    if (token) headers.Authorization = `Bearer ${token}`;
  }

  const res = await fetch(`${API_BASE}${path}`, {
    method,
    headers,
    body: body === undefined ? undefined : JSON.stringify(body),
  });

  const data = await parseBody(res);
  if (!res.ok) {
    const err = new Error(apiDetail(data, `Request failed (${res.status})`));
    err.status = res.status;
    err.body = data;
    throw err;
  }
  return data;
}

export function severityClass(sev) {
  const map = {
    critical: "text-bg-danger",
    high: "text-bg-warning",
    medium: "text-bg-primary",
    low: "text-bg-secondary",
  };
  return map[String(sev || "low").toLowerCase()] || "text-bg-secondary";
}

export function statusPill(status) {
  const s = String(status || "").toLowerCase();
  const map = {
    active: "text-bg-danger",
    contained: "text-bg-warning",
    remediated: "text-bg-success",
    false_positive: "text-bg-secondary",
    pending: "text-bg-secondary",
    approved: "text-bg-success",
    denied: "text-bg-danger",
    executed: "text-bg-success",
    failed: "text-bg-danger",
    rolled_back: "text-bg-secondary",
    online: "text-bg-success",
    healthy: "text-bg-success",
  };
  const cls = map[s] || "text-bg-secondary";
  return `<span class="badge ${cls}">${esc(status)}</span>`;
}

export async function waitForVendors() {
  if (window.korisecVendorsReady) await window.korisecVendorsReady;
}

export async function requireAuth() {
  if (!getToken()) {
    const next = encodeURIComponent(location.pathname + location.search);
    location.replace(`/auth/login?next=${next}`);
    return false;
  }
  return true;
}

export function showToast(message, type = "success", title = "") {
  window.KsUi?.toast(title, message, type);
}

export async function confirmAction(opts) {
  await waitForVendors();
  return new Promise((resolve) => {
    window.KsUi?.confirm({
      ...opts,
      onConfirm: () => {
        if (opts.onConfirm) opts.onConfirm();
        resolve(true);
      },
    });
  });
}

/** Use with DataTables — never use colspan placeholder rows (tn/18). */
export function countTableColumns(theadHtml) {
  return (String(theadHtml).match(/<th\b/gi) || []).length;
}

export async function initDataTable(selector, options = {}) {
  await waitForVendors();
  const opts = { ...options };
  if (opts.emptyTable) {
    opts.language = { ...(opts.language || {}), emptyTable: `<span class="text-secondary">${opts.emptyTable}</span>` };
    delete opts.emptyTable;
  }
  return window.KsUi?.initDataTable(selector, opts);
}

export function pageHeader({ title, subtitle, actionsHtml = "" }) {
  return `
    <div class="d-flex flex-wrap align-items-end justify-content-between gap-3 mb-4 pb-1">
      <div>
        ${subtitle ? `<p class="dash-eyebrow mb-2">${esc(subtitle)}</p>` : ""}
        <h2 class="h3 fw-bold mb-0">${esc(title)}</h2>
      </div>
      ${actionsHtml ? `<div class="d-flex flex-wrap gap-2">${actionsHtml}</div>` : ""}
    </div>`;
}

/** Map status-like values to value color tokens (critical → red, healthy → green, etc.). */
export function statAccent(value) {
  const raw = String(value ?? "").trim();
  if (!raw || raw === "—") return "var(--ks-ink)";
  const v = raw.toLowerCase();
  const norm = v.replace(/[\s-]+/g, "_");
  const bad = new Set([
    "critical",
    "high",
    "failure",
    "failed",
    "unhealthy",
    "rolled_back",
    "error",
    "down",
    "offline",
    "on",
  ]);
  const good = new Set([
    "success",
    "healthy",
    "deployed",
    "online",
    "ok",
    "ready",
    "passed",
    "up",
    "off",
    "inactive",
    "low",
  ]);
  const warn = new Set(["pending", "running", "warning", "medium", "unknown", "not_started", "not_deployed"]);
  if (bad.has(norm) || bad.has(v)) return "var(--ks-err)";
  if (good.has(norm) || good.has(v)) return "var(--ks-ok)";
  if (warn.has(norm) || warn.has(v)) return "var(--ks-warn)";
  return "var(--ks-ink)";
}

export function crmStatCard({ label, value, hint = "", accent }) {
  const valueColor = accent ?? statAccent(value);
  return `
      <div class="card ks-crm-stat ks-surface-card" style="--ks-stat-value:${valueColor}">
        <div class="card-body">
          <div class="ks-crm-label">${esc(label)}</div>
          <div class="ks-crm-value">${esc(value)}</div>
          ${hint ? `<div class="ks-crm-hint">${esc(hint)}</div>` : ""}
        </div>
      </div>`;
}

export function cardPanel({ title, subtitle = "", bodyHtml, footerHtml = "", tableId = "" }) {
  return `
    <div class="card ks-surface-card mb-4">
      <div class="card-header bg-transparent border-bottom d-flex flex-wrap align-items-center justify-content-between gap-2 py-3">
        <div>
          <h3 class="h6 mb-0 fw-semibold">${esc(title)}</h3>
          ${subtitle ? `<p class="small text-body-secondary mb-0 mt-1">${esc(subtitle)}</p>` : ""}
        </div>
      </div>
      <div class="card-body p-0">${bodyHtml}</div>
      ${footerHtml ? `<div class="card-footer bg-transparent border-top">${footerHtml}</div>` : ""}
    </div>`;
}

export function dataTableWrap(tableId, theadHtml, tbodyHtml) {
  return `
    <div class="table-responsive p-3">
      <table id="${esc(tableId)}" class="table table-hover align-middle ks-datatable w-100">
        <thead class="ks-table-head"><tr>${theadHtml}</tr></thead>
        <tbody>${tbodyHtml}</tbody>
      </table>
    </div>`;
}

const ICONS = {
  overview: `<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect width="7" height="9" x="3" y="3" rx="1"/><rect width="7" height="5" x="14" y="3" rx="1"/><rect width="7" height="9" x="14" y="12" rx="1"/><rect width="7" height="5" x="3" y="16" rx="1"/></svg>`,
  models: `<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 5a3 3 0 1 0-5.997.125 4 4 0 0 0-2.526 5.77 4 4 0 0 0 .556 6.588A4 4 0 1 0 12 18Z"/><path d="M12 5a3 3 0 1 1 5.997.125 4 4 0 0 1 2.526 5.77 4 4 0 0 1-.556 6.588A4 4 0 1 1 12 18Z"/><path d="M15 13a4.5 4.5 0 0 1-3-4 4.5 4.5 0 0 1-3 4"/><path d="M17.599 6.5a3 3 0 0 0 .399-1.375"/><path d="M6.003 5.125A3 3 0 0 0 6.401 6.5"/><path d="M3.477 10.896a4 4 0 0 1 .585-.396"/><path d="M19.938 10.5a4 4 0 0 1 .585.396"/><path d="M6 18a4 4 0 0 1-1.967-.516"/><path d="M19.967 17.484A4 4 0 0 1 18 18"/></svg>`,
  repos: `<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M15 22v-4a4.8 4.8 0 0 0-1-3.5c3 0 6-2 6-5.5.08-1.25-.27-2.48-1-3.5.28-1.15.28-2.35 0-3.5 0 0-1 0-3 1.5-2.64-.5-5.36-.5-8 0C6 2 5 2 5 2c-.3 1.15-.3 2.35 0 3.5A5.403 5.403 0 0 0 4 9c0 3.5 3 5.5 6 5.5-.39.49-.68 1.05-.85 1.65-.17.6-.22 1.23-.15 1.85v4"/><path d="M9 18c-4.51 2-5-2-7-2"/></svg>`,
  campaigns: `<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z"/><path d="M12 8v4"/><path d="M12 16h.01"/></svg>`,
  actions: `<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M11 18H3"/><path d="m15 18 2 2 4-4"/><path d="M16 12H3"/><path d="M16 6H3"/></svg>`,
  code: `<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polyline points="16 18 22 12 16 6"/><polyline points="8 6 2 12 8 18"/></svg>`,
  policy: `<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z"/><path d="m9 12 2 2 4-4"/></svg>`,
  agents: `<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect width="16" height="12" x="4" y="8" rx="2"/><path d="M9 8V6a3 3 0 0 1 6 0v2"/><path d="M8 14h.01"/><path d="M16 14h.01"/><path d="M12 14v2"/><path d="M12 18h.01"/></svg>`,
  audit: `<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M15 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V7Z"/><path d="M14 2v4a2 2 0 0 0 2 2h4"/><path d="M10 12 8 14l2 2"/><path d="m14 12 2 2-2 2"/></svg>`,
  billing: `<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect width="20" height="14" x="2" y="5" rx="2"/><path d="M2 10h20"/></svg>`,
  usage: `<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M3 3v18h18"/><path d="M7 16v-5"/><path d="M12 16V8"/><path d="M17 16v-9"/></svg>`,
  settings: `<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12.22 2h-.44a2 2 0 0 0-2 2v.18a2 2 0 0 1-1 1.73l-.43.25a2 2 0 0 1-2 0l-.15-.08a2 2 0 0 0-2.73.73l-.22.38a2 2 0 0 0 .73 2.73l.15.1a2 2 0 0 1 1 1.72v.51a2 2 0 0 1-1 1.74l-.15.09a2 2 0 0 0-.73 2.73l.22.38a2 2 0 0 0 2.73.73l.15-.08a2 2 0 0 1 2 0l.43.25a2 2 0 0 1 1 1.73V20a2 2 0 0 0 2 2h.44a2 2 0 0 0 2-2v-.18a2 2 0 0 1 1-1.73l.43-.25a2 2 0 0 1 2 0l.15.08a2 2 0 0 0 2.73-.73l.22-.39a2 2 0 0 0-.73-2.73l-.15-.08a2 2 0 0 1-1-1.74v-.5a2 2 0 0 1 1-1.74l.15-.09a2 2 0 0 0 .73-2.73l-.22-.38a2 2 0 0 0-2.73-.73l-.15.08a2 2 0 0 1-2 0l-.43-.25a2 2 0 0 1-1-1.73V4a2 2 0 0 0-2-2z"/><circle cx="12" cy="12" r="3"/></svg>`,
};

const NAV = [
  { href: "/dashboard/", label: "Overview", key: "overview" },
  { href: "/dashboard/models.html", label: "AI models", key: "models" },
  { href: "/dashboard/usage.html", label: "Usage audit", key: "usage" },
  { href: "/dashboard/repos.html", label: "Repositories", key: "repos" },
  { href: "/dashboard/campaigns.html", label: "Campaigns", key: "campaigns" },
  { href: "/dashboard/actions.html", label: "Actions", key: "actions" },
  { href: "/dashboard/code.html", label: "Code defense", key: "code" },
  { href: "/dashboard/policy.html", label: "Policy", key: "policy" },
  { href: "/dashboard/agents.html", label: "Agents", key: "agents" },
  { href: "/dashboard/audit.html", label: "Audit", key: "audit" },
  { href: "/dashboard/billing.html", label: "Billing", key: "billing" },
];

export function mountShell({ page, title, eyebrow = "KoriSec" }) {
  const root = document.getElementById("dash-root");
  if (!root) return;
  const pageLabel = NAV.find((n) => n.key === page)?.label || title;
  root.innerHTML = `
    <div class="dash-shell" id="dash-shell">
      <aside class="dash-sidebar">
        <a href="/dashboard/" class="dash-brand">
          <img src="/assets/vector/default-monochrome-black.svg" alt="KoriSec" class="dash-brand-logo dash-brand-logo--light" width="128" height="28">
          <img src="/assets/vector/default-monochrome-white.svg" alt="KoriSec" class="dash-brand-logo dash-brand-logo--dark" width="128" height="28">
          <span class="dash-brand-tag">SOC</span>
        </a>
        <nav class="dash-nav ks-scrollbar-hover" aria-label="SOC">
          ${NAV.map((item) => {
            const active = item.key === page;
            return `
              <a href="${item.href}" class="${active ? "active" : ""}">
                <span class="nav-icon">${ICONS[item.key] || ICONS.overview}</span>
                <span class="nav-label">${esc(item.label)}</span>
              </a>
            `;
          }).join("")}
        </nav>
        <div class="dash-sidebar-foot">
          <div id="dash-sidebar-version" class="dash-sidebar-version" aria-label="Release and legal"></div>
        </div>
      </aside>
      <div class="dash-body">
        <header class="dash-topbar">
          <div class="dash-topbar-left d-flex align-items-center gap-3">
            <button type="button" class="btn btn-outline-secondary btn-sm d-lg-none flex-shrink-0" id="dash-nav-toggle" aria-label="Open navigation">
              <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><path d="M4 6h16M4 12h16M4 18h16"/></svg>
            </button>
            <div>
              <p class="dash-eyebrow mb-0">${esc(eyebrow)}</p>
              <nav aria-label="Breadcrumb" class="dash-breadcrumb-wrap">
                <ol class="breadcrumb dash-breadcrumb mb-0">
                  <li class="breadcrumb-item"><a href="/dashboard/">Console</a></li>
                  <li class="breadcrumb-item active" aria-current="page">${esc(pageLabel)}</li>
                </ol>
              </nav>
            </div>
          </div>
          <div class="dash-topbar-right">
            <span id="ks-theme-slot"></span>
            <button type="button" class="btn btn-outline-secondary btn-sm btn-icon" id="btn-notify" aria-label="Notifications" title="Notifications">
              <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M6 8a6 6 0 0 1 12 0c0 7 3 9 3 9H3s3-2 3-9"/><path d="M10.3 21a1.94 1.94 0 0 0 3.4 0"/></svg>
            </button>
            <div class="dropdown dash-user-dropdown">
              <button type="button" class="btn dash-user-btn dropdown-toggle" data-bs-toggle="dropdown" aria-expanded="false" id="dash-user-menu">
                <span class="dash-user-avatar">KS</span>
                <span class="dash-user-meta text-start">
                  <span class="dash-user-name d-block">Operator</span>
                  <span class="dash-user-email d-block">korisec.local</span>
                </span>
              </button>
              <ul class="dropdown-menu dropdown-menu-end shadow border-0" aria-labelledby="dash-user-menu">
                <li><span class="dropdown-item-text"><span class="small text-secondary">Signed in</span><br><span class="dash-user-email-menu fw-medium">korisec.local</span></span></li>
                <li><hr class="dropdown-divider"></li>
                <li><a class="dropdown-item" href="/dashboard/billing.html">Billing</a></li>
                <li><a class="dropdown-item" href="/dashboard/account.html">Account &amp; privacy</a></li>
                <li><a class="dropdown-item" href="/privacy.html" target="_blank" rel="noopener">Privacy policy</a></li>
                <li><hr class="dropdown-divider"></li>
                <li><button type="button" class="dropdown-item text-danger" id="dash-logout">Sign out</button></li>
              </ul>
            </div>
          </div>
        </header>
        <div class="dash-content container-fluid" id="dash-content"></div>
      </div>
    </div>
    <div class="dash-backdrop" id="dash-backdrop" hidden aria-hidden="true"></div>
    <div id="ks-toast-container" class="toast-container position-fixed top-0 end-0 p-3"></div>`;

  root.querySelector("#ks-theme-slot")?.appendChild(themeToggleButton("Switch theme"));

  const shell = root.querySelector("#dash-shell");
  const backdrop = root.querySelector("#dash-backdrop");
  const closeSidebar = () => {
    shell?.classList.remove("sidebar-open");
    if (backdrop) backdrop.hidden = true;
  };
  root.querySelector("#dash-nav-toggle")?.addEventListener("click", () => {
    shell?.classList.toggle("sidebar-open");
    if (backdrop) backdrop.hidden = !shell?.classList.contains("sidebar-open");
  });
  backdrop?.addEventListener("click", closeSidebar);
  root.querySelectorAll(".dash-nav a").forEach((a) => a.addEventListener("click", closeSidebar));

  document.getElementById("dash-logout")?.addEventListener("click", async () => {
    await waitForVendors();
    window.KsUi?.confirm({
      title: "Sign out?",
      body: "You will need to sign in again to access the SOC dashboard.",
      confirmText: "Sign out",
      danger: true,
      onConfirm: () => {
        clearToken();
        location.replace("/auth/login");
      },
    });
  });

  initTheme();

  import("/shared/js/version-footer.js").then(({ mountVersionFooter }) => {
    const foot = root.querySelector("#dash-sidebar-version");
    if (foot) mountVersionFooter(foot, { className: "dash-sidebar-version ks-version-foot", showLegal: true });
  });
  import("/shared/js/cookie-consent.js").then(({ initCookieConsent }) => initCookieConsent());

  api("/auth/me")
    .then((user) => {
      const emailEl = root.querySelector(".dash-user-email");
      const nameEl = root.querySelector(".dash-user-name");
      const av = root.querySelector(".dash-user-avatar");
      if (emailEl && user?.email) emailEl.textContent = user.email;
      if (nameEl && user?.email) nameEl.textContent = user.email.split("@")[0];
      if (av && user?.email) av.textContent = user.email.slice(0, 2).toUpperCase();
      root.querySelectorAll(".dash-user-email-menu").forEach((el) => {
        if (user?.email) el.textContent = user.email;
      });
    })
    .catch(() => {});
}

export function contentEl() {
  return document.getElementById("dash-content");
}

export function renderStatSkeleton(count = 6) {
  return `<div class="ks-stat-grid mb-3 is-skeleton">${Array.from({ length: count }, () => `
    <div class="card ks-crm-stat ks-surface-card">
      <div class="card-body">
        <div class="skeleton skeleton-label"></div>
        <div class="skeleton skeleton-value"></div>
      </div>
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

export function showContentSkeleton({ stats = 0, tables = 1, cols = 5 } = {}) {
  const el = contentEl();
  if (!el) return;
  el.innerHTML = `${stats ? renderStatSkeleton(stats) : ""}${Array.from({ length: tables }, () => renderTableSkeleton(8, cols)).join("")}`;
}
