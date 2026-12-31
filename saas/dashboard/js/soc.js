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
  return `badge-sev-${String(sev || "low").toLowerCase()}`;
}

export function statusPill(status) {
  const s = String(status || "").toLowerCase();
  const map = {
    active: "badge-sev-critical",
    contained: "badge-sev-warn",
    remediated: "badge-sev-ok",
    false_positive: "badge-sev-muted",
    pending: "badge-sev-muted",
    approved: "badge-sev-ok",
    denied: "badge-sev-err",
    executed: "badge-sev-ok",
    failed: "badge-sev-err",
    rolled_back: "badge-sev-muted",
  };
  const cls = map[s] || "badge-sev-muted";
  return `<span class="badge ${cls}">${esc(status)}</span>`;
}

const ICONS = {
  overview: `<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="14" y="14" width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/></svg>`,
  models: `<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 2L2 7l10 5 10-5-10-5zM2 17l10 5 10-5M2 12l10 5 10-5"/></svg>`,
  repos: `<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 2L2 7l10 5 10-5-10-5zM2 17l10 5 10-5M2 12l10 5 10-5"/></svg>`,
  campaigns: `<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="3" y="3" width="18" height="18" rx="2" ry="2"/><line x1="3" y1="9" x2="21" y2="9"/><line x1="9" y1="21" x2="9" y2="9"/></svg>`,
  actions: `<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polyline points="20 6 9 17 4 12"></polyline></svg>`,
  code: `<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polyline points="16 18 22 12 16 6"></polyline><polyline points="8 6 2 12 8 18"></polyline></svg>`,
  policy: `<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="3"/><path d="M12 1v6M12 17v6M19.21 5.24l-5.63 5.63M6.41 18.76l5.63-5.63"/></svg>`,
  agents: `<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="5" r="1"/><circle cx="12" cy="10" r="1"/><circle cx="12" cy="15" r="1"/><circle cx="12" cy="20" r="1"/></svg>`,
  audit: `<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M13 2L3 14h9l-1 8 10-12h-9l1-8z"/></svg>`,
  settings: `<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 0 1 0 2.83 2 2 0 0 1-2.83 0l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 0 1-2 2 2 2 0 0 1-2-2v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82-.33l-.06-.06a2 2 0 0 1 0-2.83 2 2 0 0 1 2.83 0l.06.06a1.65 1.65 0 0 0 1.82.33h.09a1.65 1.65 0 0 0 1.51-1 1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 0 1 0-2.83 2 2 0 0 1 2.83 0l.06.06a1.65 1.65 0 0 0 1.82.33h.09a1.65 1.65 0 0 0 1.51-1A1.65 1.65 0 0 0 22 12c0-1.07-.67-2-1.6-2.39z"/></svg>`,
};

const NAV = [
  { href: "/dashboard/", label: "Overview", key: "overview" },
  { href: "/dashboard/models.html", label: "AI models", key: "models" },
  { href: "/dashboard/repos.html", label: "Repositories", key: "repos" },
  { href: "/dashboard/campaigns.html", label: "Campaigns", key: "campaigns" },
  { href: "/dashboard/actions.html", label: "Actions", key: "actions" },
  { href: "/dashboard/code.html", label: "Code defense", key: "code" },
  { href: "/dashboard/policy.html", label: "Policy", key: "policy" },
  { href: "/dashboard/agents.html", label: "Agents", key: "agents" },
  { href: "/dashboard/audit.html", label: "Audit", key: "audit" },
];

export function mountShell({ page, title, eyebrow = "KoriSec" }) {
  const root = document.getElementById("dash-root");
  if (!root) return;
  const activeItem = NAV.find((n) => n.key === page);
  root.innerHTML = `
    <div class="dash-shell">
      <aside class="dash-sidebar">
        <div class="dash-brand">
          <div class="dash-brand-mark">
            <svg width="28" height="28" viewBox="0 0 28 28" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect width="22" height="22" x="3" y="3" rx="6" stroke="currentColor"/><path d="M9 9h10M11 15h6M12 22h4" stroke="currentColor" stroke-linecap="round"/></svg>
          </div>
          <div class="dash-brand-name">KoriSec</div>
          <div class="dash-brand-sub">AI defense</div>
        </div>
        <nav class="dash-nav" aria-label="SOC">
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
          <div class="dash-session">Session: <span class="mono">bearer active</span></div>
          <button class="btn btn-ghost btn-sm dash-logout" type="button" id="dash-logout">Sign out</button>
        </div>
      </aside>
      <div class="dash-body">
        <header class="dash-topbar">
          <div class="dash-topbar-left">
            <p class="dash-eyebrow">${esc(eyebrow)}</p>
            <h1 class="dash-title">${esc(title)}</h1>
          </div>
          <div class="dash-topbar-right">
            ${themeToggleButton("Switch theme")}
            <button class="btn btn-ghost btn-sm" id="btn-notify" aria-label="Notifications">
              <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M18 8A6 6 0 0 0 6 8c0 7-3 9-3 9h18s-3-2-3-9"/><path d="M13.73 21a2 2 0 0 1-3.46 0"/></svg>
            </button>
            <div class="dash-user">
              <div class="dash-user-avatar">KS</div>
              <div class="dash-user-meta">
                <div class="dash-user-name">Operator</div>
                <div class="dash-user-email">korisec.local</div>
              </div>
            </div>
          </div>
        </header>
        <div class="dash-content" id="dash-content"></div>
      </div>
    </div>`;

  document.getElementById("dash-logout")?.addEventListener("click", () => {
    clearToken();
    location.replace("/auth/login");
  });

  initTheme();
}

export function contentEl() {
  return document.getElementById("dash-content");
}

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

export function showContentSkeleton({ stats = 0, tables = 1, cols = 5 } = {}) {
  const el = contentEl();
  if (!el) return;
  el.innerHTML = `${stats ? renderStatSkeleton(stats) : ""}${Array.from({ length: tables }, () => renderTableSkeleton(8, cols)).join("")}`;
}
