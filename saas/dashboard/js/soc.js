// Shared KoriSec SOC dashboard module.
// Wraps the control-plane HTTP API (§20) with bearer-token auth (§20 auth).
// Reimagined for the defense swarm: campaigns, actions, policy, agents, audit.

import { getApiKey, setApiKey, clearApiKey, apiDetail, esc, fmtDate, toast } from "/shared/js/api-key.js";
import { initTheme, themeToggleButton } from "/shared/js/theme.js";

export const API_BASE = (window.KORISEC_API_BASE || "http://127.0.0.1:9090").replace(/\/$/, "");

export function getToken() {
  return getApiKey();
}

export function setToken(key) {
  setApiKey(key);
}

export function clearToken() {
  clearApiKey();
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
    pending: "badge-sev-warn",
    approved: "badge-sev-ok",
    denied: "badge-sev-err",
    executed: "badge-sev-ok",
    failed: "badge-sev-err",
    rolled_back: "badge-sev-muted",
  };
  const cls = map[s] || "badge-sev-muted";
  return `<span class="badge ${cls}">${esc(status)}</span>`;
}

const NAV = [
  { href: "/dashboard/", label: "Overview", key: "overview" },
  { href: "/dashboard/campaigns.html", label: "Campaigns", key: "campaigns" },
  { href: "/dashboard/actions.html", label: "Actions", key: "actions" },
  { href: "/dashboard/code.html", label: "Code defense", key: "code" },
  { href: "/dashboard/policy.html", label: "Policy", key: "policy" },
  { href: "/dashboard/agents.html", label: "Agents", key: "agents" },
  { href: "/dashboard/audit.html", label: "Audit", key: "audit" },
];

export function mountShell({ page, title, eyebrow = "KoriSec SOC" }) {
  const root = document.getElementById("dash-root");
  if (!root) return;
  root.innerHTML = `
    <div class="dash-layout">
      <aside class="dash-sidebar">
        <div class="dash-brand">
          <img data-logo src="/assets/vector/default-monochrome-black.svg" alt="Korisec">
          <div class="dash-brand-name">Korisec SOC</div>
        </div>
        <nav class="dash-nav" aria-label="SOC">
          ${NAV.map((item) => `
            <a href="${item.href}" class="${item.key === page ? "active" : ""}">${esc(item.label)}</a>
          `).join("")}
        </nav>
        <div class="dash-sidebar-foot">
          <div class="dash-user-email">Bearer session active</div>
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
