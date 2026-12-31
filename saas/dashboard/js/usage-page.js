import {
  mountShell,
  contentEl,
  requireAuth,
  pageHeader,
  api,
  esc,
  fmtDate,
  initDataTable,
  crmStatCard,
  cardPanel,
  dataTableWrap,
  showToast,
} from "/dashboard/js/soc.js";

function toLocalInput(d) {
  const pad = (n) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

async function fetchEvents(defaultFrom, defaultTo) {
  const params = new URLSearchParams();
  const service = document.getElementById("f-service")?.value;
  const eventType = document.getElementById("f-type")?.value;
  const from = document.getElementById("f-from")?.value;
  const to = document.getElementById("f-to")?.value;
  const actionId = document.getElementById("f-action")?.value?.trim();
  const campaignId = document.getElementById("f-campaign")?.value?.trim();
  if (service) params.set("service", service);
  if (eventType) params.set("event_type", eventType);
  if (actionId) params.set("action_id", actionId);
  if (campaignId) params.set("campaign_id", campaignId);
  if (from) params.set("date_from", new Date(from).toISOString());
  else if (defaultFrom) params.set("date_from", defaultFrom);
  if (to) params.set("date_to", new Date(to).toISOString());
  else if (defaultTo) params.set("date_to", defaultTo);
  params.set("limit", "200");
  return api(`/llm/usage/events?${params}`);
}

function rowsHtml(events) {
  return events
    .map((row) => {
      const when = row.recorded_at_iso ? fmtDate(row.recorded_at_iso) : "—";
      const deny =
        row.event_type === "denied"
          ? esc(row.deny_reason || row.reason_code || "denied")
          : "—";
      return `
      <tr>
        <td data-order="${esc(String(row.recorded_at || ""))}">${esc(when)}</td>
        <td><span class="badge ${row.event_type === "denied" ? "text-bg-danger" : "text-bg-success"}">${esc(row.event_type)}</span></td>
        <td>${esc(row.service || "—")}</td>
        <td class="mono small">${esc(row.action_id || "—")}</td>
        <td class="mono small">${esc(row.campaign_id || "—")}</td>
        <td class="mono small">${esc(row.model || "—")}</td>
        <td class="text-end">${esc(String(row.tokens_in))}</td>
        <td class="text-end">${esc(String(row.tokens_out))}</td>
        <td class="text-end fw-medium">${esc(String(row.tokens_total))}</td>
        <td class="small text-body-secondary">${deny}</td>
      </tr>`;
    })
    .join("");
}

async function load() {
  if (!(await requireAuth())) return;
  mountShell({ page: "usage", title: "Usage audit", eyebrow: "Cloud + AI" });
  const el = contentEl();
  el.innerHTML = `<p class="text-body-secondary">Loading usage audit…</p>`;

  let summary;
  try {
    summary = await api("/llm/usage");
  } catch (e) {
    el.innerHTML = `<div class="alert alert-danger">${esc(e.message)}</div>`;
    return;
  }

  if (!summary.hosted_models) {
    el.innerHTML = `
      ${pageHeader({ title: "Model usage audit", subtitle: "Hosted models" })}
      <div class="alert alert-secondary">Usage audit is available on the <strong>Cloud + AI</strong> plan.
        <a href="/dashboard/billing.html">View billing</a></div>`;
    return;
  }

  const u = summary.usage;
  let services = [];
  try {
    services = (await api("/llm/usage/services")).services || [];
  } catch {}

  const now = new Date();
  const weekAgo = new Date(now.getTime() - 7 * 86400000);

  const defaultFrom = weekAgo.toISOString();
  const defaultTo = now.toISOString();
  let events = [];
  try {
    const data = await fetchEvents(defaultFrom, defaultTo);
    events = data.events || [];
  } catch (e) {
    showToast(e.message, "danger");
  }

  el.innerHTML = `
    ${pageHeader({
      title: "Model usage audit",
      subtitle: "Per-action token accounting",
      actionsHtml:
        '<a href="/dashboard/models.html" class="btn btn-outline-secondary btn-sm">AI models</a>',
    })}
    ${
      u.blocked
        ? `<div class="alert alert-danger mb-4">
            <strong>Hosted access limited:</strong> ${esc(u.block_reason || "See denials in the table below.")}
            <div class="small mt-1">Filter by event <em>Denied</em> to see each throttle decision and linked action.</div>
          </div>`
        : ""
    }
    <div class="row g-3 mb-4">
      ${crmStatCard({ label: "Tokens this month", value: `${u.tokens_total} / ${u.token_limit}`, accent: u.tokens_total > u.token_limit * 0.85 ? "warning" : "primary" })}
      ${crmStatCard({ label: "Requests today", value: String(u.requests_day), sub: `limit ${u.daily_request_limit}`, accent: "secondary" })}
      ${crmStatCard({ label: "Period", value: u.period || "—", accent: "secondary" })}
    </div>
    <div class="card ks-surface-card mb-4">
      <div class="card-body">
        <h2 class="h6 fw-semibold mb-3">Filters</h2>
        <form id="usage-filters" class="row g-2 align-items-end">
          <div class="col-md-3">
            <label class="form-label small" for="f-service">Service</label>
            <select id="f-service" class="form-select form-select-sm">
              <option value="">All services</option>
              ${services.map((s) => `<option value="${esc(s)}">${esc(s)}</option>`).join("")}
            </select>
          </div>
          <div class="col-md-2">
            <label class="form-label small" for="f-type">Event</label>
            <select id="f-type" class="form-select form-select-sm">
              <option value="">All</option>
              <option value="inference">Inference</option>
              <option value="denied">Denied / throttled</option>
            </select>
          </div>
          <div class="col-md-3">
            <label class="form-label small" for="f-from">From</label>
            <input type="datetime-local" id="f-from" class="form-control form-control-sm" value="${esc(toLocalInput(weekAgo))}">
          </div>
          <div class="col-md-3">
            <label class="form-label small" for="f-to">To</label>
            <input type="datetime-local" id="f-to" class="form-control form-control-sm" value="${esc(toLocalInput(now))}">
          </div>
          <div class="col-md-3">
            <label class="form-label small" for="f-action">Action ID</label>
            <input type="text" id="f-action" class="form-control form-control-sm mono" placeholder="Optional">
          </div>
          <div class="col-md-3">
            <label class="form-label small" for="f-campaign">Campaign ID</label>
            <input type="text" id="f-campaign" class="form-control form-control-sm mono" placeholder="Optional">
          </div>
          <div class="col-md-2">
            <button type="submit" class="btn btn-primary btn-sm w-100">Apply</button>
          </div>
        </form>
      </div>
    </div>
    ${cardPanel({
      title: "Usage events",
      subtitle: `${events.length} rows (max 200 per query)`,
      bodyHtml: dataTableWrap(
        "tbl-usage",
        "<th>When</th><th>Type</th><th>Service</th><th>Action</th><th>Campaign</th><th>Model</th><th class=\"text-end\">In</th><th class=\"text-end\">Out</th><th class=\"text-end\">Total</th><th>Why blocked</th>",
        rowsHtml(events)
      ),
    })}
  `;

  await initDataTable("#tbl-usage", { order: [[0, "desc"]], pageLength: 25, emptyTable: "No usage events for these filters." });

  document.getElementById("usage-filters")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    await load();
  });
}

load();