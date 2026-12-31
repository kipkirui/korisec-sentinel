import {
  mountShell,
  contentEl,
  requireAuth,
  pageHeader,
  showToast,
  confirmAction,
  api,
  esc,
  fmtDate,
} from "/dashboard/js/soc.js";

function planBadge(plan, current) {
  const label = plan.name || plan.id;
  if (current) {
    return `<span class="badge text-bg-primary">${esc(label)} · current</span>`;
  }
  return `<span class="badge text-bg-secondary">${esc(label)}</span>`;
}

function fmtTrialEnd(ts) {
  if (!ts) return "—";
  const ms = Number(ts) * 1000;
  if (Number.isNaN(ms)) return esc(String(ts));
  return esc(fmtDate(new Date(ms).toISOString()));
}

async function startCheckout(planId, interval) {
  const data = await api("/billing/checkout", {
    method: "POST",
    body: { plan: planId, interval },
  });
  if (data.authorization_url) {
    window.open(data.authorization_url, "_blank", "noopener,noreferrer");
    showToast(
      "Checkout opened in a new tab. Complete payment, then return here and refresh.",
      "info",
      "Checkout started"
    );
  } else {
    showToast("Checkout could not be started.", "danger");
  }
}

async function load() {
  if (!(await requireAuth())) return;
  mountShell({ page: "billing", title: "Billing", eyebrow: "Subscription" });
  const el = contentEl();
  el.innerHTML = `<div class="text-body-secondary">Loading billing…</div>`;

  let status;
  try {
    status = await api("/billing/status");
  } catch (e) {
    el.innerHTML = `<div class="alert alert-danger">${esc(e.message)}</div>`;
    return;
  }

  const interval = "monthly";
  const plansHtml = (status.plans || [])
    .map((p) => {
      const price =
        interval === "annually"
          ? `$${p.price_usd_annual}/yr`
          : `$${p.price_usd}/mo`;
      const disabled =
        !status.checkout_available ||
        (interval === "annually" ? !p.available_annually : !p.available_monthly);
      return `
        <article class="col-md-6 col-xl-6">
          <div class="card ks-surface-card h-100 ${p.current ? "border-primary" : ""}">
            <div class="card-body d-flex flex-column">
              <div class="d-flex justify-content-between align-items-start gap-2 mb-2">
                <h2 class="h6 fw-semibold mb-0">${esc(p.name)}</h2>
                ${planBadge(p, p.current)}
              </div>
              <p class="text-body-secondary small mb-2">${esc(p.tagline)}</p>
              <p class="fs-4 fw-semibold mb-3">${esc(price)}</p>
              <ul class="small text-body-secondary mb-4 flex-grow-1">
                ${(p.bullets || []).map((b) => `<li>${esc(b)}</li>`).join("")}
              </ul>
              <button type="button" class="btn btn-sm ${
                p.current ? "btn-outline-secondary" : "btn-primary"
              }" data-plan="${esc(p.id)}" ${p.current || disabled ? "disabled" : ""}>
                ${p.current ? "Current plan" : "Subscribe"}
              </button>
            </div>
          </div>
        </article>`;
    })
    .join("");

  el.innerHTML = `
    ${pageHeader({
      title: "Billing & plans",
      subtitle: "KoriSec Cloud subscription for this control plane",
    })}
    <div class="row g-3 mb-4">
      <div class="col-md-4">
        <div class="card ks-surface-card h-100">
          <div class="card-body">
            <p class="text-body-secondary small mb-1">Current plan</p>
            <p class="fw-semibold mb-0">${esc(status.plan_label || status.plan)}</p>
          </div>
        </div>
      </div>
      <div class="col-md-4">
        <div class="card ks-surface-card h-100">
          <div class="card-body">
            <p class="text-body-secondary small mb-1">Trial ends</p>
            <p class="fw-semibold mb-0">${fmtTrialEnd(status.trial_ends_at)}</p>
          </div>
        </div>
      </div>
      <div class="col-md-4">
        <div class="card ks-surface-card h-100">
          <div class="card-body">
            <p class="text-body-secondary small mb-1">Subscription</p>
            <p class="fw-semibold mb-0">${status.has_subscription ? "Active" : "None"}</p>
          </div>
        </div>
      </div>
    </div>
    ${
      status.setup_hint
        ? `<div class="alert alert-warning small">${esc(status.setup_hint)}</div>`
        : ""
    }
    <div class="row g-3 mb-4">${plansHtml}</div>
    <div class="card ks-surface-card">
      <div class="card-body d-flex flex-wrap gap-2 justify-content-between align-items-center">
        <p class="text-body-secondary small mb-0">
          Payments open in a secure checkout window. Self-hosted installs do not use this billing page.
        </p>
        <button type="button" class="btn btn-outline-danger btn-sm" id="btn-cancel" ${
          status.has_subscription ? "" : "disabled"
        }>Cancel subscription</button>
      </div>
    </div>`;

  el.querySelectorAll("[data-plan]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const planId = btn.getAttribute("data-plan");
      try {
        await startCheckout(planId, interval);
      } catch (e) {
        showToast(e.message, "danger", "Checkout failed");
      }
    });
  });

  document.getElementById("btn-cancel")?.addEventListener("click", async () => {
    await confirmAction({
      title: "Cancel subscription?",
      body: "You will keep access until the current period ends per your payment method terms.",
      confirmLabel: "Cancel subscription",
      variant: "danger",
      onConfirm: async () => {
        await api("/billing/cancel", { method: "POST" });
        showToast("Subscription cancelled.", "success");
        load();
      },
    });
  });
}

load();