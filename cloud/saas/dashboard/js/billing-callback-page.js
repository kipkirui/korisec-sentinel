import { api, esc, getToken } from "/dashboard/js/soc.js";

function qs(name) {
  return new URLSearchParams(location.search).get(name);
}

function showAlert(el, text, kind = "danger") {
  if (!el) return;
  el.className = `alert alert-${kind} mt-3`;
  el.textContent = text;
  el.classList.remove("d-none");
}

async function main() {
  const token = getToken();
  if (!token) {
    location.replace("/auth/login?next=" + encodeURIComponent(location.pathname + location.search));
    return;
  }

  const reference = qs("reference") || qs("trxref");
  const alertEl = document.getElementById("alert");
  const heading = document.getElementById("heading");
  const lede = document.getElementById("lede");
  const icon = document.getElementById("status-icon");

  if (!reference) {
    icon.textContent = "✕";
    heading.textContent = "No payment reference";
    lede.textContent = "Return to billing and try checkout again.";
    showAlert(alertEl, "No payment reference found in this URL.");
    return;
  }

  try {
    const data = await api(`/billing/verify?reference=${encodeURIComponent(reference)}`);
    icon.textContent = "✓";
    heading.textContent = "Payment confirmed";
    lede.textContent = `Your plan is now ${data.plan_label || data.plan}.`;
    showAlert(alertEl, "Payment verified. You can close this tab or return to billing.", "success");
  } catch (err) {
    icon.textContent = "✕";
    heading.textContent = "Verification failed";
    lede.textContent = "We could not confirm your payment.";
    showAlert(alertEl, err.message || "Payment verification failed. Contact support if you were charged.");
  }
}

main();