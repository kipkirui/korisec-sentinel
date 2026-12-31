/**
 * Shared auth page logic (login / signup).
 * API: v2 control plane POST /auth/login | /auth/signup
 */
import { initTheme, applyTheme } from "/shared/js/theme.js";
import { apiDetail, isValidEmail, toast } from "/shared/js/api-key.js";

export const API_BASE = (window.KORISEC_API_BASE || "http://127.0.0.1:18080").replace(/\/$/, "");
export const TOKEN_KEY = "korisec_token";
const REMEMBER_EMAIL_KEY = "korisec_remember_email";

export async function initAuthChrome() {
  initTheme();

  const [{ mountVersionFooter }, { initCookieConsent }] = await Promise.all([
    import("/shared/js/version-footer.js"),
    import("/shared/js/cookie-consent.js"),
  ]);
  mountVersionFooter(document.getElementById("auth-version-foot"));
  initCookieConsent();

  document.getElementById("theme-toggle")?.addEventListener("click", () => {
    const root = document.documentElement;
    const next = root.getAttribute("data-bs-theme") === "dark" ? "light" : "dark";
    applyTheme(root, next);
  });

  document.querySelectorAll(".pw-toggle").forEach((btn) => {
    const input = btn.closest(".pw-wrap")?.querySelector("input");
    if (!input) return;
    btn.addEventListener("click", () => {
      const show = input.type === "password";
      input.type = show ? "text" : "password";
      btn.textContent = show ? "HIDE" : "SHOW";
      btn.setAttribute("aria-label", show ? "Hide password" : "Show password");
    });
  });
}

export function getSafeNext() {
  const next = new URLSearchParams(window.location.search).get("next");
  if (next && next.startsWith("/") && !next.startsWith("//")) return next;
  return "/dashboard/";
}

export async function redirectIfAuthenticated(nextUrl) {
  const token = localStorage.getItem(TOKEN_KEY);
  if (!token) return false;
  try {
    const res = await fetch(`${API_BASE}/auth/me`, {
      headers: { Authorization: `Bearer ${token}` },
    });
    if (res.ok) {
      window.location.replace(nextUrl);
      return true;
    }
    localStorage.removeItem(TOKEN_KEY);
  } catch {
  }
  return false;
}

export function showAlert(el, message, type = "error") {
  if (!el) return;
  el.textContent = message;
  const ok = type === "ok";
  if (el.classList.contains("alert")) {
    el.classList.remove("d-none", "hidden", "alert-danger", "alert-success", "alert-info");
    el.classList.add(ok ? "alert-success" : "alert-danger");
    return;
  }
  el.classList.remove("hidden", "is-error", "is-ok");
  el.classList.add(ok ? "is-ok" : "is-error");
}

export function hideAlert(el) {
  if (!el) return;
  el.textContent = "";
  if (el.classList.contains("alert")) {
    el.classList.add("d-none");
    el.classList.remove("alert-danger", "alert-success", "alert-info");
    return;
  }
  el.classList.add("hidden");
}

export function bindRememberEmail(emailInput, rememberCheckbox) {
  const saved = localStorage.getItem(REMEMBER_EMAIL_KEY);
  if (saved && emailInput) {
    emailInput.value = saved;
    if (rememberCheckbox) rememberCheckbox.checked = true;
  }
}

export function persistRememberEmail(email, remember) {
  if (remember) localStorage.setItem(REMEMBER_EMAIL_KEY, email);
  else localStorage.removeItem(REMEMBER_EMAIL_KEY);
}

export async function tryGoogleButton(buttonEl) {
  if (!buttonEl) return;
  try {
    const res = await fetch(`${API_BASE}/auth/google/status`);
    if (!res.ok) return;
    const data = await res.json();
    if (data.enabled) buttonEl.classList.add("is-visible");
  } catch {
    /* optional — not on v2 API yet */
  }
}

export function handleOAuthQueryErrors(alertEl) {
  const oauthErr = new URLSearchParams(location.search).get("error");
  if (!oauthErr || !alertEl) return;
  const map = {
    google_denied: "Google sign-in was cancelled.",
    google_unconfigured: "Google sign-in is not configured yet.",
  };
  showAlert(alertEl, map[oauthErr] || "Sign-in with Google failed.");
}

export function handleIdleReason(alertEl) {
  if (new URLSearchParams(location.search).get("reason") !== "idle" || !alertEl) return;
  showAlert(
    alertEl,
    "You were signed out after inactivity. Sign in again to continue.",
    "ok"
  );
}

export async function submitLogin(form, alertEl) {
  const emailEl = form.querySelector('[name="email"]');
  const passwordEl = form.querySelector('[name="password"]');
  const rememberEl = form.querySelector("#remember");
  const submitBtn = form.querySelector('[type="submit"]');

  const email = (emailEl?.value || "").trim().toLowerCase();
  const password = passwordEl?.value || "";

  form.querySelectorAll(".error-msg").forEach((el) => {
    el.textContent = "";
  });
  hideAlert(alertEl);

  if (!isValidEmail(email)) {
    const err = form.querySelector("#login-email-error");
    if (err) err.textContent = "Enter a valid email address.";
    emailEl?.focus();
    return;
  }
  if (!password) {
    const err = form.querySelector("#login-password-error");
    if (err) err.textContent = "Enter your password.";
    passwordEl?.focus();
    return;
  }

  const nextUrl = getSafeNext();
  if (await redirectIfAuthenticated(nextUrl)) return;

  const originalLabel = submitBtn?.textContent;
  if (submitBtn) {
    submitBtn.disabled = true;
    submitBtn.textContent = "Signing in…";
  }

  try {
    const res = await fetch(`${API_BASE}/auth/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email, password }),
    });
    const data = await res.json().catch(() => ({}));
    if (res.ok && data.access_token) {
      persistRememberEmail(email, rememberEl?.checked);
      localStorage.setItem(TOKEN_KEY, data.access_token);
      window.location.href = nextUrl;
      return;
    }
    const msg = apiDetail(data, "Invalid email or password.");
    showAlert(alertEl, msg);
  } catch {
    if (window.KsUi) window.KsUi.toast("Network error", `Is the API running at ${API_BASE}?`, "danger");
    else toast("ks-toast-container", `Network error. Is the API running at ${API_BASE}?`, "error");
  } finally {
    if (submitBtn) {
      submitBtn.disabled = false;
      submitBtn.textContent = originalLabel || "Sign in";
    }
  }
}

export async function submitSignup(form, alertEl) {
  const emailEl = form.querySelector('[name="email"]');
  const passwordEl = form.querySelector('[name="password"]');
  const confirmEl = form.querySelector('[name="confirm"]');
  const submitBtn = form.querySelector('[type="submit"]');

  const email = (emailEl?.value || "").trim().toLowerCase();
  const password = passwordEl?.value || "";
  const confirm = confirmEl?.value || "";

  form.querySelectorAll(".error-msg").forEach((el) => {
    el.textContent = "";
  });
  hideAlert(alertEl);

  if (!isValidEmail(email)) {
    const err = form.querySelector("#signup-email-error");
    if (err) err.textContent = "Enter a valid work email.";
    emailEl?.focus();
    return;
  }
  if (password.length < 8) {
    const err = form.querySelector("#signup-password-error");
    if (err) err.textContent = "Use at least 8 characters.";
    passwordEl?.focus();
    return;
  }
  if (password !== confirm) {
    const err = form.querySelector("#signup-confirm-error");
    if (err) err.textContent = "Passwords do not match.";
    confirmEl?.focus();
    return;
  }

  if (await redirectIfAuthenticated("/dashboard/")) return;

  const originalLabel = submitBtn?.textContent;
  if (submitBtn) {
    submitBtn.disabled = true;
    submitBtn.textContent = "Creating account…";
  }

  try {
    const res = await fetch(`${API_BASE}/auth/signup`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email, password }),
    });
    const data = await res.json().catch(() => ({}));
    if (res.ok && data.access_token) {
      localStorage.setItem(TOKEN_KEY, data.access_token);
      window.location.href = "/dashboard/";
      return;
    }
    const msg = apiDetail(data, "Unable to create account.");
    if (res.status === 409) {
      const err = form.querySelector("#signup-email-error");
      if (err) err.textContent = msg;
      else showAlert(alertEl, msg);
    } else if (res.status === 400) {
      const err = form.querySelector("#signup-password-error");
      if (err) err.textContent = msg;
      else showAlert(alertEl, msg);
    } else {
      showAlert(alertEl, msg);
    }
  } catch {
    if (window.KsUi) window.KsUi.toast("Network error", `Is the API running at ${API_BASE}?`, "danger");
    else toast("ks-toast-container", `Network error. Is the API running at ${API_BASE}?`, "error");
  } finally {
    if (submitBtn) {
      submitBtn.disabled = false;
      submitBtn.textContent = originalLabel || "Create account";
    }
  }
}