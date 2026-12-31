/**
 * GDPR-friendly cookie notice (essential vs optional).
 * Essential: theme, session consent flag. Optional: none enabled by default.
 */
const STORAGE_KEY = "korisec-cookie-consent";

export function getCookieConsent() {
  try {
    return localStorage.getItem(STORAGE_KEY);
  } catch {
    return null;
  }
}

export function initCookieConsent() {
  if (getCookieConsent()) return;

  const bar = document.createElement("form");
  bar.id = "ks-cookie-bar";
  bar.className = "ks-cookie-bar";
  bar.setAttribute("role", "dialog");
  bar.setAttribute("aria-labelledby", "ks-cookie-title");
  bar.innerHTML = `
    <div class="ks-cookie-inner">
      <p id="ks-cookie-title" class="ks-cookie-title">Cookies & privacy</p>
      <p class="ks-cookie-text">
        We use essential storage for sign-in, theme, and security. Optional analytics are off unless you accept.
        See our <a href="/privacy.html#cookies">Privacy Policy</a>.
      </p>
      <div class="ks-cookie-actions">
        <button type="submit" name="choice" value="essential" class="btn btn-outline-secondary btn-sm">Essential only</button>
        <button type="button" id="ks-cookie-accept" class="btn btn-primary btn-sm">Accept all</button>
      </div>
    </div>`;

  document.body.appendChild(bar);

  bar.addEventListener("submit", (e) => {
    e.preventDefault();
    const btn = e.submitter;
    const choice = btn?.value === "essential" ? "essential" : "all";
    try {
      localStorage.setItem(STORAGE_KEY, choice);
    } catch {}
    bar.remove();
  });

  bar.querySelector("#ks-cookie-accept")?.addEventListener("click", () => {
    try {
      localStorage.setItem(STORAGE_KEY, "all");
    } catch {}
    bar.remove();
  });
}