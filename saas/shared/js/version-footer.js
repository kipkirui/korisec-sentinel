import { KORISEC_VERSION } from "/shared/js/version.js";

/**
 * @param {HTMLElement | string | null} target
 * @param {{ className?: string, showLegal?: boolean }} [opts]
 */
export function mountVersionFooter(target, opts = {}) {
  const el = typeof target === "string" ? document.querySelector(target) : target;
  if (!el) return;
  const showLegal = opts.showLegal !== false;
  const cls = opts.className || "ks-version-foot";
  el.className = cls;
  el.innerHTML = showLegal
    ? `KoriSec <span class="ks-version-tag">v${KORISEC_VERSION}</span>
       <span class="ks-version-sep" aria-hidden="true">·</span>
       <a href="/terms.html">Terms</a>
       <span class="ks-version-sep" aria-hidden="true">·</span>
       <a href="/privacy.html">Privacy</a>`
  : `KoriSec <span class="ks-version-tag">v${KORISEC_VERSION}</span>`;
}