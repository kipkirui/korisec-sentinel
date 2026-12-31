/** Shared marketing site footer markup (landing, docs, legal). */

/**
 * @param {{ internal?: boolean }} opts — internal pages use /# anchors for home sections
 */
export function renderMarketingFooterInner(opts = {}) {
  const home = opts.internal ? "/" : "";
  const pricingHref = opts.internal ? "/#pricing" : "#pricing";
  const faqHref = opts.internal ? "/#faq" : "#faq";

  return `
    <div class="container">
      <div class="footer-grid footer-grid--marketing">
        <div class="footer-brand">
          <a href="/" class="footer-brand-link" aria-label="KoriSec home">
            <img class="brand-logo" data-logo src="/assets/vector/default-monochrome-black.svg" alt="KoriSec" width="120" height="28">
          </a>
          <p>Open-source defense agentic swarm—detect, patch, and block in one loop.</p>
        </div>
        <div>
          <h4>Product</h4>
          <ul class="footer-links">
            <li><a href="${home}#product">Overview</a></li>
            <li><a href="/docs/">Documentation</a></li>
            <li><a href="/deploy/">Self-host</a></li>
            <li><a href="https://github.com/KoriSec/v2" target="_blank" rel="noopener">GitHub</a></li>
          </ul>
        </div>
        <div>
          <h4>Cloud</h4>
          <ul class="footer-links">
            <li><a href="${pricingHref}">Pricing</a></li>
            <li><a href="${faqHref}">FAQ</a></li>
            <li><a href="/auth/signup">Start free trial</a></li>
            <li><a href="/auth/login">Log in</a></li>
          </ul>
        </div>
        <div>
          <h4>Legal &amp; contact</h4>
          <ul class="footer-links">
            <li><a href="/privacy.html">Privacy</a></li>
            <li><a href="/terms.html">Terms</a></li>
            <li><a class="protected-email" data-u="hello" data-d="korisec.com" data-show="1" title="General contact"></a></li>
            <li><a class="protected-email" data-u="privacy" data-d="korisec.com" data-label="Privacy contact" data-show="1"></a></li>
          </ul>
        </div>
      </div>
      <div class="footer-bottom footer-bottom--split">
        <span>&copy; <span id="year"></span> KoriSec · Apache 2.0</span>
        <span id="site-version-foot" aria-label="Release version"></span>
      </div>
    </div>`;
}

export function mountMarketingFooter(root) {
  if (!root) return;
  const internal = root.dataset.internal === "true" || root.classList.contains("internal-page-footer");
  root.innerHTML = renderMarketingFooterInner({ internal });
}