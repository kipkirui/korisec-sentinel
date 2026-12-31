/**
 * Blocking theme bootstrap — include in <head> before stylesheets to avoid flash.
 * Keeps data-theme and data-bs-theme in sync (design tokens + Bootstrap).
 */
(function () {
  var STORAGE = "korisec-theme";
  var LOGO_LIGHT = "/assets/vector/default-monochrome-black.svg";
  var LOGO_DARK = "/assets/vector/default-monochrome-white.svg";
  var saved = localStorage.getItem(STORAGE);
  var theme =
    saved === "light" || saved === "dark"
      ? saved
      : window.matchMedia("(prefers-color-scheme: dark)").matches
        ? "dark"
        : "light";
  var root = document.documentElement;
  root.setAttribute("data-theme", theme);
  root.setAttribute("data-bs-theme", theme);
  var meta = document.querySelector('meta[name="theme-color"]');
  if (meta) {
    meta.setAttribute("content", theme === "dark" ? "#0a0a0a" : "#fafafa");
  }

  function applyLogos(activeTheme) {
    var src = activeTheme === "dark" ? LOGO_DARK : LOGO_LIGHT;
    document.querySelectorAll("[data-logo]").forEach(function (img) {
      img.setAttribute("src", src);
    });
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", function () {
      applyLogos(theme);
    });
  } else {
    applyLogos(theme);
  }
})();