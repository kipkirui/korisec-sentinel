/** Load jQuery, Bootstrap, jQuery Validate, DataTables once (dashboard + auth). */
(function () {
  if (window.__korisecVendorsLoaded) return;
  window.__korisecVendorsLoaded = true;

  const scripts = [
    "https://code.jquery.com/jquery-3.7.1.min.js",
    "https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/js/bootstrap.bundle.min.js",
    "https://cdn.jsdelivr.net/npm/jquery-validation@1.20.0/dist/jquery.validate.min.js",
    "https://cdn.datatables.net/1.13.8/js/jquery.dataTables.min.js",
    "https://cdn.datatables.net/1.13.8/js/dataTables.bootstrap5.min.js",
    "/shared/js/ks-ui.js",
    "/auth/js/auth-forms.js",
  ];

  window.korisecVendorsReady = new Promise((resolve, reject) => {
    let i = 0;
    function next() {
      if (i >= scripts.length) {
        resolve();
        return;
      }
      const s = document.createElement("script");
      s.src = scripts[i++];
      s.crossOrigin = "anonymous";
      s.onload = next;
      s.onerror = () => reject(new Error("Failed to load " + s.src));
      document.head.appendChild(s);
    }
    next();
  });
})();