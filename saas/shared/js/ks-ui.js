/**
 * KoriSec UI helpers — Bootstrap toasts, confirm modal, DataTables init.
 * Depends on jQuery, Bootstrap 5, DataTables (loaded before this script).
 */
(function (global) {
  "use strict";

  function toastContainer() {
    let el = document.getElementById("ks-toast-container");
    if (!el) {
      el = document.createElement("div");
      el.id = "ks-toast-container";
      el.className = "toast-container position-fixed top-0 end-0 p-3";
      el.style.zIndex = "1090";
      el.setAttribute("aria-live", "polite");
      document.body.appendChild(el);
    }
    return el;
  }

  function toast(title, message, type) {
    if (!global.bootstrap) return;
    const variant =
      type === "success"
        ? "text-bg-success"
        : type === "warning"
          ? "text-bg-warning"
          : type === "info"
            ? "text-bg-primary"
            : "text-bg-danger";
    const id = "toast-" + Date.now();
    const html = `
      <div id="${id}" class="toast align-items-center ${variant} border-0" role="alert" aria-live="assertive" aria-atomic="true">
        <div class="d-flex">
          <div class="toast-body">
            ${title ? `<strong class="me-1">${escapeHtml(title)}</strong>` : ""}${escapeHtml(message)}
          </div>
          <button type="button" class="btn-close btn-close-white me-2 m-auto" data-bs-dismiss="toast" aria-label="Close"></button>
        </div>
      </div>`;
    toastContainer().insertAdjacentHTML("beforeend", html);
    const node = document.getElementById(id);
    const t = new bootstrap.Toast(node, { delay: type === "success" ? 4000 : 6500 });
    t.show();
    node.addEventListener("hidden.bs.toast", () => node.remove());
  }

  function escapeHtml(s) {
    return String(s ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  let confirmModal;
  function ensureConfirmModal() {
    if (document.getElementById("ks-confirm-modal")) return;
    document.body.insertAdjacentHTML(
      "beforeend",
      `<div class="modal fade" id="ks-confirm-modal" tabindex="-1" aria-labelledby="ks-confirm-title" aria-hidden="true">
        <div class="modal-dialog modal-dialog-centered">
          <div class="modal-content">
            <div class="modal-header border-0 pb-0">
              <h5 class="modal-title" id="ks-confirm-title">Confirm</h5>
              <button type="button" class="btn-close" data-bs-dismiss="modal" aria-label="Close"></button>
            </div>
            <div class="modal-body text-secondary" id="ks-confirm-body"></div>
            <div class="modal-footer border-0 pt-0">
              <button type="button" class="btn btn-outline-secondary" data-bs-dismiss="modal" id="ks-confirm-cancel">Cancel</button>
              <button type="button" class="btn btn-primary" id="ks-confirm-ok">Confirm</button>
            </div>
          </div>
        </div>
      </div>`
    );
  }

  function confirm(opts) {
    ensureConfirmModal();
    const el = document.getElementById("ks-confirm-modal");
    document.getElementById("ks-confirm-title").textContent = opts.title || "Confirm";
    document.getElementById("ks-confirm-body").textContent = opts.body || "Are you sure?";
    const okBtn = document.getElementById("ks-confirm-ok");
    okBtn.textContent = opts.confirmText || "Confirm";
    okBtn.className = "btn " + (opts.danger ? "btn-danger" : "btn-primary");

    if (!confirmModal) {
      confirmModal = new bootstrap.Modal(el);
    }
    const onOk = () => {
      confirmModal.hide();
      okBtn.removeEventListener("click", onOk);
      if (typeof opts.onConfirm === "function") opts.onConfirm();
    };
    okBtn.addEventListener("click", onOk);
    confirmModal.show();
  }

  function initDataTable(selector, options) {
    if (!global.jQuery || !jQuery.fn.DataTable) return null;
    const $t = jQuery(selector);
    if (!$t.length) return null;
    if (jQuery.fn.DataTable.isDataTable($t)) {
      $t.DataTable().destroy();
    }
    const defaults = {
      pageLength: 10,
      lengthMenu: [10, 25, 50, 100],
      order: [],
      responsive: false,
      language: {
        search: "",
        searchPlaceholder: "Filter rows…",
        lengthMenu: "Show _MENU_",
        info: "_START_–_END_ of _TOTAL_",
        emptyTable: '<span class="text-secondary py-3 d-inline-block">No records to display.</span>',
        paginate: { previous: "Prev", next: "Next" },
      },
      dom:
        "<'row align-items-center g-2 mb-3'<'col-sm-6'l><'col-sm-6'f>>" +
        "<'row'<'col-12'tr>>" +
        "<'row align-items-center g-2 mt-2'<'col-sm-6'i><'col-sm-6'p>>",
    };
    return $t.DataTable(jQuery.extend(true, {}, defaults, options || {}));
  }

  global.KsUi = {
    toast,
    confirm,
    initDataTable,
    escapeHtml,
  };
})(typeof window !== "undefined" ? window : globalThis);