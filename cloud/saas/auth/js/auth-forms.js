/**
 * jQuery Validate rules for auth forms (login / signup).
 */
(function ($) {
  if (!$ || !$.fn.validate) return;

  $.validator.addMethod(
    "strongPassword",
    function (value) {
      return /^(?=.*[A-Za-z])(?=.*\d).{8,}$/.test(value);
    },
    "Use at least 8 characters with letters and numbers."
  );

  const emailRules = {
    email: { required: true, email: true },
    password: { required: true, minlength: 8 },
  };

  const commonOpts = {
    errorElement: "div",
    errorClass: "invalid-feedback d-block",
    highlight: function (el) {
      $(el).addClass("is-invalid");
    },
    unhighlight: function (el) {
      $(el).removeClass("is-invalid");
    },
    errorPlacement: function (error, element) {
      error.appendTo(element.closest(".mb-3, .auth-field") || element.parent());
    },
  };

  if ($("#login-form").length) $("#login-form").validate({
    ...commonOpts,
    rules: {
      email: { required: true, email: true },
      password: { required: true },
    },
    submitHandler: function () {
      document.getElementById("login-form")?.dispatchEvent(new Event("validated-submit", { bubbles: true }));
    },
  });

  if ($("#signup-form").length) $("#signup-form").validate({
    ...commonOpts,
    rules: {
      email: { required: true, email: true },
      password: { required: true, strongPassword: true },
      confirm: { required: true, equalTo: "#signup-password" },
    },
    messages: {
      confirm: { equalTo: "Passwords must match." },
    },
    submitHandler: function () {
      document.getElementById("signup-form")?.dispatchEvent(new Event("validated-submit", { bubbles: true }));
    },
  });
})(window.jQuery);