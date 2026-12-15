// Apply the saved Day/Night theme before the first paint (no flash of the wrong theme).
// A separate file (not inline) so the strict Content-Security-Policy (script-src 'self') still applies.
(function () {
  try {
    var t = localStorage.getItem("ivmp_theme");
    if (t !== "light" && t !== "dark") t = window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
    document.documentElement.setAttribute("data-theme", t);
  } catch (e) {
    document.documentElement.setAttribute("data-theme", "light");
  }
})();
