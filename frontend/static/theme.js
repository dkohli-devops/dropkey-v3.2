/* DropKey theme switch (light / dark).  [STEP7e-1]
   Loaded as an external script in <head> (no inline script, so it also works under a strict CSP) and runs before
   the first paint, so there is no dark -> light flash.
   Default = the device's own setting; once the user taps the toggle, that choice is remembered. */
(function () {
  "use strict";
  var KEY = "dropkey-theme";
  var root = document.documentElement;

  function stored() {
    try { var v = localStorage.getItem(KEY); return (v === "light" || v === "dark") ? v : null; }
    catch (e) { return null; }
  }
  function system() {
    try { return window.matchMedia && window.matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark"; }
    catch (e) { return "dark"; }
  }

  var current = stored() || system();

  function paint(t) {
    root.setAttribute("data-theme", t);
    var m = document.querySelector('meta[name="theme-color"]');
    if (m) m.setAttribute("content", t === "light" ? "#F2F5F8" : "#0A1420");   // [STEP20a]
    var b = document.getElementById("theme-toggle");
    if (b) {
      b.textContent = t === "light" ? "☾" : "☀";
      var label = t === "light" ? "Switch to dark theme" : "Switch to light theme";
      b.setAttribute("aria-label", label);
      b.setAttribute("title", label);
    }
  }
  function set(t, persist) {
    current = t;
    paint(t);
    if (persist) { try { localStorage.setItem(KEY, t); } catch (e) { /* private mode: still works for this visit */ } }
  }
  function toggle() { set(current === "light" ? "dark" : "light", true); }

  paint(current);

  // follow the device setting only while the user has not picked a theme themselves
  try {
    var mq = window.matchMedia("(prefers-color-scheme: light)");
    var onChange = function (e) { if (!stored()) set(e.matches ? "light" : "dark", false); };
    if (mq.addEventListener) mq.addEventListener("change", onChange); else if (mq.addListener) mq.addListener(onChange);
  } catch (e) { /* ignore */ }

  document.addEventListener("DOMContentLoaded", function () {
    var b = document.getElementById("theme-toggle");
    if (b) b.addEventListener("click", toggle);
    paint(current);
  });

  window.DKTheme = { toggle: toggle, set: function (t) { set(t === "light" ? "light" : "dark", true); }, get: function () { return current; } };
})();
