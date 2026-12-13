/* DropKey app shell  [STEP10c]
   - page routing:  #/transfer (default), #/updates, #/docs
   - the sidebar as a drawer on narrow screens
   - the "a session is open" dot next to Transfer
   A page is only shown or hidden, never rebuilt, so a transfer that is running is not touched while someone reads the docs.
   Loaded as an external file (no inline script), after app.js. */
(function () {
  "use strict";

  var PAGES = {
    transfer: { view: "view-transfer", title: "Transfer",       doc: "DropKey v3 — Encrypted P2P File Transfer" },
    updates:  { view: "view-updates",  title: "Latest updates",  doc: "DropKey — Latest updates" },
    docs:     { view: "view-docs",     title: "Documentation",   doc: "DropKey — Documentation" },
  };
  var DEFAULT = "transfer";
  var current = null;
  var $ = function (id) { return document.getElementById(id); };

  // "#/docs" (or "#/docs/anything") is a page. Everything else - an empty address, or a share link "#k=KEY" - is the Transfer page:
  // opening a link key is app.js's job, and it must still land on Transfer.
  function routeOf(hash) {
    var m = /^#\/([a-z]+)/.exec(hash || "");
    return m && PAGES[m[1]] ? m[1] : DEFAULT;
  }

  function show(name) {
    var p = PAGES[name]; if (!p) return;
    Object.keys(PAGES).forEach(function (k) {
      var el = $(PAGES[k].view); if (el) el.classList.toggle("hidden", k !== name);
    });
    var links = document.querySelectorAll(".nav-item[data-route]");
    for (var i = 0; i < links.length; i++) {
      if (links[i].getAttribute("data-route") === name) links[i].setAttribute("aria-current", "page");
      else links[i].removeAttribute("aria-current");
    }
    var c = $("crumb"); if (c) c.textContent = p.title;
    document.title = p.doc;
    if (current !== null && current !== name) window.scrollTo(0, 0);
    current = name;
    closeDrawer();
  }

  // ── sidebar drawer (screens narrower than 900 px) ──
  function drawerOpen() { return document.body.classList.contains("sb-open"); }
  function setDrawer(open) {
    document.body.classList.toggle("sb-open", open);
    var t = $("sb-toggle"); if (t) t.setAttribute("aria-expanded", open ? "true" : "false");
  }
  function openDrawer() {
    setDrawer(true);
    var a = document.querySelector(".nav-item[aria-current]") || document.querySelector(".nav-item");
    if (a) a.focus();
  }
  function closeDrawer() { if (drawerOpen()) setDrawer(false); }

  // ── "a session is open" dot ──
  function paintDot() {
    var d = $("nav-live"); if (!d) return;
    var on = false;
    // app.js declares App with `const`, which is a global binding but not a property of window
    try { on = !!(typeof App !== "undefined" && App && typeof App.sessionOpen === "function" && App.sessionOpen()); } catch (e) { on = false; }
    d.classList.toggle("on", on);
  }

  document.addEventListener("DOMContentLoaded", function () {
    show(routeOf(location.hash));
    window.addEventListener("hashchange", function () { show(routeOf(location.hash)); });

    var t = $("sb-toggle");
    if (t) t.addEventListener("click", function () { if (drawerOpen()) { closeDrawer(); } else { openDrawer(); } });
    var s = $("sb-scrim"); if (s) s.addEventListener("click", closeDrawer);
    document.addEventListener("keydown", function (e) {
      if (e.key === "Escape" && drawerOpen()) { closeDrawer(); if (t) t.focus(); }
    });
    var items = document.querySelectorAll(".nav-item");
    for (var i = 0; i < items.length; i++) items[i].addEventListener("click", closeDrawer);
    try {
      var mq = window.matchMedia("(min-width:900px)");
      var wide = function (e) { if (e.matches) closeDrawer(); };
      if (mq.addEventListener) mq.addEventListener("change", wide); else if (mq.addListener) mq.addListener(wide);
    } catch (e) { /* ignore */ }

    // table of contents on the Documentation page (buttons, not "#..." links: the address bar belongs to the router)
    document.addEventListener("click", function (e) {
      var b = e.target && e.target.closest ? e.target.closest("[data-scroll]") : null;
      if (!b) return;
      var el = $(b.getAttribute("data-scroll")); if (el) el.scrollIntoView({ block: "start" });
    });

    paintDot();
    setInterval(paintDot, 500);
    document.addEventListener("click", function () { setTimeout(paintDot, 80); });   // a click may open/close a session
  });

  window.DKShell = { show: show, routeOf: routeOf };
})();
