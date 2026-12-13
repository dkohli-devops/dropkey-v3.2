/* DropKey — Uptime page (/status)  [STEP20b]
   Moved out of status.html (no inline script). Checks /health every 60 s and whether the live connection (WebSocket) is
   reachable, and draws the response time of the last 20 checks. */
(function () {
  "use strict";
  var cfg = window.__DROPKEY_CONFIG__;
  var local = location.hostname === "localhost" || location.hostname === "127.0.0.1";
  var host = local ? location.hostname + ":8000" : location.host;
  var BACKEND = cfg && cfg.backendHost ? { http: "https://" + cfg.backendHost, ws: "wss://" + cfg.backendHost }
    : { http: (location.protocol === "https:" ? "https://" : "http://") + host, ws: (location.protocol === "https:" ? "wss://" : "ws://") + host };
  var history = [];
  var $ = function (id) { return document.getElementById(id); };
  function setComp(id, text, cls) { var el = $(id); if (!el) return; el.textContent = text; el.className = "pill " + cls; }
  function fmtUptime(s) {
    if (!s || s < 0) return "—";
    var d = Math.floor(s / 86400), h = Math.floor((s % 86400) / 3600), m = Math.floor((s % 3600) / 60);
    return d > 0 ? d + "d " + h + "h" : h > 0 ? h + "h " + m + "m" : m + "m";
  }
  function cssVar(name, fallback) { var v = getComputedStyle(document.documentElement).getPropertyValue(name).trim(); return v || fallback; }

  function drawSparkline() {
    var c = $("sparkline"); if (!c) return;
    var ratio = window.devicePixelRatio || 1, W = c.clientWidth || 600, H = c.clientHeight || 56;
    c.width = Math.round(W * ratio); c.height = Math.round(H * ratio);
    var g = c.getContext("2d"); g.setTransform(ratio, 0, 0, ratio, 0, 0); g.clearRect(0, 0, W, H);
    if (history.length < 2) {
      g.fillStyle = cssVar("--dim", "#4A5B6C"); g.font = "500 12px 'IBM Plex Mono', monospace";
      g.fillText("Collecting data…", 4, H / 2 + 4); return;
    }
    var max = Math.max.apply(null, history.concat([50]));
    var pts = history.map(function (v, i) { return { x: (i / (history.length - 1)) * W, y: H - (v / max) * (H - 8) - 4 }; });
    var accent = cssVar("--accent", "#0F766E");
    g.beginPath(); g.moveTo(pts[0].x, pts[0].y);
    pts.slice(1).forEach(function (p) { g.lineTo(p.x, p.y); });
    g.strokeStyle = accent; g.lineWidth = 2; g.lineJoin = "round"; g.stroke();
    g.lineTo(pts[pts.length - 1].x, H); g.lineTo(0, H); g.closePath();
    g.globalAlpha = 0.12; g.fillStyle = accent; g.fill(); g.globalAlpha = 1;
  }
  function probeWS() {
    return new Promise(function (resolve) {
      try {
        var ws = new WebSocket(BACKEND.ws + "/ws/PROBEX/sender");
        var t = setTimeout(function () { try { ws.close(); } catch (e) {} resolve(false); }, 3000);
        ws.onopen = function () { clearTimeout(t); ws.close(); resolve(true); };
        ws.onclose = function (e) { clearTimeout(t); resolve(e.code !== 1006); };   // closed by the server = reachable (the probe key is not valid)
        ws.onerror = function () { clearTimeout(t); resolve(false); };
      } catch (e) { resolve(false); }
    });
  }
  function hero(state, ms, turnDeg) {
    $("hero-banner").className = "state-banner " + state;
    if (state === "ok") { $("hero-headline").textContent = "All systems working"; $("hero-sub").textContent = "Server reachable · " + ms + " ms"; }
    else if (state === "warn") { $("hero-headline").textContent = "Partly degraded"; $("hero-sub").textContent = turnDeg ? "The relay server is degraded; direct connections still work." : "Some parts are degraded."; }
    else { $("hero-headline").textContent = "Service disrupted"; $("hero-sub").textContent = "The server may be unreachable. Try again shortly."; }
  }
  async function checkHealth() {
    var t0 = performance.now();
    try {
      var res = await fetch(BACKEND.http + "/health", { cache: "no-store" });
      var ms = Math.round(performance.now() - t0);
      var data = await res.json();
      var ok = res.ok && data.status === "ok";
      history.push(ms); if (history.length > 20) history.shift();
      $("m-latency").textContent = ms + " ms";
      $("m-sessions").textContent = data.active_sessions != null ? data.active_sessions : "—";
      $("m-uptime").textContent = fmtUptime(data.uptime_seconds);
      $("m-backend").textContent = data.backend || "—";
      setComp("comp-api", ok ? "Working" : "Degraded", ok ? "ok" : "err");
      var store = data.backend === "redis" ? "Redis" : data.backend === "memory" ? "Memory (fallback)" : "Unknown";
      setComp("comp-store", store, data.backend === "redis" ? "ok" : "warn");
      if (data.turn_status && Object.keys(data.turn_status).length > 0) {
        var vals = Object.keys(data.turn_status).map(function (k) { return data.turn_status[k]; });
        var allUp = vals.every(function (v) { return v === true; }), anyDown = vals.some(function (v) { return v === false; });
        setComp("comp-turn", allUp ? "Working" : anyDown ? "Degraded" : "Checking", allUp ? "ok" : "warn");
      } else setComp("comp-turn", "Not configured", "na");
      hero(!ok ? "err" : data.turn_degraded ? "warn" : "ok", ms, data.turn_degraded);
    } catch (e) {
      history.push(0); if (history.length > 20) history.shift();
      setComp("comp-api", "Unreachable", "err"); setComp("comp-store", "—", "na");
      $("m-latency").textContent = "error";
      hero("err", 0, false);
    }
    probeWS().then(function (ok) { setComp("comp-ws", ok ? "Working" : "Unreachable", ok ? "ok" : "err"); });
    drawSparkline();
    $("last-checked").textContent = "Updated " + new Date().toLocaleTimeString();
  }
  document.addEventListener("DOMContentLoaded", function () {
    checkHealth();
    setInterval(checkHealth, 60000);
    window.addEventListener("resize", drawSparkline);
    try { new MutationObserver(drawSparkline).observe(document.documentElement, { attributes: true, attributeFilter: ["data-theme"] }); } catch (e) {}
  });
})();
