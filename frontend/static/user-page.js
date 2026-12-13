/* DropKey — Server status page (/user)  [STEP20b]
   Moved out of user.html (no inline script, no inline handlers). No sign-in needed. Polls /health every 30 s, checks one
   session key on request (GET /session-status/{key}) and runs a short connection test from this browser. */
(function () {
  "use strict";
  var cfg = window.__DROPKEY_CONFIG__;
  var local = location.hostname === "localhost" || location.hostname === "127.0.0.1";
  var host = cfg && cfg.backendHost ? cfg.backendHost : location.host;
  var BASE = local ? "http://" + location.hostname + ":8000" : (location.protocol === "https:" ? "https://" : "http://") + host;
  var WS = local ? "ws://" + location.hostname + ":8000" : (location.protocol === "https:" ? "wss://" : "ws://") + host;
  var $ = function (id) { return document.getElementById(id); };
  function esc(s) { return String(s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;"); }
  function fmtUptime(secs) {
    if (!secs) return "—";
    var d = Math.floor(secs / 86400), h = Math.floor((secs % 86400) / 3600), m = Math.floor((secs % 3600) / 60);
    return d > 0 ? d + "d " + h + "h" : h > 0 ? h + "h " + m + "m" : m + "m";
  }

  // ── server state ──
  async function fetchHealth() {
    var banner = $("status-banner"), head = $("status-text"), sub = $("status-sub"), tiles = $("stat-row");
    try {
      var t0 = performance.now();
      var resp = await fetch(BASE + "/health", { cache: "no-store" });
      var ms = Math.round(performance.now() - t0);
      if (!resp.ok) throw new Error("HTTP " + resp.status);
      var data = await resp.json();
      banner.className = "state-banner " + (data.turn_degraded ? "warn" : "ok");
      head.textContent = data.turn_degraded ? "Working, relay server degraded" : "All systems working";
      sub.textContent = data.turn_degraded ? "Direct connections work; transfers that need the relay may fail." : "Server reachable · " + ms + " ms";
      tiles.classList.remove("hidden");
      $("stat-sessions").textContent = data.active_sessions != null ? data.active_sessions : "—";
      $("stat-uptime").textContent = fmtUptime(data.uptime_seconds);
      $("stat-version").textContent = data.version || "—";
      $("stat-backend").textContent = data.backend || "memory";
    } catch (e) {
      banner.className = "state-banner err";
      head.textContent = "Service disrupted";
      sub.textContent = "The server could not be reached. Try again in a moment.";
      tiles.classList.add("hidden");
    }
    $("status-time").textContent = "Updated " + new Date().toLocaleTimeString();
  }

  // ── session check ──
  var countdownTimer = null, expiresAt = 0;
  function stopCountdown() { if (countdownTimer) { clearInterval(countdownTimer); countdownTimer = null; } }
  function message(text, isErr) {
    var el = $("session-result");
    el.classList.remove("hidden");
    el.innerHTML = '<div class="result-msg' + (isErr ? " err" : "") + '">' + esc(text) + "</div>";
  }
  function showSession(data) {
    var peers = data.peers_connected || 0;
    var peerText = peers === 2 ? "2 of 2, both connected" : peers === 1 ? "1 of 2, waiting for the other device" : "0 of 2, nobody connected";
    var created = data.created_at ? '<div class="row"><span>Created</span><span class="val">' + esc(new Date(data.created_at * 1000).toLocaleTimeString()) + "</span></div>" : "";
    var el = $("session-result");
    el.classList.remove("hidden");
    el.innerHTML = '<div class="row"><span>Key</span><span class="val">' + esc(data.key_prefix) + "</span></div>" + created +
      '<div class="row"><span>Ends in</span><span class="val warn" id="countdown-val">' + esc(data.expires_in_seconds) + " s</span></div>" +
      '<div class="row"><span>Devices connected</span><span class="val ok">' + esc(peerText) + "</span></div>";
  }
  async function checkSession() {
    var key = $("key-input").value.trim(), btn = $("check-btn");
    if (!key) { message("Enter a session key first.", true); return; }
    btn.disabled = true; stopCountdown(); message("Checking…", false);
    try {
      var resp = await fetch(BASE + "/session-status/" + encodeURIComponent(key));
      if (resp.status === 400) message("This is not a valid key.", true);
      else if (resp.status === 429) message("Too many checks. Wait a moment and try again.", true);
      else if (!resp.ok) throw new Error("HTTP " + resp.status);
      else {
        var data = await resp.json();
        if (!data.found) message("This session has ended or does not exist.", true);
        else {
          expiresAt = Date.now() + data.expires_in_seconds * 1000;
          showSession(data);
          countdownTimer = setInterval(function () {
            var left = Math.max(0, Math.round((expiresAt - Date.now()) / 1000));
            var el = $("countdown-val"); if (el) el.textContent = left + " s";
            if (left <= 0) { stopCountdown(); message("This session has ended.", true); }
          }, 1000);
        }
      }
    } catch (e) { message("Could not reach the server. Check your connection.", true); }
    btn.disabled = false;
  }

  // ── connection test ──
  function probeWS() {
    return new Promise(function (resolve) {
      try {
        var ws = new WebSocket(WS + "/ws/PROBEX/sender");
        var t = setTimeout(function () { try { ws.close(); } catch (e) {} resolve(false); }, 3000);
        ws.onopen = function () { clearTimeout(t); ws.close(); resolve(true); };
        ws.onclose = function (e) { clearTimeout(t); resolve(e.code !== 1006); };   // closed by the server = reachable (the probe key is not valid)
        ws.onerror = function () { clearTimeout(t); resolve(false); };
      } catch (e) { resolve(false); }
    });
  }
  async function runTest() {
    var btn = $("test-btn"), out = $("test-result");
    btn.disabled = true; out.classList.remove("hidden");
    out.innerHTML = '<div class="result-msg">Testing…</div>';
    var rows = [];
    var https = location.protocol === "https:";
    rows.push(["Secure connection (HTTPS)", https ? "Yes" : "No", https ? "ok" : "warn"]);
    var latency = null, ok = false;
    try { var t0 = performance.now(); var r = await fetch(BASE + "/health", { cache: "no-store" }); latency = Math.round(performance.now() - t0); ok = r.ok; } catch (e) {}
    if (ok) { rows.push(["Server reachable", "Yes", "ok"]); rows.push(["Response time", latency + " ms", latency < 150 ? "ok" : latency < 400 ? "warn" : "err"]); }
    else rows.push(["Server reachable", "No", "err"]);
    var ws = await probeWS();
    rows.push(["Live connection (WebSocket)", ws ? "Yes" : "No", ws ? "ok" : "err"]);
    out.innerHTML = rows.map(function (r) { return '<div class="row"><span>' + esc(r[0]) + '</span><span class="val ' + r[2] + '">' + esc(r[1]) + "</span></div>"; }).join("");
    btn.disabled = false;
  }

  document.addEventListener("DOMContentLoaded", function () {
    $("check-btn").addEventListener("click", checkSession);
    $("key-input").addEventListener("keydown", function (e) { if (e.key === "Enter") checkSession(); });
    $("test-btn").addEventListener("click", runTest);
    fetchHealth();
    setInterval(fetchHealth, 30000);
  });
})();
