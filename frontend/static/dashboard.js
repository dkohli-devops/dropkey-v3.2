/* DropKey — admin dashboard (/dashboard)  [STEP20c]
   Moved out of dashboard.html: no inline script, no inline handlers, no inline styles (sizes are set through element.style).
   Sign-in: the METRICS_TOKEN is checked by the server (/metrics, /admin/ping). It is kept in this tab's sessionStorage only
   (gone when the tab closes; at most 8 hours), no longer in localStorage. Every value that comes from the server is escaped. */
(function () {
  "use strict";
  var TOKEN_EXPIRY_MS = 8 * 60 * 60 * 1000, MAX_ATTEMPTS = 5, LOCKOUT_MS = 10 * 60 * 1000, ATTEMPT_WINDOW_MS = 10 * 60 * 1000;
  var AUTH_KEY = "dk_auth", TRY_KEY = "dk_login_attempts";
  var S = fresh();
  function fresh() { return { baseUrl: "", token: "", autoRefresh: true, refreshTimer: null, lastData: null, prevData: null, activity: [], chartHistory: [] }; }
  var $ = function (id) { return document.getElementById(id); };
  function esc(s) { return String(s == null ? "" : s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;"); }
  function show(id, on) { var el = $(id); if (el) el.classList.toggle("hidden", !on); }
  function num(v) { return (v || 0).toLocaleString(); }
  // sizes that depend on data: written as data-h / data-w in the markup, applied here (no style attribute in HTML)
  function applySizes(root) {
    root.querySelectorAll("[data-h]").forEach(function (e) { e.style.height = e.getAttribute("data-h") + "px"; });
    root.querySelectorAll("[data-w]").forEach(function (e) { e.style.width = e.getAttribute("data-w") + "%"; });
  }

  // ── stored sign-in (this tab only) ──
  try { localStorage.removeItem(AUTH_KEY); } catch (e) {}   // an old copy from before Step 20c
  function saveAuth(baseUrl, token) { try { sessionStorage.setItem(AUTH_KEY, JSON.stringify({ baseUrl: baseUrl, token: token, storedAt: Date.now() })); } catch (e) {} }
  function loadAuth() { try { var v = sessionStorage.getItem(AUTH_KEY); return v ? JSON.parse(v) : null; } catch (e) { return null; } }
  function clearAuth() { try { sessionStorage.removeItem(AUTH_KEY); } catch (e) {} }

  // ── failed attempts and lockout (the server's own rate limit is the real protection) ──
  function tries() { try { return JSON.parse(sessionStorage.getItem(TRY_KEY) || '{"count":0,"firstAt":0,"lockedUntil":0}'); } catch (e) { return { count: 0, firstAt: 0, lockedUntil: 0 }; } }
  function saveTries(s) { try { sessionStorage.setItem(TRY_KEY, JSON.stringify(s)); } catch (e) {} }
  function resetTries() { try { sessionStorage.removeItem(TRY_KEY); } catch (e) {} }
  function locked() { return tries().lockedUntil > Date.now(); }
  function recordFail() {
    var now = Date.now(), s = tries();
    if (s.firstAt > 0 && now - s.firstAt > ATTEMPT_WINDOW_MS) { s.count = 0; s.firstAt = 0; s.lockedUntil = 0; }
    if (s.count === 0) s.firstAt = now;
    s.count++;
    if (s.count >= MAX_ATTEMPTS) s.lockedUntil = now + LOCKOUT_MS;
    saveTries(s); return s;
  }
  var lockTimer = null;
  function startLockout() {
    var s = tries(); if (!s.lockedUntil) return;
    $("login-btn").disabled = true; show("login-err", false);
    if (lockTimer) clearInterval(lockTimer);
    var tick = function () {
      var left = Math.max(0, Math.ceil((s.lockedUntil - Date.now()) / 1000));
      show("login-lockout", true); $("login-lockout").textContent = "Too many failed attempts. Try again in " + left + " s.";
      if (left <= 0) { clearInterval(lockTimer); lockTimer = null; resetTries(); $("login-btn").disabled = false; show("login-lockout", false); }
    };
    tick(); lockTimer = setInterval(tick, 1000);
  }
  function loginErr(msg) { $("login-err").textContent = msg; show("login-err", true); }

  // ── API ──
  async function apiFetch(path) {
    var r = await fetch(S.baseUrl + path, { headers: { "Authorization": "Bearer " + S.token }, cache: "no-store" });
    if (r.status === 401 || r.status === 403) throw new Error("Unauthorized");
    if (!r.ok) throw new Error("HTTP " + r.status);
    var type = r.headers.get("content-type") || "";
    if (type.indexOf("json") < 0) throw new Error("the server did not answer with data (is " + path + " passed to the backend by nginx?)");
    return r.json();
  }
  async function apiText(path) {
    var r = await fetch(S.baseUrl + path, { headers: { "Authorization": "Bearer " + S.token }, cache: "no-store" });
    if (!r.ok) throw new Error("HTTP " + r.status);
    var t = await r.text();
    if (/^\s*<!doctype html/i.test(t)) throw new Error("got a web page instead of metrics (is " + path + " passed to the backend by nginx?)");
    return t;
  }
  async function apiRaw(path) { var r = await fetch(S.baseUrl + path, { cache: "no-store" }); if (!r.ok) throw new Error("HTTP " + r.status); return r.json(); }

  // ── sign in / out ──
  function openApp() {
    show("login-screen", false); show("app", true); show("admin-nav", true);
    apiFetch("/metrics").then(function (d) { processData(d); renderAll(); status(true); }).catch(function (e) { status(false); showError("Could not load the metrics: " + e.message); });
    startAutoRefresh(); fetchHealth(); fetchReady();
  }
  async function doLogin() {
    if (locked()) { startLockout(); return; }
    var url = $("login-url").value.trim().replace(/\/$/, ""), token = $("login-token").value.trim();
    if (!url || !token) { loginErr("Fill in both fields."); return; }
    var s = tries(), delay = s.count === 0 ? 0 : Math.min(4000, 500 * Math.pow(2, s.count - 1));
    if (delay) await new Promise(function (r) { setTimeout(r, delay); });
    S.baseUrl = url; S.token = token;
    try {
      var r = await fetch(url + "/admin/ping", { headers: { "Authorization": "Bearer " + token }, cache: "no-store" });
      if (!r.ok) throw new Error("HTTP " + r.status);
      resetTries(); saveAuth(url, token); $("login-token").value = ""; show("login-err", false);
      openApp();
    } catch (e) {
      var st = recordFail(); S.baseUrl = ""; S.token = ""; clearAuth();
      if (st.lockedUntil > Date.now()) startLockout();
      else { var left = MAX_ATTEMPTS - st.count; loginErr("Wrong token or server not reachable" + (left > 0 ? " (" + left + " attempt" + (left === 1 ? "" : "s") + " left)." : ".")); }
    }
  }
  function signOut(clearTries) {
    clearAuth(); if (clearTries) resetTries();
    if (S.refreshTimer) clearInterval(S.refreshTimer);
    disconnectLogs();
    S = fresh();
    show("app", false); show("admin-nav", false); show("login-screen", true);
    $("login-token").value = ""; show("login-err", false); show("login-lockout", false);
  }

  // ── data ──
  function processData(d) {
    S.prevData = S.lastData; S.lastData = d;
    S.chartHistory.push({ success: d.transfer_success_total || 0, fail: d.transfer_failure_total || 0, ts: Date.now() });
    if (S.chartHistory.length > 12) S.chartHistory.shift();
    var p = S.prevData; if (!p) return;
    var now = new Date().toLocaleTimeString();
    var delta = function (k) { return (d[k] || 0) - (p[k] || 0); };
    var ok = delta("transfer_success_total"), bad = delta("transfer_failure_total"), retry = delta("chunk_retry_total"), made = delta("session_created_total"), gone = delta("session_expired_total");
    if (ok > 0) addAct(ok + " transfer" + (ok > 1 ? "s" : "") + " completed", "ok", now);
    if (bad > 0) addAct(bad + " transfer" + (bad > 1 ? "s" : "") + " failed", "err", now);
    if (retry > 0) addAct(retry + " chunk retries (hash mismatch)", "warn", now);
    if (made > 0) addAct(made + " new session" + (made > 1 ? "s" : ""), "info", now);
    if (gone > 0) addAct(gone + " session" + (gone > 1 ? "s" : "") + " expired", "muted", now);
  }
  function addAct(text, cls, time) { S.activity.unshift({ text: text, cls: cls, time: time }); if (S.activity.length > 20) S.activity.pop(); }

  async function fetchAll() {
    try { var d = await apiFetch("/metrics"); processData(d); renderAll(); status(true); }
    catch (e) { status(false); showError("Could not load the metrics: " + e.message); }
    var panel = activePanel();
    if (panel === "monitoring") { fetchHealth(); fetchReady(); }
    if (panel === "prometheus") fetchPrometheus();
  }
  async function fetchHealth() {
    try { renderHealth(await apiRaw("/health")); }
    catch (e) { $("health-section").innerHTML = '<p class="msg err">/health not reachable: ' + esc(e.message) + "</p>"; }
  }
  async function fetchReady() {
    try { renderReady(await apiRaw("/ready")); }
    catch (e) { $("ready-section").innerHTML = '<p class="msg err">/ready not reachable: ' + esc(e.message) + "</p>"; }
  }
  async function fetchPrometheus() {
    var el = $("prom-output");
    try { el.innerHTML = colorize(await apiText("/metrics/prometheus")); }
    catch (e) { el.innerHTML = '<span class="err">' + esc(e.message) + "</span>"; }
  }

  // ── render ──
  function renderAll() {
    var d = S.lastData; if (!d) return;
    hideError(); stamp();
    renderOverviewTiles(d); renderChart(); renderSession(d);
    renderLatency("latency-section", d.latency_transfer_ms, 60000); renderLatency("conn-latency-section", d.latency_connect_ms, 5000);
    renderActivity(); renderMonTiles(d); renderGauge(d); renderRate(d); renderRaw(d);
  }
  function tile(label, value, sub, cls) {
    return '<div class="tile ' + (cls || "") + '"><span class="tile-lbl">' + esc(label) + '</span><span class="tile-val">' + esc(value) + '</span><span class="tile-sub">' + esc(sub) + "</span></div>";
  }
  function renderOverviewTiles(d) {
    var rate = d.transfer_success_rate != null ? (d.transfer_success_rate * 100).toFixed(1) + "%" : "N/A";
    $("admin-stats").innerHTML =
      tile("Active sessions", d.active_sessions || 0, (d.backend || "memory") + " store", "t-info") +
      tile("Transfers", num(d.transfer_success_total), num(d.transfer_failure_total) + " failed", "t-ok") +
      tile("Success rate", rate, "last " + fmtWindow(d.window_seconds), "t-warn") +
      tile("Data moved", "Not measured", "files go device to device", "t-violet") +   // [STEP23] the server never sees file sizes
      tile("Sessions created", num(d.session_created_total), num(d.session_expired_total) + " expired", "t-ok") +
      tile("Running for", fmtUptime(d.uptime_seconds || 0), "server uptime", "t-info") +
      tile("Chunk retries", num(d.chunk_retry_total), "hash mismatches", (d.chunk_retry_total || 0) > 0 ? "t-err" : "t-ok") +
      tile("Rate", (d.transfers_per_minute || 0).toFixed(2), "transfers per minute", "t-info");
  }
  function renderChart() {
    var el = $("transfer-chart"), h = S.chartHistory;
    if (h.length < 2) { el.innerHTML = '<p class="msg">Collecting data. The chart appears after a few refreshes.</p>'; return; }
    var bars = [];
    for (var i = 1; i < h.length; i++) bars.push({ s: Math.max(0, h[i].success - h[i - 1].success), f: Math.max(0, h[i].fail - h[i - 1].fail), label: new Date(h[i].ts).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }) });
    var max = Math.max.apply(null, bars.map(function (b) { return b.s + b.f; }).concat([1])), H = 130;
    el.innerHTML = bars.map(function (b, i) {
      return '<div class="bar-col" title="' + esc(b.s + " ok, " + b.f + " failed at " + b.label) + '">' +
        (b.f > 0 ? '<div class="bar fail" data-h="' + Math.round(b.f / max * H) + '"></div>' : "") +
        (b.s > 0 ? '<div class="bar ok" data-h="' + Math.round(b.s / max * H) + '"></div>' : "") +
        (b.s === 0 && b.f === 0 ? '<div class="bar zero"></div>' : "") +
        '<span class="bar-x">' + (i === 0 || i === bars.length - 1 ? esc(b.label) : "") + "</span></div>";
    }).join("");
    applySizes(el);
  }
  function row(k, v) { return '<div class="row"><span>' + esc(k) + '</span><span class="val">' + v + "</span></div>"; }
  function badge(text, cls) { return '<span class="pill ' + cls + '">' + esc(text) + "</span>"; }
  function renderSession(d) {
    var pct = d.total_created > 0 ? Math.min(100, (d.active_sessions || 0) / Math.max(d.total_created, 1) * 100).toFixed(0) : 0;
    var el = $("session-info");
    el.innerHTML = '<div class="rows">' +
      row("Store", badge(d.backend || "memory", d.backend === "redis" ? "ok" : "warn")) + row("Active sessions", esc(d.active_sessions || 0)) +
      row("Created", esc(num(d.total_created))) + row("Completed", esc(num(d.total_completed))) + row("Expired", esc(num(d.total_expired))) +
      row("Running for", esc(fmtUptime(d.uptime_seconds || 0))) + "</div>" +
      '<div class="meter"><div class="meter-head"><span>Session load</span><span>' + esc(d.active_sessions || 0) + ' active</span></div><div class="meter-track"><div class="meter-fill" data-w="' + pct + '"></div></div></div>';
    applySizes(el);
  }
  function renderLatency(id, lat, maxMs) {
    var el = $(id);
    if (!lat || lat.count === 0) { el.innerHTML = '<p class="msg">No data yet, waiting for transfers.</p>'; return; }
    el.innerHTML = [["P50", lat.p50, "p50"], ["P95", lat.p95, "p95"], ["P99", lat.p99, "p99"]].map(function (r) {
      return '<div class="lat-row ' + r[2] + '"><span class="lat-pct">' + r[0] + '</span><div class="lat-track"><div class="lat-fill" data-w="' + Math.min(100, (r[1] || 0) / maxMs * 100).toFixed(1) + '"></div></div><span class="lat-val">' + esc(r[1] != null ? fmtMs(r[1]) : "N/A") + "</span></div>";
    }).join("") + '<p class="msg">' + esc(lat.count) + " samples</p>";
    applySizes(el);
  }
  function renderActivity() {
    var el = $("activity-feed");
    if (!S.activity.length) { el.innerHTML = '<p class="msg">No activity yet. New events show up here between refreshes.</p>'; return; }
    el.innerHTML = S.activity.slice(0, 8).map(function (a) { return '<div class="act ' + a.cls + '"><span class="act-dot"></span><div><div class="act-text">' + esc(a.text) + '</div><div class="act-time">' + esc(a.time) + "</div></div></div>"; }).join("");
  }
  function renderMonTiles(d) {
    var ok = d.success_in_window || 0, bad = d.failure_in_window || 0, w = fmtWindow(d.window_seconds);
    $("mon-stats").innerHTML = tile("Active now", d.active_sessions || 0, "live sessions", "t-info") + tile("Succeeded", ok, "last " + w, "t-ok") +
      tile("Failed", bad, "last " + w, bad > 0 ? "t-err" : "t-ok") + tile("In window", d.transfers_in_window || 0, (d.transfers_per_minute || 0).toFixed(2) + " per minute", "t-info");
  }
  function renderHealth(d) {
    var ok = d.status === "ok";
    $("health-section").innerHTML = '<div class="rows">' + row("Status", badge(ok ? "OK" : "Down", ok ? "ok" : "err")) + row("Version", esc(d.version || "—")) +
      row("Active sessions", esc(d.active_sessions != null ? d.active_sessions : "—")) + row("Store", badge(d.backend || "—", d.backend === "redis" ? "ok" : "warn")) +
      row("Server time", esc(d.ts ? new Date(d.ts * 1000).toLocaleTimeString() : "—")) + "</div>";
  }
  function renderReady(d) {
    var ok = d.ready === true;
    $("ready-section").innerHTML = '<div class="rows">' + row("Ready", badge(ok ? "Ready" : "Not ready", ok ? "ok" : "err")) + row("Store", badge(d.backend || "—", d.backend === "redis" ? "ok" : "warn")) +
      (d.reason ? row("Reason", '<span class="err">' + esc(d.reason) + "</span>") : "") + "</div>";
  }
  function renderGauge(d) {
    var el = $("success-gauge");
    if (d.transfer_success_rate == null) { el.innerHTML = '<p class="msg">No transfers in this window yet.</p>'; return; }
    var rate = d.transfer_success_rate * 100, cls = rate >= 95 ? "ok" : rate >= 80 ? "warn" : "err";
    var ang = rate / 100 * 180, rad = (ang - 90) * Math.PI / 180, ex = 80 + 60 * Math.cos(rad), ey = 80 + 60 * Math.sin(rad);
    el.innerHTML = '<svg class="gauge ' + cls + '" viewBox="0 0 160 92" width="220" role="img" aria-label="Success rate ' + rate.toFixed(1) + ' percent">' +
      '<path class="g-track" d="M20,80 A60,60 0 0,1 140,80"/><path class="g-fill" d="M20,80 A60,60 0 0,1 ' + ex.toFixed(1) + "," + ey.toFixed(1) + '"/>' +
      '<text class="g-num" x="80" y="72" text-anchor="middle">' + rate.toFixed(1) + '%</text><text class="g-lbl" x="80" y="88" text-anchor="middle">success rate</text></svg>' +
      '<p class="msg">' + esc((d.success_in_window || 0) + " ok / " + (d.failure_in_window || 0) + " failed in the last " + fmtWindow(d.window_seconds)) + "</p>";
  }
  function renderRate(d) {
    var r = d.chunk_retry_total || 0;
    $("ratelimit-section").innerHTML = '<div class="rows">' + row("Counter", badge("Redis (atomic)", "na")) + row("If Redis is down", "in-process") +
      row("Chunk retries", '<span class="' + (r > 0 ? "warn" : "ok") + '">' + esc(num(r)) + "</span>") + row("Sessions expired", esc(num(d.session_expired_total))) + "</div>";
  }
  function renderRaw(d) {
    $("raw-metrics").innerHTML = Object.keys(d).filter(function (k) { return k.indexOf("latency") !== 0 && k !== "backend"; }).map(function (k) {
      var v = d[k], disp = v === null ? '<span class="muted">null</span>' : typeof v === "number" ? esc(v.toLocaleString()) : esc(JSON.stringify(v));
      return row(k, disp);
    }).join("");
  }
  function colorize(text) {
    return text.split("\n").map(function (line) {
      if (line.indexOf("# HELP") === 0 || line.indexOf("# TYPE") === 0) return '<span class="prom-comment">' + esc(line) + "</span>";
      if (!line.trim()) return "";
      var m = line.match(/^([^\s{]+)(\{[^}]*\})?\s+(.+)$/);
      return m ? '<span class="prom-metric">' + esc(m[1]) + "</span>" + (m[2] ? '<span class="prom-labels">' + esc(m[2]) + "</span>" : "") + '  <span class="prom-value">' + esc(m[3]) + "</span>" : esc(line);
    }).join("\n");
  }

  // ── tabs ──
  var TITLES = { admin: "Overview", monitoring: "Monitoring", prometheus: "Prometheus", logs: "Live logs" };
  function activePanel() { var p = document.querySelector(".panel.active"); return p ? p.id.replace("panel-", "") : "admin"; }
  function showPanel(name) {
    if (!TITLES[name]) return;
    document.querySelectorAll(".panel").forEach(function (p) { p.classList.toggle("active", p.id === "panel-" + name); });
    document.querySelectorAll("[data-panel]").forEach(function (b) { if (b.getAttribute("data-panel") === name) b.setAttribute("aria-current", "page"); else b.removeAttribute("aria-current"); });
    $("page-title").textContent = TITLES[name];
    if (name === "monitoring") { fetchHealth(); fetchReady(); }
    if (name === "prometheus") fetchPrometheus();
    if (name === "admin") renderAll();
    if (name === "logs") connectLogs();
  }
  function startAutoRefresh() { clearInterval(S.refreshTimer); if (S.autoRefresh) S.refreshTimer = setInterval(fetchAll, 10000); }
  function status(ok) { var p = $("conn-pill"); p.className = "pill " + (ok ? "ok" : "err"); p.textContent = ok ? "Connected" : "Error"; }
  function stamp() { $("topbar-update").textContent = "Updated " + new Date().toLocaleTimeString(); }
  function showError(msg) { $("error-banner").textContent = msg; show("error-banner", true); }
  function hideError() { show("error-banner", false); }

  // ── formatters ──
  function fmtBytes(b) { if (!b) return "0 B"; var u = ["B", "KB", "MB", "GB", "TB"], i = Math.floor(Math.log(b) / Math.log(1024)); return (b / Math.pow(1024, i)).toFixed(2) + " " + u[i]; }
  function fmtUptime(s) { if (s < 60) return s + " s"; if (s < 3600) return Math.floor(s / 60) + "m " + (s % 60) + "s"; var d = Math.floor(s / 86400), h = Math.floor((s % 86400) / 3600), m = Math.floor((s % 3600) / 60); return d > 0 ? d + "d " + h + "h" : h + "h " + m + "m"; }
  function fmtMs(ms) { if (ms == null) return "N/A"; if (ms < 1000) return ms.toFixed(0) + " ms"; if (ms < 60000) return (ms / 1000).toFixed(1) + " s"; return (ms / 60000).toFixed(1) + " min"; }
  function fmtWindow(s) { if (!s) return "?"; if (s < 60) return s + " s"; if (s < 3600) return (s / 60).toFixed(0) + " min"; return (s / 3600).toFixed(0) + " h"; }

  // ── live logs (fetch + stream, so the token travels in the Authorization header) ──
  var logBuf = [], logFilter = "ALL", logSearch = "", logCtl = null, logTimer = null, logOn = false, autoScroll = true;
  function sse(text, cls) { var el = $("sse-status"); el.textContent = text; el.className = "pill " + cls; }
  async function connectLogs() {
    if (logOn) return;
    if (logCtl) logCtl.abort();
    logCtl = new AbortController(); logOn = true; sse("Connecting…", "na");
    try {
      var resp = await fetch((S.baseUrl || location.origin) + "/admin/logs", { headers: S.token ? { "Authorization": "Bearer " + S.token } : {}, signal: logCtl.signal });
      if (!resp.ok) { sse("Refused (" + resp.status + ")", "err"); logOn = false; return; }
      sse("Live", "ok");
      var reader = resp.body.getReader(), dec = new TextDecoder(), buf = "";
      for (;;) {
        var part = await reader.read(); if (part.done) break;
        buf += dec.decode(part.value, { stream: true });
        var lines = buf.split("\n"); buf = lines.pop();
        lines.forEach(function (line) {
          if (line.indexOf("data: ") !== 0) return;
          try { var rec = JSON.parse(line.slice(6)); logBuf.push(rec); if (logBuf.length > 2000) logBuf.shift(); appendLog(rec); } catch (e) {}
        });
      }
    } catch (e) { if (e.name === "AbortError") return; sse("Reconnecting…", "warn"); }
    finally { logOn = false; }
    if (logCtl && !logCtl.signal.aborted) logTimer = setTimeout(connectLogs, 3000);
  }
  function disconnectLogs() { if (logCtl) { logCtl.abort(); logCtl = null; } if (logTimer) { clearTimeout(logTimer); logTimer = null; } logOn = false; }
  function matches(rec) {
    if (logFilter !== "ALL" && rec.level !== logFilter) return false;
    if (logSearch) { var hay = ((rec.msg || "") + " " + JSON.stringify(rec.extra || {})).toLowerCase(); if (hay.indexOf(logSearch.toLowerCase()) < 0) return false; }
    return true;
  }
  function appendLog(rec) {
    if (!matches(rec)) return;
    var el = $("log-stream"), ts = new Date(rec.ts * 1000).toISOString().replace("T", " ").slice(0, 19), eid = rec.extra && rec.extra.error_id ? String(rec.extra.error_id) : "";
    var line = document.createElement("div");
    line.className = "log-line ll-" + String(rec.level || "info").toLowerCase().replace(/[^a-z]/g, "");
    line.innerHTML = '<span class="log-ts">' + esc(ts) + '</span><span class="log-lvl">' + esc(String(rec.level || "INFO")) + '</span><span class="log-msg">' + esc(rec.msg || "") + "</span>" +
      (eid ? '<button type="button" class="log-eid" data-eid="' + esc(eid) + '" title="Show only lines with this code">' + esc(eid) + "</button>" : "") +
      (rec.extra && Object.keys(rec.extra).length ? '<span class="log-extra">' + esc(JSON.stringify(rec.extra)) + "</span>" : "");
    if (el.querySelector(".log-wait")) el.innerHTML = "";
    el.appendChild(line);
    if (autoScroll) el.scrollTop = el.scrollHeight;
    while (el.children.length > 600) el.removeChild(el.firstChild);
  }
  function rebuildLogs() { var el = $("log-stream"); el.innerHTML = ""; logBuf.forEach(appendLog); }
  function setFilter(level) { logFilter = level; document.querySelectorAll("[data-level]").forEach(function (b) { b.classList.toggle("active", b.getAttribute("data-level") === level); }); rebuildLogs(); }
  function downloadLogs() {
    var text = logBuf.map(function (r) { return new Date(r.ts * 1000).toISOString().replace("T", " ").slice(0, 19) + " " + String(r.level || "").padEnd(8) + " " + r.msg + " " + JSON.stringify(r.extra || {}); }).join("\n");
    var a = document.createElement("a"); a.href = URL.createObjectURL(new Blob([text], { type: "text/plain" })); a.download = "dropkey-logs-" + Date.now() + ".txt"; a.click();
    setTimeout(function () { URL.revokeObjectURL(a.href); }, 5000);
  }

  // ── wiring ──
  var ACTIONS = {
    login: doLogin, logout: function () { signOut(true); }, lock: function () { signOut(false); }, refresh: fetchAll,
    download: downloadLogs, clear: function () { logBuf = []; $("log-stream").innerHTML = ""; }
  };
  document.addEventListener("click", function (e) {
    var t = e.target.closest("[data-act],[data-panel],[data-level],[data-eid]"); if (!t) return;
    if (t.hasAttribute("data-panel")) showPanel(t.getAttribute("data-panel"));
    else if (t.hasAttribute("data-level")) setFilter(t.getAttribute("data-level"));
    else if (t.hasAttribute("data-eid")) { var v = t.getAttribute("data-eid"); $("log-search-box").value = v; logSearch = v; rebuildLogs(); }
    else { var f = ACTIONS[t.getAttribute("data-act")]; if (f) f(); }
  });
  document.addEventListener("DOMContentLoaded", async function () {
    var cfg = window.__DROPKEY_CONFIG__;
    $("login-url").value = cfg && cfg.backendHost ? "https://" + cfg.backendHost : location.origin;
    $("login-token").addEventListener("keydown", function (e) { if (e.key === "Enter") doLogin(); });
    $("login-url").addEventListener("keydown", function (e) { if (e.key === "Enter") doLogin(); });
    $("auto-toggle").addEventListener("change", function () { S.autoRefresh = this.checked; startAutoRefresh(); });
    $("log-search-box").addEventListener("input", function () { logSearch = this.value; rebuildLogs(); });
    var ls = $("log-stream"); ls.addEventListener("scroll", function () { autoScroll = ls.scrollTop + ls.clientHeight >= ls.scrollHeight - 40; });

    if (locked()) { startLockout(); return; }
    var a = loadAuth(); if (!a) return;
    if (Date.now() - a.storedAt > TOKEN_EXPIRY_MS) { clearAuth(); loginErr("Signed out after 8 hours. Sign in again."); return; }
    S.baseUrl = a.baseUrl; S.token = a.token;
    try {
      var r = await fetch(a.baseUrl + "/admin/ping", { headers: { "Authorization": "Bearer " + a.token }, cache: "no-store" });
      if (!r.ok) throw new Error("HTTP " + r.status);
      openApp();
    } catch (e) { clearAuth(); S.baseUrl = ""; S.token = ""; loginErr("The saved sign-in was refused (token changed?). Sign in again."); }
  });
})();
