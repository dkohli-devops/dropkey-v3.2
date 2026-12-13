/**
 * app.js v3.2 — DropKey Application Controller
 *
 * UPGRADES in this version:
 *   [UX-1] Overall progress bar — combined multi-file view with bytes, speed, ETA
 *   [UX-2] Detailed reconnect banner — attempt counter, countdown, "Progress saved" badge
 *   [UX-3] Network quality indicator — live speed-based quality display on net-badge
 *   [UX-4] Smooth progress — rAF throttling + rolling speed average (no flicker)
 *   [UX-5] Transfer complete — green success state + toast notification
 *   [UX-6] MAX_RETRIES failure card — clear actionable error with bytes-sent info
 *   [STEP7d] Two-way: the device that joined can send files too (the key owner has to accept them first), progress /
 *            rows / status are kept per direction, and the key owner can link up before it has any file.
 *
 * Previous hardening preserved:
 *   [W10] EXPECTED_BACKEND_HOST from /config.js runtime injection
 */
const App = (() => {

  // ── [W10] Backend URL with origin validation ───────────────────────────────
  // [W10 + W10b] EXPECTED_BACKEND_HOST — always non-empty in production.
  // Primary source: /config.js injects window.__DROPKEY_CONFIG__.backendHost at runtime.
  // Fallback: window.location.host (same-origin enforcement if /config.js fails).
  const _rawConfigHost = window.__DROPKEY_CONFIG__?.backendHost || "";

  // [W10b] Sanitize: strip protocol/path so includes() check can't be bypassed.
  const _sanitizeHost = (h) => {
    if (!h || typeof h !== "string") return "";
    const stripped = h.replace(/^https?:\/\//i, "").replace(/\/.*$/, "").trim();
    if (/[\s<>"'`]/.test(stripped)) return "";
    return stripped;
  };

  const _configHost   = _sanitizeHost(_rawConfigHost);
  const _locationHost = window.location.host;
  const _isLocal      = (window.location.hostname === "localhost" ||
                          window.location.hostname === "127.0.0.1");

  // Production: use injected config; fallback to same-origin (location.host).
  // Local dev: empty (validation skipped for localhost).
  const EXPECTED_BACKEND_HOST = _isLocal ? "" : (_configHost || _locationHost);

  const BACKEND = (() => {
    const loc   = window.location;
    const local = loc.hostname === "localhost" || loc.hostname === "127.0.0.1";
    const host  = local ? `${loc.hostname}:8000` : loc.host;
    const proto = loc.protocol === "https:" ? "https" : "http";
    const ws    = loc.protocol === "https:" ? "wss"   : "ws";
    return { http: `${proto}://${host}`, ws: `${ws}://${host}` };
  })();

  let _backendBlocked = false;

  (function _validateBackendOrigin() {
    const loc   = window.location;
    const local = loc.hostname === "localhost" || loc.hostname === "127.0.0.1";
    if (!local) {
      if (!BACKEND.http.startsWith("https://")) {
        _backendBlocked = true;
        _showFatalBanner(
          "Security error: DropKey must be served over HTTPS. " +
          "Refusing to connect to backend over an insecure connection."
        );
        return;
      }
      if (EXPECTED_BACKEND_HOST && !BACKEND.http.includes(EXPECTED_BACKEND_HOST)) {
        _backendBlocked = true;
        _showFatalBanner(
          "Security error: This page appears to be served from an unexpected origin. " +
          "All API calls have been blocked to prevent data exfiltration."
        );
        return;
      }
    }
  })();

  function _showFatalBanner(msg) {
    const banner = document.createElement("div");
    banner.id    = "fatal-error-banner";
    banner.style.cssText = [
      "position:fixed","top:0","left:0","right:0","z-index:99999",
      "background:#c0392b","color:#fff","font-family:monospace",
      "font-size:14px","padding:12px 16px","text-align:center",
      "border-bottom:2px solid #922b21",
    ].join(";");
    banner.textContent = "⛔ " + msg;
    const parent = document.body || document.documentElement;
    parent.insertBefore(banner, parent.firstChild);
  }

  async function _safeFetch(url, opts) {
    if (_backendBlocked) throw new Error("[W10] All API calls blocked — backend origin validation failed.");
    // [STEP7c-0] a request that never answers (bad mobile network) used to leave Generate Key / Connect dead until a refresh
    if (!(opts && opts.signal) && typeof AbortSignal !== "undefined" && AbortSignal.timeout) opts = Object.assign({}, opts, { signal: AbortSignal.timeout(15000) });
    return fetch(url, opts);
  }

  // [STEP7c-0] same for the speed probe (3 requests in a row without any timeout)
  function _detectNet() {
    return Promise.race([
      Optimizer.detectNetwork(BACKEND.http),
      new Promise(r => setTimeout(() => r({ quality: "fair", mbps: null, rtt: null, method: "default" }), 4000)),
    ]);
  }

  // ── Core State ───────────────────────────────────────────────────────────────
  let _role          = null;
  let _key           = null;
  let _ws            = null;
  let _iceServers    = [];
  let _netInfo       = null;
  let _timerInterval = null;
  let _timerStarted  = false;
  let _wsRetries     = 0;
  let _epoch         = 0;     // [STEP7c-0] bumped by reset(): async work started before "Back" must not touch the next session
  let _sk = "", _wsAttempt = 0, _wsTimer = null, _wsLastMsg = 0, _rtcStarted = false, _ecdhSig = "";   // [STEP7c-1] see _connectWS

  // ECDH
  let _ecdhReady   = false;
  let _ecdhPeerBuf = null;
  let _ecdhSent    = false;
  // [STEP11a] verification code (SAS): the pinned code of this device pair, what the user said about it, the handshake in progress
  let _sas = null;              // { code, pkS, pkR, changed } - kept while both public keys stay the same (a reconnect makes a new handshake, not a new code)
  let _sasVerified = false;     // this device's user tapped "Codes match" for the pinned pair
  let _sasReq = false;          // key owner: hold the files until the codes are confirmed
  let _hsKey = "", _hsConfirmed = false, _hsChain = Promise.resolve();   // handshake id (= the commit), message 4 seen, messages handled in order
  // [STEP11b] link secret: _ls = the one this session uses (key owner: made with the key; receiver: came with the link or QR code, or "" when the key was typed)
  let _ls = "", _linkKey = "", _linkSecret = "", _sasAuto = false;   // _linkKey/_linkSecret: what an opened link or scanned QR code brought, until Connect

  // Multi-file
  let _files        = [];
  let _pendingQueue = null;
  let _isPaused     = false;
  let _resumeFile   = 0;
  let _resumeChunk  = 0;

  // ── [UX-1] Overall Progress State ────────────────────────────────────────────
  // [STEP7d] Both devices can send now, so progress is kept per DIRECTION: "out" = the files THIS device sends,
  // "in" = the files it receives. (Before, "sender" and "receiver" were the only two roles and each had one direction.)
  const _newDir = () => ({
    totalBytes: 0, bytes: {}, completed: 0, totalCount: 0, start: 0,   // overall bar: sum of the file sizes, bytes so far per file, files done, files in the batch, time of the first byte
    speedBuf: [], last: null, raf: false,                              // [UX-4] speed smoothing, one DOM update per frame
    win: [], fwin: {}, rtAt: 0,                                        // [STEP10a] byte counts of the last few seconds (overall / per file), when the speed + ETA text was last written
    ok: new Set(), failed: new Set(), done: new Set(), started: new Set(),   // out: verified / given up on · in: delivered / failed / already counted in the total
  });
  let _D = { out: _newDir(), in: _newDir() };
  let _peerReady = false;           // receiver already joined? (remembered even if sender has no file yet)
  let _transferInitiated = false;   // the link to the other device has been set up by THIS (key owner's) page
  let _dlUrls = [];                 // [STEP7b] object URLs of received files (revoked on reset, so browser storage can be freed)
  const _SPEED_BUF_N = 6;           // rolling average over 6 samples ≈ 600ms
  const _RATE_WIN_MS = 8000;        // [STEP10a] speed and ETA are the average of the last 8 s

  // [STEP7d] two-way
  let _twoWay = false;              // the other device announced (on the DataChannel) that it can send and receive
  let _offerQ = [], _offerShown = null;   // (key owner) files the other device wants to send, waiting for the owner's answer
  let _gateLabel = "";              // (key owner) the device that was allowed, as it described itself
  let _backFiles = [];              // (joining device) the files it sends, in the order of the engine's queue
  const _act = { out: false, in: false };   // is a file moving in this direction? (the Wake Lock stays on while any is)

  // [UX-2] Reconnect banner countdown timer handle
  let _rcCountdownTimer = null;

  // ── Toast ─────────────────────────────────────────────────────────────────────
  let _toastTimer = null;
  function toast(msg, sev = "error", code = "") {
    const el = document.getElementById("toast");
    if (!el) return;
    el.innerHTML = (code ? `<b>[${code}]</b> ` : "") + _esc(msg);
    el.className = `toast toast-${sev}`;
    el.classList.remove("hidden");
    if (_toastTimer) clearTimeout(_toastTimer);
    if (sev !== "error") _toastTimer = setTimeout(() => el.classList.add("hidden"), 6000);
  }
  function clearToast() {
    const el = document.getElementById("toast");
    if (el) el.classList.add("hidden");
    if (_toastTimer) { clearTimeout(_toastTimer); _toastTimer = null; }
  }

  // ── DOM helpers ───────────────────────────────────────────────────────────────
  const $    = id => document.getElementById(id);
  const show = id => $(id) && $(id).classList.remove("hidden");
  const hide = id => $(id) && $(id).classList.add("hidden");
  const txt  = (id, t) => $(id) && ($(id).textContent = t);
  const html = (id, h) => $(id) && ($(id).innerHTML   = h);

  function showScreen(id) {
    document.querySelectorAll(".screen").forEach(s => s.classList.remove("active"));
    $(id) && $(id).classList.add("active");
  }
  function showStep(id) { $(id) && $(id).classList.remove("hidden"); }
  function hideStep(id) { $(id) && $(id).classList.add("hidden"); }

  // ── [STEP7d] What belongs to which direction ─────────────────────────────────────────────────────────────────────────
  // The page has four places where files show up. "p" is the prefix of the element ids in that place:
  //   key owner, sending     p = ""   rows fi-N      bar op-*   list send-file-list
  //   joining device, receiving  p = "r"  rows rfi-N     bar rop-*  list recv-file-list   (as before)
  //   joining device, sending    p = "x"  rows xfi-N     bar xop-*  list x-file-list      (new)
  //   key owner, receiving       p = "y"  rows yfi-N     bar yop-*  list y-file-list      (new)
  function _ctx(dir) {
    const owner = _role === "sender", out = dir === "out";
    const p = owner ? (out ? "" : "y") : (out ? "x" : "r");
    return {
      dir, p, op: p + "op",
      box:    p ? `${p}op-overall-progress` : "overall-progress",
      list:   owner ? (out ? "send-file-list" : "y-file-list") : (out ? "x-file-list" : "recv-file-list"),
      dl:     owner ? "y-download-list" : "download-list",
      dlStep: owner ? "step-incoming" : "step-downloads",
      status: owner ? (out ? "sender-status" : "y-status") : (out ? "x-status" : "recv-status"),
    };
  }

  function _rowHTML(p, i, name, sizeText) {
    return `<span class="file-name">${_esc(name)}</span>
      <span class="file-size">${_esc(sizeText || "")}</span>
      <div class="file-progress" id="${p}fp-${i}">
        <div class="prog-bar"><div class="prog-fill" id="${p}pfill-${i}"></div></div>
        <span class="prog-label" id="${p}plbl-${i}">0%</span>
        <span class="prog-speed" id="${p}pspd-${i}"></span>
        <span class="prog-int" id="${p}pint-${i}"></span>
      </div>`;
  }
  function _addRow(dir, i, name, sizeText) {
    const c = _ctx(dir), list = $(c.list);
    if (!list || $(`${c.p}fi-${i}`)) return;
    const div = document.createElement("div");
    div.className = "file-item"; div.id = `${c.p}fi-${i}`;
    div.innerHTML = _rowHTML(c.p, i, _safeName(name), sizeText);   // [STEP23] direction characters defused (shown as �)
    const r = dir === "in" ? _fileRisk(name) : "";
    if (r) {
      const w = document.createElement("p"); w.className = "file-warn"; w.textContent = _riskText(r);
      div.classList.add("file-risky"); div.insertBefore(w, div.querySelector(".file-progress"));
    }
    list.appendChild(div);
  }

  // [STEP7d] Is this session doing something that the key's countdown must not cut off? The countdown is only for a key nobody
  // has used. (The joining device never sets _transferInitiated, so when its countdown ran out in the middle of a transfer the
  // page reset itself and threw the received files away.)
  function _sessionInUse() {
    return _transferInitiated || _twoWay || WebRTC.linkOpen() || _D.in.totalCount > 0 || _D.out.totalCount > 0;
  }

  // ── Role Selection ────────────────────────────────────────────────────────────
  // [STEP10b] Once the receiver has been let in, the key card shrinks to "Receiver connected": the key, the link and the QR code stay
  // off the screen (shoulder-surfing, screen sharing, screenshots). "Show key" brings them back, for a receiver who has to come in again.
  function _setLive(on) {
    const el = $("step-sharekey"); if (!el) return;
    el.classList.toggle("live", !!on);
    el.classList.remove("reveal");
    txt("sharekey-title", on ? "Session" : "Share This Key");
    txt("key-reveal", "Show key");
    // The line above the cards kept saying "Receiver connected — waiting for its request…" (or the key's remaining time) for the whole transfer.
    const st = $("sender-status");
    if (on && st && /^(Receiver connected — waiting|Session active ·|Page reloaded — getting)/.test(st.textContent)) st.textContent = "";
  }
  function _toggleReveal() {
    const el = $("step-sharekey"); if (!el) return;
    txt("key-reveal", el.classList.toggle("reveal") ? "Hide key" : "Show key");
  }

  // [STEP10c] the QR code sits behind a button (it is closed again whenever a new code is drawn); the sidebar dot asks whether a session is open
  function _toggleQR() {
    const w = $("qr-wrap"); if (!w) return;
    const open = w.classList.toggle("open");
    txt("qr-toggle", open ? "Hide QR code" : "Show QR code");
    const b = $("qr-toggle"); if (b) b.setAttribute("aria-expanded", open ? "true" : "false");
  }

  function chooseSender()   { _role = "sender";   showScreen("scr-sender"); }
  function chooseReceiver() { _role = "receiver";  showScreen("scr-receiver"); }

  // ── Generate Key ───────────────────────────────────────────────────────────────
  async function generateKey() {
    const btn = $("btn-gen");
    if (btn) { btn.disabled = true; btn.textContent = "Generating…"; }
    clearToast();
    const ep = _epoch;   // [STEP7c-0]
    try {
      const res  = await _safeFetch(BACKEND.http + "/generate-key", { method: "POST" });
      const data = await res.json();
      if (!res.ok) throw new Error(data.detail || data.message || `HTTP ${res.status}`);
      if (ep !== _epoch) return;   // [STEP7c-0] Back was pressed while the key was being made: do not start a ghost session

      _key        = data.key;
      _ls = _newLinkSecret();   // [STEP11b]
      _sk = _newSecret(); _sessT = Date.now(); _lockTab("sender", _key); _ssSave();   // [STEP8a] saved at once: a reload from here on gets the same key back
      _iceServers = data.ice_servers || [];

      const remaining = Math.max(0, Math.round(data.expires_at_utc - data.server_time_utc));
      txt("key-display", _key);
      showStep("step-sharekey");
      showStep("step-files");
      hideStep("step-genkey");   // [STEP7e-1] a second "Generate Key" mid-session would orphan this one
      _startTimer(remaining);
      _renderQR(_key);
      _setupShare();   // [STEP7e-2]

      _netInfo = await _detectNet();
      if (ep !== _epoch) return;
      _updateNetBadge(_netInfo);

      await Crypto.generateKeypair();
      if (ep !== _epoch) return;
      _ecdhReady = true;
      if (_ecdhPeerBuf) {
        await _processEcdh(_ecdhPeerBuf);   // [STEP11a]
        _ecdhPeerBuf = null;
      }
      _connectWS("sender");   // [STEP8a] (_sk was made above, when the key was)
    } catch (e) {
      toast("Server error: " + e.message, "error", "CONNECT_FAILED");
    } finally {
      if (btn) { btn.disabled = false; btn.textContent = "Generate Key"; }
    }
  }

  function copyKey() {
    navigator.clipboard.writeText(_key || "").then(() => {
      const b = document.querySelector(".key-row .copy-btn");   // [STEP20a] was the first .copy-btn on the page (the hidden "Show key" button)
      if (b) { b.textContent = "Copied"; setTimeout(() => b.textContent = "Copy", 2000); }
    });
  }

  // ── QR Code ──────────────────────────────────────────────────────────────────
  function _renderQR(key) {
    // [STEP7e-1] dark-on-white with a quiet zone (the old green-on-dark QR is inverted and many scanners reject it);
    // shown as a tap-to-enlarge tile, with a full-screen version below for scanning across a table.
    const el = $("qr-canvas");
    if (!el || typeof QRCode === "undefined") return;
    el.innerHTML = "";
    new QRCode(el, {
      text: _shareUrl(), width: 168, height: 168,   // [STEP7e-2] the QR carries the link
      colorDark: "#000000", colorLight: "#ffffff",
      correctLevel: QRCode.CorrectLevel.M,
    });
    show("qr-wrap");
    const w = $("qr-wrap"); if (w) w.classList.remove("open");   // [STEP10c]
    txt("qr-toggle", "Show QR code");
    const t = $("qr-toggle"); if (t) t.setAttribute("aria-expanded", "false");
  }

  function showQRFull() {
    const box = $("qr-full-canvas");
    if (!_key || !box || typeof QRCode === "undefined") return;
    const size = Math.max(220, Math.min(560, Math.floor(Math.min(window.innerWidth, window.innerHeight) * 0.8) - 40));
    box.innerHTML = "";
    new QRCode(box, {
      text: _shareUrl(), width: size, height: size,
      colorDark: "#000000", colorLight: "#ffffff",
      correctLevel: QRCode.CorrectLevel.M,
    });
    txt("qr-full-key", _key);
    show("qr-full-wrap");
    document.body.classList.add("no-scroll");
  }

  function hideQRFull() {
    hide("qr-full-wrap");
    document.body.classList.remove("no-scroll");
    const box = $("qr-full-canvas");
    if (box) box.innerHTML = "";
  }

  // ── QR scanner (full screen) ─────────────────────────────────────────────────
  // [STEP7e-1] was: a 280px box whose Cancel button re-opened the scanner, never stopped the camera or the frame loop,
  // and put any QR text into the key box.
  const _KEY_RE = /^[A-HJ-NP-Z2-9]{8,16}$/;   // the alphabet the server accepts (no I, O, 0, 1)
  const _LS_RE  = /^[A-Za-z0-9_-]{22}$/;      // [STEP11b] the link secret: 16 random bytes, base64url
  let _scan = null;                            // { stream, raf, stopped } while the scanner is open

  // A bare key, or a link carrying it as  #k=KEY  (used by the share link of the next step). "" = not a DropKey code.
  function parseKey(data) {
    let s = String(data == null ? "" : data).trim();
    if (/^https?:\/\//i.test(s)) {
      const m = /[#?&]k=([A-Za-z0-9]+)/.exec(s);
      s = m ? m[1] : "";
    }
    s = s.toUpperCase();
    return _KEY_RE.test(s) ? s : "";
  }

  // [STEP11b] the link secret of a share link / QR code:  #k=KEY&s=SECRET  ("" when there is none or it is malformed)
  function parseSecret(data) {
    const s = String(data == null ? "" : data).trim();
    if (!/^https?:\/\//i.test(s)) return "";
    const m = /[#?&]s=([A-Za-z0-9_-]+)/.exec(s);
    return (m && _LS_RE.test(m[1])) ? m[1] : "";
  }

  function _scanMsg(t) { txt("scan-msg", t); }

  // [STEP14] The QR scanner library (jsQR, about 250 KB) is only needed when someone taps "Scan QR", so it is loaded from this site
  // at that moment instead of with every page view.
  let _jsqrP = null;
  function _needJsQR() {
    if (typeof jsQR !== "undefined") return Promise.resolve(true);
    if (!_jsqrP) _jsqrP = new Promise(res => {
      const s = document.createElement("script");
      s.src = "static/vendor/jsQR.js?v=1.4.0";
      s.onload  = () => res(typeof jsQR !== "undefined");
      s.onerror = () => { _jsqrP = null; res(false); };
      document.head.appendChild(s);
    });
    return _jsqrP;
  }

  async function scanQR() {
    if (_scan) return;
    const video = $("qr-video");
    if (!video || !$("qr-scan-wrap")) return;
    if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia) {
      toast("The camera is not available here (it needs HTTPS and a camera). Type the key instead.", "warn");
      return;
    }
    const s = _scan = { stream: null, raf: 0, stopped: false };
    const lib = _needJsQR();   // [STEP14] loads while the camera starts
    show("qr-scan-wrap");
    document.body.classList.add("no-scroll");
    _scanMsg("Starting camera…");
    try {
      const stream = await navigator.mediaDevices.getUserMedia({
        audio: false,
        video: { facingMode: { ideal: "environment" }, width: { ideal: 1280 }, height: { ideal: 720 } },
      });
      if (s.stopped) { stream.getTracks().forEach(t => t.stop()); return; }   // closed while the permission prompt was open
      s.stream = stream;
      video.srcObject = stream;
      try { await video.play(); } catch { }
      if (!(await lib)) { if (_scan === s) stopScan(); toast("The QR scanner could not be loaded. Type the key instead.", "warn"); return; }   // [STEP14]
      if (s.stopped) return;
      _scanMsg("Point the camera at the sender's QR code");
      const canvas = document.createElement("canvas");
      const ctx    = canvas.getContext("2d", { willReadFrequently: true });
      let last = 0;
      const tick = ts => {
        if (s.stopped) return;
        if (ts - last > 110 && video.readyState === video.HAVE_ENOUGH_DATA && video.videoWidth) {
          last = ts;
          const k = Math.min(1, 800 / video.videoWidth);
          canvas.width  = Math.round(video.videoWidth  * k);
          canvas.height = Math.round(video.videoHeight * k);
          ctx.drawImage(video, 0, 0, canvas.width, canvas.height);
          if (typeof jsQR !== "undefined") {
            const img  = ctx.getImageData(0, 0, canvas.width, canvas.height);
            const code = jsQR(img.data, img.width, img.height, { inversionAttempts: "attemptBoth" });
            if (code && code.data) {
              const key = parseKey(code.data);
              if (key) { _scanFound(key, s, parseSecret(code.data)); return; }   // [STEP11b]
              _scanMsg("That is not a DropKey QR code — try again");
            }
          }
        }
        s.raf = requestAnimationFrame(tick);
      };
      s.raf = requestAnimationFrame(tick);
    } catch (e) {
      if (_scan === s) stopScan();
      const denied = e && (e.name === "NotAllowedError" || e.name === "SecurityError");
      toast(denied
        ? "Camera permission was denied. Allow camera access for this site in your browser settings, or type the key."
        : "Could not start the camera. Type the key instead.", "warn");
    }
  }

  function _scanFound(key, s, secret) {
    s.stopped = true;                          // stop reading frames
    _linkKey = key; _linkSecret = secret || "";   // [STEP11b]
    const inp = $("recv-key-input");
    if (inp) inp.value = key;
    _scanMsg("✓ Key found — connecting…");
    try { if (navigator.vibrate) navigator.vibrate(60); } catch { }
    setTimeout(() => { if (_scan === s) { stopScan(); joinSession(); } }, 350);
  }

  function stopScan() {
    const s = _scan; _scan = null;
    if (s) {
      s.stopped = true;
      if (s.raf) cancelAnimationFrame(s.raf);
      if (s.stream) s.stream.getTracks().forEach(t => t.stop());
    }
    const video = $("qr-video");
    if (video) { try { video.pause(); } catch { } video.srcObject = null; }
    hide("qr-scan-wrap");
    document.body.classList.remove("no-scroll");
  }

  // ── File Selection ────────────────────────────────────────────────────────────
  function filesSelected(input) {
    const newFiles = Array.from(input.files || []);
    try { input.value = ""; } catch { }   // [STEP7c-0] otherwise choosing the SAME file again (typical when testing) fires no change event
    if (!newFiles.length) return;
    _addFiles(newFiles);
  }

  async function _addFiles(newFiles) {
    if (_capHit) { _capToast(); return; }   // [STEP13]
    let progs = 0;   // [STEP24]
    for (const f of newFiles) {
      const screen = await Optimizer.screenFile(f);
      if (!screen.safe) { toast(screen.reason, "error", "FILE_BLOCKED"); continue; }
      if (screen.program) progs++;
      _files.push({ file: f, blob: null, meta: null });
    }
    _renderFileList();
    if (progs) _progToast(progs);
    if (_peerReady && !_transferInitiated) _onBothReady();   // receiver was already waiting
  }

  function _renderFileList() {
    const list = $("file-list");
    if (!list) return;
    if (_files.length === 0) { list.innerHTML = ""; return; }
    list.innerHTML = _files.map((f, i) => `
      <div class="file-item" id="fi-${i}">
        <span class="file-name">${_esc(f.file.name)}</span>
        <span class="file-size">${_fmtBytes(f.file.size)}</span>
        <button class="file-remove" data-click="removeFile" data-arg="${i}">✕</button>
        <div class="file-progress hidden" id="fp-${i}">
          <div class="prog-bar"><div class="prog-fill" id="pfill-${i}"></div></div>
          <span class="prog-label" id="plbl-${i}">0%</span>
          <span class="prog-speed" id="pspd-${i}"></span>
          <span class="prog-int" id="pint-${i}"></span>
        </div>
      </div>`).join("");
    showStep("step-waitpeer");
    showStep("step-sendfiles");
  }


  // [STEP7d] Controls under "Transferring" for the key owner: with files, "Add More Files" + "Done Sending"; with none yet,
  // only "Add Files" (the link is up without any file: the other device may send first, or the owner adds files later).
  function _paintOwnerControls() {
    const ctrl = $("transfer-controls");
    if (!ctrl) return;
    const has = _files.length > 0;
    ctrl.innerHTML = `
        <label class="btn-secondary" for="more-file-input">
          ➕ ${has ? "Add More Files" : "Add Files"}
        </label>
        <input type="file" id="more-file-input" multiple hidden
               data-change="addMoreFiles"/>` + (has ? `
        <button class="btn-primary" data-click="doneAdding">
          ✅ Done Sending
        </button>` : "");
  }

  async function addMoreFiles(input) {
    const newFiles = Array.from(input.files || []);
    try { input.value = ""; } catch { }   // [STEP7c-0]
    if (!newFiles.length) return;
    const queue = [];
    const ep = _epoch;
    let progs = 0;   // [STEP24]
    for (const f of newFiles) {
      const screen = await Optimizer.screenFile(f);
      if (ep !== _epoch) return;
      if (!screen.safe) { toast(screen.reason, "error", "FILE_BLOCKED"); continue; }
      if (screen.program) progs++;
      try {
        const opt  = await Optimizer.optimize(f, _netInfo);
        if (ep !== _epoch) return;
        const meta = {   // [STEP7b] see _onBothReady: no up-front hash, encoding is passed on
          name: f.name, size: f.size,
          mimeType: opt.mime,
          wasCompressed: opt.wasCompressed,
          encoding: opt.encoding, compressionRatio: opt.compressionRatio,
        };
        queue.push({ blob: opt.blob, meta });
        _D.out.totalBytes += f.size;
        _D.out.totalCount += 1;
        _files.push({ file: f, blob: opt.blob, meta });
        _addRow("out", _files.length - 1, f.name, opt.decision);   // [STEP7a-2]
      } catch (e) {
        toast(`Blocked: ${e.message}`, "error", "FILE_BLOCKED");
      }
    }
    if (!queue.length) return;
    _unfinishBar("out");
    // [STEP12a] (the file list used to be announced to the server here: names, sizes, types. It goes to the other device only, over the encrypted channel.)
    WebRTC.appendQueue(queue);
    if (progs) _progToast(progs, queue.length); else toast(`${queue.length} file(s) added to queue`, "success");
  }
  // [STEP24] the sending side is told what the other side will see
  function _progToast(n, queued) {
    toast(`${queued ? queued + " file(s) added. " : ""}${n === 1 ? "One of them" : n + " of them"} can run code (a program or script): ` +
          "the other device sees a warning before it opens it.", "warn");
  }

  function doneAdding() {
    WebRTC.finalizeTransfer();   // → _onAllComplete()
  }

  function removeFile(i) {
    _files.splice(i, 1);
    _renderFileList();
  }

  window.addEventListener("DOMContentLoaded", () => {
    const dz = $("drop-zone");
    if (!dz) return;
    dz.addEventListener("dragover",  e => { e.preventDefault(); dz.classList.add("drag-over"); });
    dz.addEventListener("dragleave", () => dz.classList.remove("drag-over"));
    dz.addEventListener("drop", e => {
      e.preventDefault(); dz.classList.remove("drag-over");
      _addFiles(Array.from(e.dataTransfer.files));
    });
  });

  // ── [STEP7e-1] QR / scanner wiring (no inline handlers: also works under a strict CSP) ──
  window.addEventListener("DOMContentLoaded", () => {
    const on = (id, fn) => { const el = $(id); if (el) el.addEventListener("click", fn); };
    on("qr-open", showQRFull);
    on("qr-full-close", hideQRFull);
    on("scan-close", stopScan);
    on("scan-manual", () => { stopScan(); const i = $("recv-key-input"); if (i) i.focus(); });
    document.addEventListener("keydown", e => {
      if (e.key !== "Escape") return;
      if (_scan) stopScan();
      const qf = $("qr-full-wrap");
      if (qf && !qf.classList.contains("hidden")) hideQRFull();
    });
  });

  // ── [STEP7e-2] Share links, deep link, and the sender's Allow / Deny gate ───────────────────────────────
  // Gate: the SENDER's browser holds the files and decides when to send the offer, the file list and the keys, so that
  // is where the check lives. A receiver that joins sends  peer-hello {token, label}; nothing is sent to it until the
  // owner taps Allow. The token is a random id of that receiver page: the same page reconnecting is let back in
  // silently, a different page has to be approved (or refused) again.
  // The server relays whatever arrives in the receiver slot without saying who sent it, and a second page that knows the
  // key can take that slot over. So every message a receiver sends carries its token ("tok"), and the sender only acts on
  // receiver messages whose tok is the one it approved.
  const _TOKEN_RE = /^[A-Za-z0-9_-]{16,64}$/;
  let _myToken      = null;    // receiver: id of this page (sent in peer-hello)
  let _recvApproved = false;   // receiver: the sender has said yes
  let _gate = { approved: null, cand: null, hold: false };   // sender: approved token / who waits for a tap / no new offers while a newcomer is refused
  let _helloTimer = null, _approveTitle = null;

  function _wsJSON(o) { try { if (_ws && _ws.readyState === WebSocket.OPEN) _ws.send(JSON.stringify(o)); } catch { } }
  function _gateOk()  { return !!_gate.approved && !_gate.cand && !_gate.hold; }

  function _newToken() {
    const b = crypto.getRandomValues(new Uint8Array(16));
    return btoa(String.fromCharCode(...b)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }

  // What the receiver reports about itself ("Chrome on Android"). It is only a hint for the owner: anyone can lie here.
  function _deviceLabel() {
    const ua = navigator.userAgent || "";
    const os = /Android/i.test(ua) ? "Android" : /iPhone|iPad|iPod/i.test(ua) ? "iOS" : /Windows/i.test(ua) ? "Windows"
             : /CrOS/i.test(ua) ? "ChromeOS" : /Mac OS X|Macintosh/i.test(ua) ? "macOS" : /Linux/i.test(ua) ? "Linux" : "";
    const br = /Edg\//.test(ua) ? "Edge" : /OPR\/|Opera/.test(ua) ? "Opera" : /SamsungBrowser/.test(ua) ? "Samsung Internet"
             : /Firefox\/|FxiOS/.test(ua) ? "Firefox" : /Chrome\/|CriOS/.test(ua) ? "Chrome" : /Safari\//.test(ua) ? "Safari" : "Browser";
    return br + (os ? " on " + os : "");
  }
  function _cleanLabel(s) {
    return String(s == null ? "" : s).replace(/[^\w .()+\/-]/g, "").trim().slice(0, 48) || "Unknown device";
  }

  // ── receiver side ──
  function _tagSends(ws) {   // every JSON message this socket sends gets  tok: <this page's token>  (also the ones webrtc.js sends)
    const raw = ws.send.bind(ws);
    ws.send = function (d) {
      try { const o = JSON.parse(d); if (o && typeof o === "object" && !Array.isArray(o) && _myToken) { o.tok = _myToken; d = JSON.stringify(o); } } catch { }
      return raw(d);
    };
  }
  function _sendHello() {
    if (_role !== "receiver") return;
    if (!_myToken) _myToken = _newToken();
    _wsJSON({ type: "peer-hello", token: _myToken, label: _deviceLabel(), pid: _pid });   // [STEP8a] pid
  }
  function _onApproved(msg) {
    if (_role !== "receiver" || !msg || msg.token !== _myToken || _recvApproved) return;
    _recvApproved = true;
    hideStep("step-recv-key");   // [STEP10b] the key stayed on the screen, with a Connect button, for the whole transfer
    txt("recv-wait-title", "Approved — connecting…");
    txt("recv-status", "The sender approved your request. Waiting for the files…");
  }
  function _onDenied(msg) {
    if (_role !== "receiver") return;
    if (msg && msg.token && msg.token !== _myToken) return;
    reset();
    toast("The sender declined your request.", "error", "PEER_DENIED");
  }

  // ── sender side ──
  function _onPeerHello(msg) {
    if (_role !== "sender") return;
    const token = msg && msg.token;
    if (typeof token !== "string" || !_TOKEN_RE.test(token)) return;
    const label = _cleanLabel(msg.label);
    const pid = (typeof msg.pid === "string" && _TOKEN_RE.test(msg.pid)) ? msg.pid : null;   // [STEP8a] which load of its page this is
    clearTimeout(_helloTimer); _helloTimer = null;

    if (_gate.approved === token) {                       // the receiver we already approved (its socket reconnected)
      if (_gate.cand) { _gate.cand = null; _hideApprove(); }
      _gate.hold = false;
      _wsJSON({ type: "peer-approved", token });
      const again = !!(pid && _gate.pid && pid !== _gate.pid);   // [STEP8a] the receiver we approved, but on a new load of its page
      if (pid) _gate.pid = pid;
      if (again && _transferInitiated) _receiverRestarted();
      _onBothReady();
      return;
    }
    if (_gate.cand && _gate.cand.token === token) return; // already waiting for the owner's tap
    const live = !!_gate.approved && _transferInitiated;  // a transfer is running with somebody else
    if (_gate.approved && !live) { _gate.approved = null; _ssSave(); }   // approved page reloaded before anything was sent: ask again   [STEP8a]
    if (live) _gate.hold = true;                          // no new offer may go out (the server would route it to this newcomer)
    _gate.cand = { token, label, live, pid };
    _showApprove(label, live);
  }

  function _allow() {
    const c = _gate.cand;
    if (!c || c.live) return;
    _gate.approved = c.token; _gate.cand = null; _gate.hold = false;
    _gate.pid = c.pid || null; _ssSave();   // [STEP8a] remembered, so this device can reload without asking again
    _hideApprove();
    _wsJSON({ type: "peer-approved", token: c.token });
    _gateLabel = c.label;
    _onBothReady();   // [STEP7d] also without files: the link comes up, files can be added afterwards (or the other device sends first)
  }

  function _deny() {
    const c = _gate.cand;
    if (!c) return;
    _gate.cand = null;
    _hideApprove();
    _wsJSON({ type: "peer-denied", token: c.token });
    if (c.live) return;     // the running transfer carries on; the newcomer stays shut out (no tok = nothing it sends is used)
    setTimeout(() => {      // the key is spent on a refused device: end the session cleanly
      _endNow();   // [STEP13] the server forgets the key too
      toast("You denied the request, so the session was closed. Generate a new key to start again.", "warn");
    }, 250);
  }

  function _showApprove(label, live) {
    hideQRFull();
    txt("approve-label", label);
    txt("approve-title", live ? "Another device is trying to join" : "Someone entered your key");
    txt("approve-desc", live
      ? "A transfer is already running with the device you approved. This one (or the same device after a page reload) is NOT let in and receives nothing."
      : "A device is asking to receive files from you. Tap Allow only if you are expecting it — nothing is sent until you do. Deny closes this session and burns the key.");
    txt("approve-deny", live ? "Keep my transfer going" : "Deny");
    const al = $("approve-allow"); if (al) al.classList.toggle("hidden", !!live);
    show("approve-wrap");
    document.body.classList.add("no-scroll");
    if (_approveTitle === null) _approveTitle = document.title;
    document.title = "🔔 Approve request — DropKey";
    try { if (navigator.vibrate) navigator.vibrate([120, 60, 120]); } catch { }
    const d = $("approve-deny"); if (d) d.focus();       // the safe answer is the default one
  }
  function _hideApprove() {
    const w = $("approve-wrap");
    if (w && !w.classList.contains("hidden")) { hide("approve-wrap"); document.body.classList.remove("no-scroll"); }
    if (_approveTitle !== null) { document.title = _approveTitle; _approveTitle = null; }
  }

  // ── share links ──
  const _SHARE_TEXT = "I'm sending you files with DropKey (end-to-end encrypted). Open this link and tap Connect:";
  // The key sits after the #, which browsers never send to a server — so link-preview bots and server logs never see it.
  // [STEP11b] ...and so does the link secret (&s=): both devices use it to prove to each other that nobody sat in the middle of the handshake.
  function _shareUrl() { return location.origin + "/#k=" + (_key || "") + (_ls ? "&s=" + _ls : ""); }

  function _setupShare() {
    if (!_key) return;
    const url = _shareUrl();
    const set = (id, href) => { const a = $(id); if (a) a.setAttribute("href", href); };
    set("share-wa",   "https://wa.me/?text=" + encodeURIComponent(_SHARE_TEXT + "\n" + url));
    set("share-tg",   "https://t.me/share/url?url=" + encodeURIComponent(url) + "&text=" + encodeURIComponent(_SHARE_TEXT));
    set("share-mail", "mailto:?subject=" + encodeURIComponent("DropKey — files for you") +
                      "&body=" + encodeURIComponent(_SHARE_TEXT + "\n\n" + url + "\n\nThe link works once and expires quickly."));
    set("share-sms",  "sms:?&body=" + encodeURIComponent(_SHARE_TEXT + " " + url));
    if (navigator.share) show("share-native");
  }

  async function _copyText(t) {
    try { if (navigator.clipboard && window.isSecureContext) { await navigator.clipboard.writeText(t); return true; } } catch { }
    try {
      const ta = document.createElement("textarea");
      ta.value = t; ta.setAttribute("readonly", "");
      ta.style.cssText = "position:fixed;top:-1000px;opacity:0";
      document.body.appendChild(ta); ta.select();
      const ok = document.execCommand("copy"); ta.remove();
      return !!ok;
    } catch { return false; }
  }

  // ── opening a share link:  https://dropkey.org/#k=KEY  → key is filled in, the receiver still taps Connect ──
  // No auto-connect on purpose: mail scanners and some in-app browsers open links in a headless browser, and a
  // one-time key must not be burned by a robot.
  function _applyLinkKey() {
    const key = parseKey(location.href), sec = parseSecret(location.href);   // [STEP11b] read before the address bar is cleaned
    if (!key) return;
    try {
      const u = new URL(location.href);
      u.hash = ""; u.searchParams.delete("k");
      history.replaceState(null, "", u.pathname + u.search);   // the key does not stay in the address bar or history
    } catch { }
    if (_ws || _restoring || _role === "sender") return;                      // already in a session: just drop the key from the URL
    _linkKey = key; _linkSecret = sec;   // [STEP11b]
    if (_role !== "receiver") chooseReceiver();
    const inp = $("recv-key-input"); if (inp) inp.value = key;
    show("link-note");
    const btn = document.querySelector("#step-recv-key .btn-primary"); if (btn) btn.focus();
  }

  window.addEventListener("DOMContentLoaded", () => {
    const on = (id, fn) => { const el = $(id); if (el) el.addEventListener("click", fn); };
    on("approve-allow", _allow);
    on("approve-deny", _deny);
    on("sessbar-end", () => _showSess("confirm"));        // [STEP13]
    on("sessbar-close", () => reset());
    on("sess-keep", () => { _touch(); _hideSess(); });
    on("sess-end", () => { _hideSess(); _endBy("user"); });
    on("key-reveal", _toggleReveal);   // [STEP10b]
    on("qr-toggle", _toggleQR);        // [STEP10c]
    { const c = $("sas-req"); if (c) c.addEventListener("change", () => { _sasReq = c.checked; _ssSave(); _paintSas(); _applyHold(); }); }   // [STEP11a]
    document.querySelectorAll(".sas-ok").forEach(b => b.addEventListener("click", _sasConfirm));
    document.querySelectorAll(".sas-no").forEach(b => b.addEventListener("click", _sasMismatch));
    document.querySelectorAll(".sas-skip").forEach(b => b.addEventListener("click", _sasSkip));
    on("share-native", () => {
      if (navigator.share) navigator.share({ title: "DropKey", text: _SHARE_TEXT, url: _shareUrl() }).catch(() => { });
    });
    on("share-copy", async () => {
      const ok = await _copyText(_shareUrl());
      const b = $("share-copy");
      if (ok) {
        toast("Link copied", "success");
        if (b) { b.textContent = "✓ Copied"; b.classList.add("ok"); setTimeout(() => { b.textContent = "Copy link"; b.classList.remove("ok"); }, 2000); }
      } else {
        toast("Could not copy automatically — copy the key above and send that instead.", "warn");
      }
    });
    // the Allow/Deny box needs an explicit choice (no Esc shortcut) and keeps Tab inside it
    document.addEventListener("keydown", e => {
      const w = $("approve-wrap");
      if (!w || w.classList.contains("hidden")) return;
      if (e.key === "Escape") { e.preventDefault(); return; }
      if (e.key === "Tab") {
        const b = Array.from(w.querySelectorAll("button")).filter(x => !x.classList.contains("hidden"));
        if (!b.length) return;
        e.preventDefault();
        const i = b.indexOf(document.activeElement);
        b[(i + (e.shiftKey ? -1 : 1) + b.length) % b.length].focus();
      }
    });
    _startup();   // [STEP8a] was: _applyLinkKey();
  });
  window.addEventListener("hashchange", _applyLinkKey);
  window.addEventListener("DOMContentLoaded", () => { try { Sink.sweep(); } catch { } });   // [STEP7b] files an earlier page left in browser storage

  // ── [STEP7d] Key owner: Accept / Decline for files the other device wants to send ────────────────────────────────────
  // Same idea as the Allow / Deny gate, one step later: being allowed in lets the other device connect, it does NOT let it
  // put files on this device. Each offer (names + sizes) needs its own tap, and the safe answer (Decline) is the default.
  let _offerTitle = null;
  // names come from the other device: show them as plain text, and defuse the characters that make "report‮fdp.exe" look like a PDF
  function _safeName(n) { return String(n == null ? "" : n).replace(/[‪-‮⁦-⁩‎‏؜]/g, "�").slice(0, 255); }
  // [STEP23] Programs, scripts, installers, disk images and macro documents can change the device when opened. The receiving
  // side says so next to the name (offer list, file rows, download links). Only a warning: keeping the file is the user's call.
  const _RISKY_EXT = new Set(("exe msi msix msixbundle appx appxbundle msp com scr pif cpl dll sys bat cmd vbs vbe js jse wsf wsh " +
    "ps1 ps2 psm1 hta lnk url scf inf reg msc gadget application appref-ms jar apk xapk apks dmg pkg app deb rpm run sh bash zsh " +
    "command appimage iso img vhd vhdx docm dotm xlsm xltm xlam pptm potm ppam sldm").split(" "));
  function _fileRisk(n) {
    const s = String(n == null ? "" : n);
    if (/[‪-‮⁦-⁩‎‏؜]/.test(s)) return "hidden";   // direction characters: "report<RLO>fdp.exe" shows as "reportexe.pdf"
    const m = s.toLowerCase().replace(/[.\s]+$/, "").match(/\.([a-z0-9-]{1,14})$/);   // Windows drops trailing dots and spaces
    return m && _RISKY_EXT.has(m[1]) ? "program" : "";
  }
  function _riskText(kind) {
    return kind === "hidden" ? "Careful: this name hides its real ending. Open it only if you trust the sender."
                             : "Careful: this file can run code (a program, script or macros). Open it only if you trust the sender.";
  }
  // [STEP24] The receiving side is told FIRST: as soon as a file that can run code starts to arrive (or, for a renamed
  // program, as soon as its content shows it), a box at the top of the incoming list names it. Nothing is ever opened by
  // itself; saving and opening stay the user's call. The box lives inside the list, so it goes away with the list.
  const _riskSeen = new Map();
  function _riskAlert(dir, name, why) {
    const c = _ctx(dir), list = $(c.list);
    if (!list) return;
    const id = `${c.p}risk-alert`;
    let box = $(id);
    if (!box) {
      box = document.createElement("div"); box.id = id; box.className = "risk-alert"; box.setAttribute("role", "alert");
      list.insertBefore(box, list.firstChild); _riskSeen.set(id, []);
      toast(`Careful: "${_safeName(name)}" can run code. Open it only if you trust the sender.`, "warn");
    }
    const seen = _riskSeen.get(id) || [];
    const label = _safeName(name) + (why === "content" ? " (its content is a program)" : "");
    if (seen.includes(label)) return;
    seen.push(label); _riskSeen.set(id, seen);
    box.textContent = "";
    const t = document.createElement("strong"); t.textContent = "Heads-up: files that can run code";
    const m = document.createElement("span");
    m.textContent = `The other device is sending: ${seen.slice(0, 4).join(", ")}${seen.length > 4 ? ` and ${seen.length - 4} more` : ""}. ` +
      "Nothing is opened by itself. Open these only if you trust the sender.";
    box.append(t, m);
  }
  function _saveName(n) {   // the name the file is saved under: no direction or control characters
    return String(n == null ? "" : n).replace(/[‪-‮⁦-⁩‎‏؜\u0000-\u001f\u007f]/g, "").trim().slice(0, 255) || "file";
  }

  function _showNextOffer() {
    if (_offerShown || !_offerQ.length) return;
    const o = _offerShown = _offerQ.shift();
    hideQRFull();
    const total = o.files.reduce((a, f) => a + f.size, 0);
    txt("offer-title", o.files.length === 1 ? "The other device wants to send you a file" : `The other device wants to send you ${o.files.length} files`);
    const nRisky = o.files.filter(f => _fileRisk(f.name)).length;   // [STEP23]
    txt("offer-desc", `${_fmtBytes(total)} in total. Tap Accept only if you expect these files — nothing is saved on this device unless you do. They are encrypted, and checked with SHA-256 when they arrive.` +
      (nRisky ? " Marked files can run code (programs, scripts or macros)." : ""));
    txt("offer-label", _gateLabel || "The device you allowed");
    const ul = $("offer-list");
    if (ul) {
      ul.textContent = "";
      o.files.slice(0, 40).forEach(f => {
        const li = document.createElement("li");
        const a = document.createElement("span"); a.className = "on"; a.textContent = _safeName(f.name);
        const b = document.createElement("span"); b.className = "os"; b.textContent = _fmtBytes(f.size);
        const r = _fileRisk(f.name);   // [STEP23]
        if (r) { const w = document.createElement("span"); w.className = "ow"; w.textContent = r === "hidden" ? "hidden ending" : "program"; li.classList.add("risky"); li.append(a, w, b); }
        else li.append(a, b);
        ul.appendChild(li);
      });
      if (o.files.length > 40) { const li = document.createElement("li"); li.textContent = `… and ${o.files.length - 40} more`; ul.appendChild(li); }
    }
    show("offer-wrap");
    document.body.classList.add("no-scroll");
    if (_offerTitle === null) _offerTitle = document.title;
    document.title = "🔔 Files offered — DropKey";
    try { if (navigator.vibrate) navigator.vibrate([120, 60, 120]); } catch { }
    const d = $("offer-decline"); if (d) d.focus();   // the safe answer is the default one
  }

  function _hideOffer() {
    const w = $("offer-wrap");
    if (w && !w.classList.contains("hidden")) { hide("offer-wrap"); document.body.classList.remove("no-scroll"); }
    if (_offerTitle !== null) { document.title = _offerTitle; _offerTitle = null; }
  }

  function _answerOffer(accept) {
    const o = _offerShown;
    if (!o) return;
    _offerShown = null;
    _hideOffer();
    WebRTC.answerOffer(o.batch, !!accept);
    if (accept) {
      const d = _D.in;
      d.totalCount += o.files.length;
      d.totalBytes += o.files.reduce((a, f) => a + f.size, 0);
      _unfinishBar("in");
      _act.in = true; if (!_wlWanted) _wlAcquire();   // [STEP7c-2] files are on their way: keep the screen on from now (not only from the first byte)
      showStep("step-incoming");
      txt("y-status", `Accepted ${o.files.length} file${o.files.length !== 1 ? "s" : ""} — waiting for them to arrive…`);
      _updateOverallProgress("in", 0);
    } else {
      toast(`You declined ${o.files.length === 1 ? "the file" : o.files.length + " files"}.`, "info");
    }
    _showNextOffer();
  }

  window.addEventListener("DOMContentLoaded", () => {
    const on = (id, fn) => { const el = $(id); if (el) el.addEventListener("click", fn); };
    on("offer-accept", () => _answerOffer(true));
    on("offer-decline", () => _answerOffer(false));
    // like Allow / Deny: needs an explicit choice (no Esc shortcut) and keeps Tab inside the box
    document.addEventListener("keydown", e => {
      const w = $("offer-wrap");
      if (!w || w.classList.contains("hidden")) return;
      if (e.key === "Escape") { e.preventDefault(); return; }
      if (e.key === "Tab") {
        const b = Array.from(w.querySelectorAll("button")).filter(x => !x.classList.contains("hidden"));
        if (!b.length) return;
        e.preventDefault();
        const i = b.indexOf(document.activeElement);
        b[(i + (e.shiftKey ? -1 : 1) + b.length) % b.length].focus();
      }
    });
    // the joining device's "send files back" drop zone
    const bz = $("back-drop-zone");
    if (bz) {
      bz.addEventListener("dragover",  e => { e.preventDefault(); bz.classList.add("drag-over"); });
      bz.addEventListener("dragleave", () => bz.classList.remove("drag-over"));
      bz.addEventListener("drop", e => { e.preventDefault(); bz.classList.remove("drag-over"); _sendBackFiles(Array.from(e.dataTransfer.files)); });
    }
  });

  // ── [STEP8a] A page reload does not end the session ───────────────────────────────────────────────────────────────────
  // What makes a page "the same device" lives in its memory: the key, the per-device secret (_sk) and, for the receiver, its
  // token. A reload threw all of that away, and the server (rightly) turns away a stranger who merely knows the key.
  // Now the page keeps {key, role, sk, token} in sessionStorage — it belongs to THIS tab only, and the browser drops it when
  // the tab is closed — and after a reload the page comes back as the same device, by itself. Closing the tab still ends the
  // session for this device. Never stored: files or their contents, encryption keys (new for every connection), progress.
  // What a reload costs: the key owner's chosen files are gone (a browser cannot keep a File across a reload), and whatever
  // the receiver had received on the old page is gone from it, so a transfer that was running is sent again from the start.
  const _SS_KEY = "dk.session", _SS_MAX_MS = 3 * 3600 * 1000, _SK_RE = /^[A-Za-z0-9_-]{22,64}$/;
  const _pid = _newToken();          // one id per page load: tells the other side "this is a new load of the page"
  let _sessT = 0;                    // when this session was started (this device's clock)
  let _restoring = false;            // _restoreSession is running
  let _restoredPending = false;      // the session was read from storage and the server has not taken it back yet
  let _reloaded = false;             // this page is a reload of an earlier one
  let _restartOut = false;           // the receiver reloaded: the next link sends everything again from the start
  let _tabRelease = null;

  const _SINK_RE = /^dk-[0-9a-z]{1,12}-[0-9a-z]{1,12}-\d{1,7}$/;
  function _liveSinks() { try { return (typeof Sink !== "undefined" && Sink.liveNames) ? Sink.liveNames().filter(n => _SINK_RE.test(n)).slice(0, 100) : []; } catch { return []; } }
  function _liveParts() { try { return WebRTC.getPartials().slice(0, 8); } catch { return []; } }   // [STEP9a] notes about half-received big files
  function _onPartials() { _ssSave(); }                                                          // [STEP9a] the engine updated them: keep them for this tab
  // [STEP9a] a big file is checked against what the receiver already holds (after a page reload) and then goes on from there
  function _onResumeCheck(i) {
    try {
      const c = _ctx(i.dir || _dirOf());
      if (i.phase === "wait") txt(c.status, "Checking what is already saved on the other device…");
      else if (i.phase === "check") txt(c.status, "Checking what is already saved… " + Math.min(100, Math.floor((i.done / Math.max(1, i.total)) * 100)) + "%");
      else if (i.phase === "done" && i.from > 0) txt(c.status, "Continuing from " + Math.floor((i.from / Math.max(1, i.total)) * 100) + "% — the part saved before the reload is kept.");
    } catch { }
  }
  function _ssWipe() {
    // [STEP9a] This page's own stored parts of unfinished files go with the session. (Files named in the stored note are NOT removed here:
    // a duplicated tab carries a copy of the note, and those files belong to the tab it was copied from.)
    try { WebRTC.dropPartials(); } catch { }
    try { sessionStorage.removeItem(_SS_KEY); } catch { }
  }
  function _ssSave() {
    if (!_key || !_sk || !_role) return;
    if (!_sessT) _sessT = Date.now();
    try {
      sessionStorage.setItem(_SS_KEY, JSON.stringify({
        v: 1, role: _role, key: _key, sk: _sk, t: _sessT, ls: _ls || "",   // [STEP11b]
        tok:  _role === "receiver" ? _myToken : null,        // receiver: its page token (so the sender lets it back in without asking again)
        appr: _role === "sender"   ? _gate.approved : null,  // key owner: the receiver it said yes to
        req:  _role === "sender"   ? _sasReq : false,        // [STEP11a] key owner: "check the code before files are sent" stays on after a reload
        sinks: _liveSinks(),                                 // names of the half-received files in private storage (see _restoreSession)
        parts: _liveParts(),                                 // [STEP9a] what is known about each half-received big file (see webrtc.js: restorePartials)
      }));
    } catch { }
  }
  // what is in storage, or null. Anything that does not look exactly right is thrown away, never trusted.
  function _ssRead() {
    let raw = null;
    try { raw = sessionStorage.getItem(_SS_KEY); } catch { return null; }
    if (raw === null) return null;
    try {
      const o = JSON.parse(raw), now = Date.now();
      const ok = o && typeof o === "object" && o.v === 1 && (o.role === "sender" || o.role === "receiver")
        && typeof o.key === "string" && _KEY_RE.test(o.key) && typeof o.sk === "string" && _SK_RE.test(o.sk)
        && typeof o.t === "number" && o.t <= now + 60000 && now - o.t < _SS_MAX_MS;
      if (!ok) throw new Error("bad");
      const tok = v => (typeof v === "string" && _TOKEN_RE.test(v)) ? v : null;
      const sinks = Array.isArray(o.sinks) ? o.sinks.filter(n => typeof n === "string" && _SINK_RE.test(n)).slice(0, 100) : [];
      return { role: o.role, key: o.key, sk: o.sk, t: o.t, ls: (typeof o.ls === "string" && _LS_RE.test(o.ls)) ? o.ls : "", sinks, parts: Array.isArray(o.parts) ? o.parts.slice(0, 8) : [],   // [STEP9a] (the engine checks every field)
               tok: o.role === "receiver" ? tok(o.tok) : null, appr: o.role === "sender" ? tok(o.appr) : null,
               req: o.role === "sender" && o.req === true };   // [STEP11a]
    } catch { _ssWipe(); return null; }
  }

  // One tab per session and role. "Duplicate tab" copies sessionStorage, and two pages with the same secret would take the
  // server's slot from each other for ever. The lock is held until the page goes away (or reset()).
  function _lockTab(role, key) {
    _unlockTab();
    return new Promise(res => {
      let done = false; const fin = v => { if (!done) { done = true; res(v); } };
      try {
        if (!(navigator.locks && navigator.locks.request)) return fin(true);   // no Web Locks: carry on without
        navigator.locks.request("dropkey-" + role + "-" + key, { ifAvailable: true }, lock => {
          if (!lock) { fin(false); return; }
          return new Promise(rel => { _tabRelease = rel; fin(true); });
        }).catch(() => fin(true));
      } catch { fin(true); }
    });
  }
  function _unlockTab() { const r = _tabRelease; _tabRelease = null; if (r) { try { r(); } catch { } } }

  // The page was reloaded: come back as the same device.
  async function _restoreSession(st) {
    const ep = _epoch;
    let mine = false;   // the old page let go of its lock a moment ago; a tab that only copied the storage never gets it
    for (let i = 0; i < 25 && !mine; i++) {
      mine = await _lockTab(st.role, st.key);
      if (ep !== _epoch) { _unlockTab(); return; }
      if (!mine) await new Promise(r => setTimeout(r, 120));
    }
    if (!mine) { _ssWipe(); toast("This session is already open in another tab of this browser.", "warn"); return; }
    // What the previous page of THIS tab left in private storage can never be used again, but it still counts against the quota
    // (a half-received 2 GB file would sit next to the 2 GB the new page is about to need).
    // [STEP9a] ...except the half-received BIG files: those are what resuming is about (the engine checks and uses them when they are offered again)
    try {
      const keep = new Set((st.parts || []).map(p => p && p.entry));
      const orphans = st.sinks.filter(n => !keep.has(n));
      if (orphans.length) await Sink.removeOrphans(orphans);
      WebRTC.restorePartials(st.parts);
    } catch { }
    if (ep !== _epoch) return;
    _restoredPending = true; _reloaded = true;
    _role = st.role; _key = st.key; _sk = st.sk; _sessT = st.t; _ls = st.ls || "";   // [STEP11b]
    if (st.role === "sender") {
      _gate = { approved: st.appr, cand: null, hold: false, pid: null };
      _sasReq = !!st.req; { const c = $("sas-req"); if (c) c.checked = _sasReq; }   // [STEP11a]
      showScreen("scr-sender");
      txt("key-display", _key);
      showStep("step-sharekey"); showStep("step-files"); hideStep("step-genkey");
      txt("timer", "…");
      _renderQR(_key); _setupShare();
      txt("sender-status", "Page reloaded — getting your session back…");
    } else {
      _myToken = st.tok || _newToken(); _recvApproved = false;
      showScreen("scr-receiver");
      hideStep("step-recv-key"); showStep("step-recv-wait");
      txt("recv-wait-title", "Getting your session back…");
      txt("recv-status", "The page was reloaded — joining the same session again.");
    }
    try {
      try {
        const r = await _safeFetch(BACKEND.http + "/ice-servers");
        if (r.ok) { const d = await r.json(); _iceServers = d.ice_servers || []; }
      } catch { _iceServers = []; }
      if (ep !== _epoch) return;
      _netInfo = await _detectNet();
      if (ep !== _epoch) return;
      _updateNetBadge(_netInfo);
      await Crypto.generateKeypair();
      if (ep !== _epoch) return;
      _ecdhReady = true;
      _connectWS(st.role);
    } catch (e) {
      toast("Could not get the session back: " + ((e && e.message) || e), "error", "RESTORE_FAILED");
    }
  }

  // page start: a stored session comes back, unless a link for ANOTHER session was just opened in this tab (the link wins)
  function _startup() {
    const st = _ssRead(), link = parseKey(location.href);
    if (st && (!link || link === st.key)) {
      if (link) { try { const u = new URL(location.href); u.hash = ""; u.searchParams.delete("k"); history.replaceState(null, "", u.pathname + u.search); } catch { } }
      _restoring = true;
      _restoreSession(st).catch(() => { }).then(() => { _restoring = false; });
      return;
    }
    if (st) _ssWipe();
    _applyLinkKey();
  }

  // (key owner) the receiver we had approved came back on a NEW load of its page (the page id in its hello changed).
  // Whatever it had received lives on the old page only: a batch that was still running is sent again from the start.
  function _receiverRestarted() {
    const d = _D.out;
    const batchDone = d.totalCount > 0 && d.ok.size + d.failed.size >= d.totalCount;
    if (batchDone || !_files.length) {
      if (batchDone) toast("The receiver reloaded its page. Files it had already received are gone from that page — add them again if it still needs them.", "info");
      return;
    }
    d.last = null;
    _D.out = _newDir();
    _restartOut = true; _resumeFile = 0; _resumeChunk = 0;
    const l = $("send-file-list"); if (l) l.innerHTML = "";
    _unfinishBar("out");
    txt("sender-status", "The receiver reloaded its page — checking what it saved, then sending the rest…");   // [STEP9a]
    toast("The receiver reloaded its page. Big files go on from what it saved; the other files are sent again.", "info");
    try { WebRTC.relink(); } catch { }
  }

  // The other device's page was reloaded (the engine saw a new page id on the DataChannel). What it was sending is gone, and
  // so are the offers it had made. Files already shown here as ready to save stay where they are.
  function _onPeerRestart(info) {
    const lostOut = !!(info && info.outLost);
    if (_role === "sender") {
      // (key owner) the joining device reloaded: what it had offered or was sending us belongs to a page that is gone
      const dd = _D.in, inflight = dd.totalCount > dd.completed + dd.failed.size || _offerQ.length > 0 || !!_offerShown;
      _onOfferReset();
      hide("yop-overall-progress"); _unfinishBar("in");
      if (inflight) {
        txt("y-status", "The other device reloaded its page — whatever it was sending has to be offered again.");
        toast("The other device reloaded its page. Files that were still arriving have to be sent again.", "info");
      }
      return;
    }
    // (joining device) the key owner reloaded: what it was sending us is gone ...
    const d = _D.in, had = d.totalCount > d.completed + d.failed.size;
    d.done = new Set(); d.failed = new Set(); d.started = new Set(); d.bytes = {}; d.completed = 0; d.totalCount = 0; d.totalBytes = 0;
    d.start = 0; d.speedBuf.length = 0; d.last = null;
    const l = $("recv-file-list"); if (l) l.querySelectorAll("[id]").forEach(e => e.removeAttribute("id"));   // old rows stay, new files get new ones
    hide("rop-overall-progress"); _unfinishBar("in");
    if (had) {
      txt("recv-status", "The sender reloaded its page — waiting for it to send the files again…");
      toast("The sender reloaded its page. Files that were still arriving have to be sent again.", "info");
    }
    // ... and so is the other end of what WE were sending it (the engine dropped our queue)
    if (lostOut) {
      const o = _D.out;
      for (let i = 0; i < _backFiles.length; i++) {
        if (!o.ok.has(i)) txt(`xpint-${i}`, "✖ The other device reloaded its page — add this file again");
      }
      _D.out = _newDir(); _backFiles = [];
      const xl = $("x-file-list"); if (xl) xl.querySelectorAll("[id]").forEach(e => e.removeAttribute("id"));
      hide("xop-overall-progress"); _unfinishBar("out"); _wlDone("out");
      txt("x-status", "The other device reloaded its page — the files you were sending have to be added again.");
      toast("The other device reloaded its page. Add the files you were sending again.", "info");
    }
  }

  // ── Receiver: Join ────────────────────────────────────────────────────────────
  let _joiningSession = false;

async function joinSession() {
    if (_joiningSession) return;
    _joiningSession = true;
    try {
      const key = ($("recv-key-input")?.value || "").trim().toUpperCase();
      if (key.length < 8) { toast("Enter the full session key", "error", "KEY_SHORT"); return; }
      _key = key;
      _ls = (key === _linkKey && _LS_RE.test(_linkSecret)) ? _linkSecret : ""; _linkKey = ""; _linkSecret = "";   // [STEP11b] the secret only counts for the key it came with
      _myToken = _newToken(); _recvApproved = false; hide("link-note");   // [STEP7e-2]
      _sk = _newSecret(); _sessT = Date.now(); _lockTab("receiver", _key); _ssSave();   // [STEP8a]
      clearToast();
      const ep = _epoch;   // [STEP7c-0]
      try {
        const iceRes  = await _safeFetch(BACKEND.http + "/ice-servers");
        if (iceRes.ok) {
          const iceData = await iceRes.json();
          _iceServers   = iceData.ice_servers || [];
        }
      } catch { _iceServers = []; }
      if (ep !== _epoch) return;
      _netInfo = await _detectNet();
      if (ep !== _epoch) return;
      _updateNetBadge(_netInfo);
      await Crypto.generateKeypair();
      if (ep !== _epoch) return;
      _ecdhReady = true;
      _connectWS("receiver");   // [STEP8a] (_sk was made above)
      showStep("step-recv-wait");
    } finally {
      _joiningSession = false;
    }
}	
  // ── WebSocket ──────────────────────────────────────────────────────────────────
  // ── [STEP7c-1] The signaling socket outlives screen-off, tab switches and network changes ──────────────────────────
  // The page keeps ONE random secret per session (_sk) and sends it as the WebSocket subprotocol "dk.sk.<secret>" (next
  // to "dk.v1"), never in the URL [STEP22a]. The server stores only its hash, so the same
  // device can always come back (also after a clean close) and nobody else can take its place.
  // A lost socket is re-opened with growing pauses (1, 2, 4, 8, 16, 30 s … with jitter) for as long as the session lives,
  // and at once when the page becomes visible again or the network is back. The peer connection is NOT rebuilt for a
  // signaling drop: a healthy transfer just carries on.
  function _newLinkSecret() {   // [STEP11b] 16 random bytes, base64url (22 characters)
    const b = crypto.getRandomValues(new Uint8Array(16));
    return btoa(String.fromCharCode(...b)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }
  function _newSecret() {
    const b = crypto.getRandomValues(new Uint8Array(24));
    return btoa(String.fromCharCode(...b)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }

  function _connectWS(role) {
    if (!_key) return;
    if (_backendBlocked) {
      toast("Backend origin validation failed — connection blocked.", "error", "ORIGIN_BLOCKED");
      return;
    }
    clearTimeout(_wsTimer); _wsTimer = null;
    _ssSave();   // [STEP8a]
    const ws = _ws = new WebSocket(`${BACKEND.ws}/ws/${_key}/${role}`, _sk ? ["dk.v1", "dk.sk." + _sk] : []);   // [STEP22a]
    if (role === "receiver") _tagSends(ws);   // [STEP7e-2]
    // [STEP7c-0] every handler first checks that this socket is still THE socket (Back / a newer socket make it stale)
    const ep = _epoch;
    _wsLastMsg = Date.now();
    ws.onopen  = () => { if (_ws === ws) _wsLastMsg = Date.now(); };
    ws.onerror = () => {};
    ws.onclose = ({ code }) => {
      if (_ws !== ws || ep !== _epoch) return;
      _wsLost(role, code, ep);
    };
    ws.onmessage = ({ data }) => {
      if (_ws !== ws) return;
      _wsLastMsg = Date.now();
      try { _handleSignal(JSON.parse(data)); } catch { }
    };

    if (_rtcStarted) { WebRTC.setSocket(ws); return; }   // a replacement socket: keep the peer connection as it is
    _rtcStarted = true;
    WebRTC.init(_ws, role, _iceServers, {
      onReady:          _onReady,
      onProgress:       _onProgress,
      onFileStart:      _onFileStart,
      onFileComplete:   _onFileComplete,
      onAllComplete:    _onAllComplete,
      onWaitingForMore: _onWaitingForMore,
      onIntegrity:      _onIntegrity,
      onError:          _onError,
      onPeerMeta:       _onPeerMeta,
      onReconnecting:   _onReconnecting,
      onConnectionInfo: _onConnInfo,
      onPeerCaps:       _onPeerCaps,        // [STEP7d]
      onPeerRestart:    _onPeerRestart,     // [STEP8a]
      onIncomingOffer:  _onIncomingOffer,
      onOfferAnswered:  _onOfferAnswered,
      onOfferReset:     _onOfferReset,
      onResumeCheck:    _onResumeCheck,     // [STEP9a]
      onPartials:       _onPartials,        // [STEP9a]
    });
  }

  function _wsLost(role, code, ep) {
    if (!_key || ep !== _epoch) return;
    if (code === 4010) { _onPeerEnded(); return; }   // [STEP13] the server closed this socket because the other device ended the session
    // 4001 unknown / expired key · 4002 session full or slot taken · 4003 key already used: the server said why, retrying cannot help
    if (code === 4001 || code === 4002 || code === 4003) {
      _ssWipe();   // [STEP8a] nothing left to come back to
      if (_restoredPending) {
        _restoredPending = false;
        reset();
        toast(code === 4001 ? "Your session has ended or expired. Start a new one." : "This session cannot be taken back on this device. Start a new one.", "warn");
      }
      return;
    }
    const slow  = code === 4029 || code === 4008;      // the server asked us to slow down
    const delay = Math.min(30000, (slow ? 15000 : 1000) * Math.pow(2, Math.min(_wsAttempt, 5))) * (0.8 + Math.random() * 0.4);
    _wsAttempt++;
    if (!WebRTC.linkOpen()) _onReconnecting({ message: "Connection to the server lost — reconnecting…" });
    clearTimeout(_wsTimer);
    _wsTimer = setTimeout(() => { if (ep === _epoch && _key) _connectWS(role); }, delay);
  }

  function _wsDrop(ws) { try { ws.onclose = null; ws.onmessage = null; ws.close(); } catch { } }

  // The page is visible again / the network is back / the page came out of the back-forward cache: do not wait for timers.
  function _wakeCheck() {
    if (!_key || !_role) return;
    try { WebRTC.probeLink(); } catch { }   // [STEP7c-2] the peer link may have died while the page slept
    const ep = _epoch, role = _role, ws = _ws;
    if (!ws || ws.readyState === WebSocket.CLOSED || ws.readyState === WebSocket.CLOSING) {
      clearTimeout(_wsTimer); _wsAttempt = 0; _connectWS(role); return;
    }
    if (ws.readyState !== WebSocket.OPEN) return;
    // It looks open, but after a sleep it may be a dead connection: ask the server, replace the socket if nobody answers.
    const t0 = Date.now();
    try { ws.send(JSON.stringify({ type: "ping" })); } catch { }
    setTimeout(() => { if (ep === _epoch && _ws === ws && _wsLastMsg < t0) { _wsDrop(ws); _wsAttempt = 0; _connectWS(role); } }, 4000);
  }
  document.addEventListener("visibilitychange", () => { if (document.visibilityState === "visible") _wakeCheck(); });
  window.addEventListener("online", _wakeCheck);
  window.addEventListener("pageshow", e => { if (e.persisted) _wakeCheck(); });
  // Silent death (Wi-Fi gone, no close frame): the server pings every 30 s, so 75 s without any message means a dead socket.
  setInterval(() => {
    if (!_key || !_ws || _ws.readyState !== WebSocket.OPEN || Date.now() - _wsLastMsg < 75000) return;
    _wakeCheck();   // looks silent: ask the server, and replace the socket only if nobody answers
  }, 15000);

  function _handleSignal(msg) {
    switch (msg.type) {
      case "connected":
        _wsAttempt = 0;                                     // [STEP7c-1] the server accepted this socket
        if (WebRTC.linkOpen()) _hideReconnectBanner();
        if (!_timerStarted) _startTimer(msg.time_remaining);
        _restoredPending = false;   // [STEP8a] the server took the session back
        if (!_reloaded) {           // [STEP8a] a reloaded key owner has picked its files anew: the server's resume point belongs to the old ones
          _resumeFile  = msg.resume_file_index || 0;
          _resumeChunk = msg.resume_chunk      || 0;
        }
        // [STEP7c-2] once files are moving, a re-connected socket must not overwrite the transfer status line
        if (_role === "sender") { if (!_transferInitiated) txt("sender-status", `Session active · ${_fmtTime(msg.time_remaining)} remaining` + (_reloaded && !_files.length ? " · page was reloaded: add your files again" : "")); }
        else if (!_D.in.totalCount) txt("recv-status", `Connected — session expires in ${_fmtTime(msg.time_remaining)}`);
        return;
      case "peer-hello":    _onPeerHello(msg); return;   // [STEP7e-2]
      case "peer-approved": _onApproved(msg);  return;
      case "peer-denied":   _onDenied(msg);    return;
      case "session-ended": _onPeerEnded();    return;   // [STEP13]
      case "ready":
        _peerReady = true;
        WebRTC.peerBack();                                  // [STEP7c-1] the other device is back: if our link died meanwhile, start a new one
        if (WebRTC.linkOpen()) _hideReconnectBanner();
        if (_role === "sender") {
          hideQRFull();   // [STEP7e-1] receiver is in: close the QR overlay
          if (_gateOk()) _onBothReady();
          else {          // [STEP7e-2] wait for its peer-hello, then the owner decides
            if (!_transferInitiated) txt("sender-status", "Receiver connected — waiting for its request…");
            clearTimeout(_helloTimer);
            _helloTimer = setTimeout(() => {
              if (!_gateOk() && !_gate.cand && !_transferInitiated)
                txt("sender-status", "A receiver is connected but sent no request. Ask them to reload DropKey and join again.");
            }, 8000);
          }
        } else {
          if (!_recvApproved) { txt("recv-wait-title", "Waiting for the sender to approve…"); txt("recv-status", "The sender has to tap Allow on their screen."); }
          _sendHello();   // [STEP7e-2]
        }
        return;
      case "waiting":
        txt("sender-status", msg.message);
        return;
      case "peer-disconnected":
        _peerReady = false;
        if (_role === "sender" && _gate.cand) {   // [STEP7e-2] the one asking left before the owner answered
          _gate.cand = null; _hideApprove();
          if (!_transferInitiated) txt("sender-status", "The receiver left before you answered.");
        }
        WebRTC.peerAway();                                  // [STEP7c-1] a healthy link needs no banner and no rebuild
        if (!WebRTC.linkOpen()) _onReconnecting({ message: msg.message });
        return;
      case "error":
        if (msg.code === "KEY_INVALID" || msg.code === "KEY_ALREADY_USED" || msg.code === "SESSION_FULL") _ssWipe();   // [STEP8a]
        // [STEP7c-1] the session ended normally (everything received) and the server has forgotten it: not an error
        if (msg.code === "KEY_INVALID" && _role === "receiver" && _D.in.totalCount > 0 && _D.in.done.size >= _D.in.totalCount && _D.out.ok.size + _D.out.failed.size >= _D.out.totalCount) return;
        if (_role === "receiver" && !_recvApproved && (msg.code === "KEY_INVALID" || msg.code === "KEY_ALREADY_USED" || msg.code === "SESSION_FULL")) {
          hideStep("step-recv-wait"); showStep("step-recv-key");   // [STEP10b] the key did not work: back to the key box
        }
        _onError({ code: msg.code, message: msg.message });
        return;
    }
    // [STEP7e-2] the sender only acts on receiver messages that carry the token of the receiver it approved
    if (_role === "sender" && msg.type !== "ping" && msg.type !== "pong" && !(_gate.approved && msg.tok === _gate.approved)) return;
    if (msg.type === "ecdh-pubkey") {
      _handleEcdh(msg);   // [STEP11a]
      return;
    }
    WebRTC.handleSignal(msg);
  }

  // ── ECDH + verification code [STEP11a] ─────────────────────────────────────────────
  // The handshake is four "ecdh-pubkey" messages, ph 1..4 (see crypto.js, "Handshake with a short code"). Each carries h = the commit of the
  // handshake it belongs to, so an answer to an older handshake is dropped. They are handled one at a time, in the order they came.
  function _handleEcdh(m) {
    if (!_ecdhReady) { _ecdhPeerBuf = m; return; }
    const run = () => _processEcdh(m);
    _hsChain = _hsChain.then(run, run);
    return _hsChain;
  }
  const _hsStr = (v, max) => (typeof v === "string" && v.length > 0 && v.length <= max) ? v : "";
  function _hsSend(o) { if (_ws && _ws.readyState === WebSocket.OPEN) _ws.send(JSON.stringify({ type: "ecdh-pubkey", ...o })); }

  async function _processEcdh(m) {
    if (!m || typeof m !== "object") return;
    const ph = m.ph, h = _hsStr(m.h, 64), ep = _epoch;
    try {
      if (ph === 1 && _role === "receiver") {                          // 1: the sender's commit
        const commit = _hsStr(m.commit, 64); if (!commit) return;
        await Crypto.setLinkSecret(_ls);   // [STEP11b]
        if (ep !== _epoch) return;
        const a = Crypto.hsOnCommit(commit);
        _hsKey = commit; _hsConfirmed = false;
        _hsSend({ ph: 2, h: commit, pubkey: a.pubkey, n: a.n });
      } else if (ph === 2 && _role === "sender") {                      // 2: the receiver's key and nonce
        if (!h || h !== _hsKey) return;
        const r = await Crypto.hsOnReply(m.pubkey, m.n);
        if (!r || ep !== _epoch || h !== _hsKey) return;
        _hsSend({ ph: 3, h, ...r.reveal });
        _sasSet(r);
      } else if (ph === 3 && _role === "receiver") {                    // 3: the sender opens its commit
        if (!h || h !== _hsKey) return;
        const r = await Crypto.hsOnReveal(m.pubkey, m.salt_b64, m.n, m.auth);   // [STEP11b] (refuses a sender that cannot prove the link secret, when we have it)
        if (!r || ep !== _epoch || h !== _hsKey) return;
        _sasSet(r);
        _hsSend({ ph: 4, h, conf: r.conf, ...(r.auth ? { auth: r.auth } : {}) });
      } else if (ph === 4 && _role === "sender") {                      // 4: the receiver holds the same keys: files may start
        if (!h || h !== _hsKey) return;
        const c = await Crypto.hsConfirm(m.conf, m.auth);   // [STEP11b] "link" = the receiver proved the link secret, "manual" = it has none (the key was typed)
        if (c) { if (ep === _epoch) { _hsConfirmed = true; if (c === "link") _sasLinkOk(); else _applyHold(); } }
        else toast("Encryption handshake could not be confirmed", "error", "ECDH_FAILED");
      }
    } catch (e) {
      toast(/link secret/.test(String(e && e.message))
        ? "This link could not be verified: do not continue. Ask for a new link, or end the session."
        : "Encryption handshake failed", "error", "ECDH_FAILED");
    }
  }

  // sender: starts a handshake (every new link gets one; a reconnect brings a new salt and nonce)
  async function _beginHandshake() {
    const ep = _epoch;
    try { await Crypto.setLinkSecret(_ls); } catch { return false; }   // [STEP11b]
    if (ep !== _epoch) return false;
    const commit = await Crypto.hsBegin();
    if (ep !== _epoch || !_ws || _ws.readyState !== WebSocket.OPEN) return false;
    _hsKey = commit; _hsConfirmed = false; _applyHold();
    _hsSend({ ph: 1, h: commit, commit });
    return true;
  }

  // The code belongs to the pair of public keys. A later handshake with the same two keys (a reconnect) keeps the code and what the user
  // said about it: only the two devices hold the private keys, so nobody else can take part in it. A new key on either side (a page was
  // refreshed, or somebody else is in the middle) is a new pair: new code, not checked yet.
  function _sasSet(r) {
    const same = !!_sas && _sas.pkS === r.pkS && _sas.pkR === r.pkR;
    if (!same) { _sas = { code: r.code, pkS: r.pkS, pkR: r.pkR, changed: !!_sas }; _sasVerified = false; _sasAuto = false; }
    if (r.linkVerified) { _sasVerified = true; _sasAuto = true; }   // [STEP11b] the other device proved the link secret: nobody was in the middle of this handshake
    _paintSas(); _applyHold();
  }
  function _sasLinkOk() { _sasVerified = true; _sasAuto = true; _paintSas(); _applyHold(); }   // [STEP11b] (key owner: message 4 carried the receiver's proof)
  function _sasHolding() { return _role === "sender" && _sasReq && !_sasVerified; }
  function _applyHold() {
    try { WebRTC.setHold(_role === "sender" && (!_hsConfirmed || _sasHolding())); } catch { }
  }
  function _paintSas() {
    document.querySelectorAll(".sas-box").forEach(b => {
      b.classList.toggle("hidden", !_sas);
      if (!_sas) return;
      const q = s => b.querySelector(s);
      q(".sas-code").textContent = _sas.code.slice(0, 3) + " " + _sas.code.slice(3);
      q(".sas-changed").classList.toggle("hidden", !_sas.changed);
      q(".sas-actions").classList.toggle("hidden", _sasVerified);
      q(".sas-skip").classList.toggle("hidden", !_sasHolding());
      q(".sas-state").textContent = _sasVerified && _sasAuto
          ? (_role === "sender" ? "✓ Verified automatically: the receiver joined with your link and proved that it knows the link secret."
                                : "✓ Verified automatically: the sender proved that it knows the secret in your link.")
        : _sasVerified ? "✓ You confirmed that the codes match."
        : _sasHolding() ? "Your files are on hold until you confirm the codes."
        : "Not checked yet. Until you compare the codes you are trusting the DropKey server to pass the keys on honestly.";
      b.classList.toggle("ok", _sasVerified);
    });
  }
  function _sasConfirm() { if (!_sas) return; _sasVerified = true; _paintSas(); _applyHold(); }
  function _sasSkip() {   // "send without checking": the owner drops the hold
    _sasReq = false; const c = $("sas-req"); if (c) c.checked = false;
    _ssSave(); _paintSas(); _applyHold();
  }
  function _sasMismatch() {   // the codes are different: end this session on this device
    _endNow();   // [STEP13] the other device is told and the server forgets the key (and the message is shown after the reset: reset() hides toasts)
    toast("The codes do not match, so the session was ended. Do not send or open files from it; start a new one.", "error", "SAS_MISMATCH");
  }

  // ── Transfer Initiation ───────────────────────────────────────────────────────
  async function _onBothReady(isReconnect = false) {
    if (_role !== "sender") return;   // [STEP7d] no "|| !_files.length": the link comes up without files too
    if (!_gateOk()) return;   // [STEP7e-2] not before the owner has tapped Allow
    if (_transferInitiated && !isReconnect) return;
_transferInitiated = true;
    showStep("step-transferring"); hideStep("step-files"); hideStep("step-waitpeer");
    _setLive(true);   // [STEP10b]
    // [STEP7a-2] #file-list (now hidden) holds rows with the SAME ids as the visible send list; every progress and
    // status update was landing in those hidden rows. Empty it so the visible rows below are the only ones.
    const _preList = $("file-list"); if (_preList) _preList.innerHTML = "";
    console.log("DEBUG _files at transfer start:", _files.length, _files.map(f => f.file.name));

    const queue = [];
    let totalSz = 0;
    const ep = _epoch;   // [STEP7c-0]
    for (let i = 0; i < _files.length; i++) {
      if (ep !== _epoch) return;   // Back was pressed while the files were being prepared
      try {
        const opt = await Optimizer.optimize(_files[i].file, _netInfo);
        // [STEP7b] no whole-file SHA-256 up front (it needed the entire file in memory): the engine hashes chunk by chunk
        // while sending. encoding / compressionRatio used to be dropped here, so gzip'd files arrived still gzip'd.
        _files[i].blob = opt.blob;
        _files[i].meta = {
          name:          _files[i].file.name,
          size:          _files[i].file.size,
          mimeType:      opt.mime,
          wasCompressed: opt.wasCompressed,
          encoding:      opt.encoding,
          compressionRatio: opt.compressionRatio,
        };
        queue.push({ blob: opt.blob, meta: _files[i].meta });
        totalSz += _files[i].file.size;

        _addRow("out", i, _files[i].file.name, opt.decision);   // [STEP7d] row in the send list
      } catch (e) {
	console.error("DEBUG optimize failed:", _files[i].file.name, e);
        toast(`File "${_files[i].file.name}" blocked: ${e.message}`, "error", "FILE_BLOCKED");
        continue;
      }
    }

    if (ep !== _epoch || !_ws) return;   // [STEP7c-0]
    // [UX-1] Initialise overall progress tracking
    { const d = _D.out;
      d.totalBytes = totalSz; d.totalCount = queue.length; d.completed = d.ok.size; d.bytes = {}; d.start = 0; d.speedBuf.length = 0; }

    // [STEP12a] (the file list used to be announced to the server here: names, sizes, types. The other device gets it over the encrypted channel.)

    if (!_ecdhSent && _ws?.readyState === WebSocket.OPEN) {   // [STEP11a] four-message handshake with a verification code
      _ecdhSent = true;
      if (!(await _beginHandshake())) _ecdhSent = false;
    }

    if (_netInfo) WebRTC.setChunkSize(Optimizer.chunkSize(_netInfo.quality));
    WebRTC.setQueue(queue);
    _pendingQueue = queue;
    if (!queue.length) { _paintOwnerControls(); txt("sender-status", "Connecting securely…"); }   // [STEP7d]
    await WebRTC.createOffer(_resumeFile, _resumeChunk);
  }

  function _onReady(msg) {
    if (msg?.channelOpen) {
      _startActualTransfer();
    } else if (msg?.reconnect) {
      _ecdhSent    = false;
      _resumeFile  = msg.resumeFile  || 0;
      _resumeChunk = msg.resumeChunk || 0;
      if (_restartOut) { _restartOut = false; _resumeFile = 0; _resumeChunk = 0; }   // [STEP8a]
      _onBothReady(true);
    } else {
      _onBothReady();
    }
  }

  async function _startActualTransfer(waited = 0) {
    if (!_pendingQueue) return;
    if (!Crypto.isReady() || !_hsConfirmed) {   // [STEP11a] ...and the receiver has said it holds the same keys
      if (waited >= 10000) { toast("Encryption handshake timed out", "error", "ECDH_TIMEOUT"); return; }
      const backoff = Math.min(800, 200 * Math.ceil((waited + 1) / 200));
      setTimeout(() => _startActualTransfer(waited + backoff), backoff);
      return;
    }
    await WebRTC.startTransfer(_resumeFile, _resumeChunk);
  }

  // ── Engine callbacks ────────────────────────────────────────────────────────────
  // [STEP7d] Every callback about a FILE says which direction it belongs to (dir: "out" = this device sends it,
  // "in" = this device receives it); _ctx(dir) turns that into the right list, bar and status line for this device.
  function _dirOf(dir) { return dir || (_role === "sender" ? "out" : "in"); }

  function _onPeerMeta({ resumeFile, resumeChunk }) {
    if (_role !== "receiver") return;
    showStep("step-recv-transfer");
    txt("recv-wait-title", "Connected — receiving");   // [STEP7e-1]
    txt("recv-status", "Receiving files…");
    // [STEP11a] the receiver no longer sends its key on its own: it answers the sender's commit (see _processEcdh)
  }

  // [STEP7d] The other device says what it can do (right after the DataChannel opens). A device with an older page says
  // nothing, and then nothing two-way is shown.
  function _onPeerCaps({ twoWay }) {
    _twoWay = !!twoWay;
    if (!_twoWay) return;
    if (_role === "receiver") {
      showStep("step-recv-send");
      if (!_D.in.totalCount) txt("recv-status", "Connected. Files from the other device appear here — you can also send files to it (below).");
    } else if (!_files.length) {
      txt("sender-status", _ownerIdleText());
    }
  }

  function _onFileStart(meta) {
    const dir = "in", c = _ctx(dir), d = _D[dir];
    if (_role === "receiver" && meta.queueLen) d.totalCount = meta.queueLen;   // the other device's whole queue (the key owner counts what it accepted)
    _unfinishBar(dir);
    if (_role === "receiver") txt(c.status, `Receiving "${_safeName(meta.name)}" (file ${(meta.fileIndex || 0) + 1}/${meta.queueLen || 1})`);   // [STEP23]
    else { showStep("step-incoming"); txt(c.status, `Receiving "${_safeName(meta.name)}"`); }
    _addRow(dir, meta.fileIndex, meta.name, _fmtBytes(meta.size));
    if (_fileRisk(meta.name)) _riskAlert(dir, meta.name, "name");   // [STEP24] before the data arrives
    // Accumulate total size for the overall progress ([STEP7b] once per file, not once per attempt; the key owner added it when it accepted the offer)
    if (_role === "receiver" && meta.size && !d.started.has(meta.fileIndex)) { d.started.add(meta.fileIndex); d.totalBytes += meta.size; }
  }

  function _onFileComplete({ blob, meta, fileIndex }) {
    const dir = "in", c = _ctx(dir), d = _D[dir];
    if (d.done.has(fileIndex)) return;
    d.done.add(fileIndex); d.failed.delete(fileIndex); d.completed = d.done.size;
    const url  = URL.createObjectURL(blob);   // [STEP7b] blob is a Blob, or a disk-backed File for big files — never a copy in memory
    _dlUrls.push(url);
    const a    = document.createElement("a");
    a.href      = url;
    a.download  = _saveName(meta.name);   // [STEP23] saved without direction / control characters
    a.textContent = `⬇ ${_safeName(meta.name)} (${_fmtBytes(blob.size)})`;   // textContent: no HTML escaping needed ("&" used to show as &amp;)
    a.className = "dl-link";

    const dl = $(c.dl);
    if (dl) dl.appendChild(a);
    const risk = _fileRisk(meta.name);   // [STEP23]
    if (dl && risk) {
      a.classList.add("dl-risky");
      const w = document.createElement("p"); w.className = "dl-note dl-warn"; w.textContent = _riskText(risk);
      dl.appendChild(w);
    }
    if (dl && !risk) {   // [STEP24] a program with an innocent name ("photo.jpg" that is really an .exe): its first bytes say so
      blob.slice(0, 16).arrayBuffer().then(buf => {
        const kind = Optimizer.programKind(new Uint8Array(buf));
        if (!kind || !a.isConnected) return;
        a.classList.add("dl-risky");
        const msg = `Careful: this file is really a program (${kind}), whatever its name says. Open it only if you trust the sender.`;
        const w = document.createElement("p"); w.className = "dl-note dl-warn"; w.textContent = msg; a.after(w);
        const row = $(`${c.p}fi-${fileIndex}`);
        if (row && !row.querySelector(".file-warn")) {
          const rw = document.createElement("p"); rw.className = "file-warn"; rw.textContent = msg;
          row.classList.add("file-risky"); row.insertBefore(rw, row.querySelector(".file-progress"));
        }
        _riskAlert(dir, meta.name, "content");
      }).catch(() => { });
    }
    if (dl && blob.size > 1073741824) {
      const n = document.createElement("p");
      n.className = "dl-note";
      n.style.cssText = "margin:0;font-size:.78rem;line-height:1.5;color:var(--dim)";
      n.textContent = "Large file: it is held in this browser's storage. Saving it copies it to your Downloads, so you need about that much free disk space again. The stored copy is removed when you tap New Transfer (or a few hours later).";
      dl.appendChild(n);
    }
    showStep(c.dlStep);

    // Mark file row green
    const row = $(`${c.p}fi-${fileIndex}`);
    if (row) row.classList.add("file-done");

    _setProgress(dir, fileIndex, 100, 0, null, true);

    // [UX-1] Update completed count for overall progress
    _updateOverallProgress(dir, 0);
    if (d.totalCount > 0 && d.done.size >= d.totalCount) _inAllDone();   // [STEP7c-2] everything is here
  }

  // Everything announced so far has arrived (this device is the receiver in that direction).
  function _inAllDone() {
    const c = _ctx("in");
    _wlDone("in");
    txt(c.status, "All files received ✅");
    if (_role === "receiver") txt("recv-wait-title", "Transfer complete");   // [STEP7e-1]
    _finishBar("in", _D.in.failed.size);
  }

  // [STEP7a-2] the Done screen must not say "All Files Delivered" when a file was skipped
  function _paintDoneScreen(nFail) {
    const icon = document.querySelector("#scr-done .done-icon");
    const h    = document.querySelector("#scr-done h2");
    const p    = document.querySelector("#scr-done .done-wrap p");
    if (icon) icon.classList.toggle("warn", !!nFail);   // [STEP20a] the icons are drawn in index.html, CSS shows one
    if (h)    h.textContent    = nFail ? `${_D.out.ok.size} delivered · ${nFail} failed` : "All Files Delivered";
    if (p)    p.textContent    = nFail
      ? "Some files failed the integrity check and were skipped. Start a new transfer to send them again."
      : "Encrypted between your devices · Not stored on our server";   // [STEP12b]
  }

  // [UX-5] green success state on the overall bar of one direction
  function _finishBar(dir, nFail) {
    const c = _ctx(dir), d = _D[dir];
    const fill = $(`${c.op}-fill`);
    if (fill) { fill.classList.remove("op-paused"); fill.classList.add(nFail ? "op-failed" : "op-done"); fill.style.width = "100%"; }

    const pctEl = $(`${c.op}-pct`);
    if (pctEl) { pctEl.textContent = "100%"; pctEl.style.color = nFail ? "var(--warn)" : "var(--accent)"; }

    const elapsed = d.start > 0 ? Math.round((Date.now() - d.start) / 1000) : 0;
    const etaEl = $(`${c.op}-eta`);
    if (etaEl && elapsed > 0) etaEl.textContent = "Done in " + _fmtTime(elapsed);

    const filesEl = $(`${c.op}-files`);
    if (filesEl) filesEl.textContent = nFail
      ? `${d.completed} of ${d.totalCount} files delivered · ${nFail} failed`
      : `All ${d.totalCount} file${d.totalCount !== 1 ? "s" : ""} complete`;

    const box = $(c.box);
    if (box) box.classList.add("op-all-done");
  }
  // more files are coming in this direction: the bar is not "done" any more
  function _unfinishBar(dir) {
    const c = _ctx(dir);
    const fill = $(`${c.op}-fill`);
    if (fill) fill.classList.remove("op-done", "op-failed");
    const pctEl = $(`${c.op}-pct`); if (pctEl) pctEl.style.color = "";
    const box = $(c.box); if (box) box.classList.remove("op-all-done");
  }

  // Wake Lock: released only when no file is moving in either direction
  function _wlDone(dir) { _act[dir] = false; if (!_act.out && !_act.in) _wlRelease(); }

  // "Done Sending" (key owner) — or the engine finalising
  function _onAllComplete() {
    _wlDone("out");
    const _nFail = _D.out.failed.size;   // [STEP7a-2]
    if (_role === "sender") {
      // [STEP7d] Files received from the other device live on this screen until the owner leaves it: the Done screen would hide
      // them (and "New Transfer" throws them away). So the Done screen only comes when nothing was received or offered.
      const keep = _twoWay && (_D.in.totalCount > 0 || _offerQ.length > 0 || !!_offerShown);
      _finishBar("out", _nFail);
      if (keep) {
        html("transfer-controls", `<button class="btn-primary" data-click="reset">New Transfer</button>`);
        txt("sender-status", _nFail ? `${_D.out.ok.size} delivered · ${_nFail} failed. Files from the other device stay below until you tap New Transfer.`
                                    : "All files sent ✅ — files from the other device stay below until you tap New Transfer.");
      } else { showScreen("scr-done"); _paintDoneScreen(_nFail); _ssWipe(); }   // [STEP8a] finished on purpose: a reload starts clean
    }
    else { txt("recv-status", "All files received ✅"); txt("recv-wait-title", "Transfer complete"); _finishBar("in", 0); }   // [STEP7e-1]

    // Hide net-badge on complete
    hide("net-badge");

    const d = _D.out;
    if (_nFail) {
      toast(`${d.ok.size} of ${d.totalCount} files delivered — ${_nFail} failed the integrity check and ${_nFail !== 1 ? "were" : "was"} skipped`, "warn");
    } else toast(
      `All ${d.totalCount} file${d.totalCount !== 1 ? "s" : ""} transferred successfully ✓`,
      "success"
    );
  }

  function _ownerIdleText() {
    if (_files.length) return "Batch complete — add more files or click Done.";
    return _twoWay ? "Connected. Add files to send — or wait: if the other device sends you files, you will be asked to accept them."
                   : "Connected. Add files to send.";
  }

  // The engine has sent everything in its queue (and every file was answered, or declined)
  function _onWaitingForMore() {
    _wlDone("out");   // [STEP7c-2] the batch is done; Add More Files starts new progress, which asks again
    if (_role === "sender") {
      _paintOwnerControls();
      const d = _D.out;
      if (d.failed.size) {   // [STEP7a-2] do not claim success when a file was skipped
        const names = [...d.failed].map(i => (_files[i] && _files[i].file ? _files[i].file.name : `#${i + 1}`)).join(", ");
        txt("sender-status", `⚠ ${d.ok.size} delivered, ${d.failed.size} failed (${names}). Add more files or click Done.`);
      } else {
        txt("sender-status", _ownerIdleText());
      }
      return;
    }
    // joining device: everything it offered so far was sent or declined
    const d = _D.out;
    if (d.ok.size + d.failed.size === 0) return;
    txt("x-status", d.failed.size ? `${d.ok.size} delivered · ${d.failed.size} failed. You can send more files.`
                                  : "All files delivered ✅ — you can send more.");
    _finishBar("out", d.failed.size);
  }

  function _onIntegrity({ dir, ok, fileIndex, name, reason, attempt, willRetry, maxRetries, fatal }) {
    dir = _dirOf(dir);
    const c = _ctx(dir), d = _D[dir];
    if (dir === "in") {
      txt(`${c.p}pint-${fileIndex}`, ok ? "✅ SHA-256 verified" : `❌ ${reason || "Hash mismatch"}`);
      if (!ok) {
        const rrow = $(`${c.p}fi-${fileIndex}`); if (rrow) rrow.style.borderColor = "var(--error)";
        if (fatal) { d.failed.add(fileIndex); if (d.done.size + d.failed.size >= d.totalCount) _wlDone("in"); }
        toast(fatal ? (reason || `File "${name}" could not be received`) : `File "${name}" integrity check failed`, fatal ? "error" : "warn", fatal ? "STORAGE_FAILED" : "INTEGRITY_FAIL");
      }
      return;
    }
    // [STEP7a-2] sender: per-file status on the visible row
    const row = $(`${c.p}fi-${fileIndex}`);
    const st  = $(`${c.p}pint-${fileIndex}`);
    const paint = (text, color, border) => {
      if (st)  { st.textContent = text; st.style.color = color || ""; }
      if (row) row.style.borderColor = border || "";
    };
    if (ok) {
      d.failed.delete(fileIndex); d.ok.add(fileIndex);
      d.completed = d.ok.size;
      if (row) row.classList.add("file-done");
      _setProgress(dir, fileIndex, 100, 0, null, true);
      paint("✅ Delivered · SHA-256 verified", "var(--accent)", "");
    } else if (willRetry) {
      d.bytes[fileIndex] = 0;
      if (row) row.classList.remove("file-done");
      _setProgress(dir, fileIndex, 0, 0, null, false);
      paint(`⚠ Receiver's check failed — re-sending (attempt ${attempt} of ${maxRetries})`, "var(--warn)", "var(--warn)");
      toast(`"${name}" failed the integrity check — re-sending (${attempt}/${maxRetries})`, "warn");
    } else {
      d.ok.delete(fileIndex); d.failed.add(fileIndex);
      d.completed = d.ok.size;
      d.bytes[fileIndex] = 0;
      _setProgress(dir, fileIndex, 0, 0, null, false);
      const lb = $(`${c.p}plbl-${fileIndex}`); if (lb) lb.textContent = "failed";
      paint(fatal ? `❌ Not delivered — ${reason || "the receiver could not save it"}`
                  : `❌ Not delivered — failed the integrity check ${maxRetries + 1} times, skipped`, "var(--error)", "var(--error)");
      toast(fatal ? `"${name}" was not delivered: ${reason || "the receiver could not save it"}`
                  : `"${name}" could not be delivered intact and was skipped`, "warn", fatal ? "FILE_FAILED" : "INTEGRITY_FAIL");   // warn: auto-hides; the row + status line keep the result
    }
    if (!ok) console.warn("[DropKey] integrity-fail", fileIndex, name, reason);
    _updateOverallProgress(dir, 0);
  }

  // ── [UX-1] + [UX-4] Progress — throttled + overall update ────────────────────
  function _onProgress({ dir, fileIndex, pct, speed, sent, total, eta }) {
    dir = _dirOf(dir);
    const d = _D[dir];
    _lastProg = _lastAct = Date.now();   // [STEP13] bytes are moving: not idle
    if (pct < 100) { _act[dir] = true; if (!_wlWanted) _wlAcquire(); }   // [STEP7c-2]
    // Track bytes per file (for accurate cumulative total)
    if (dir === "in" && !(fileIndex in d.bytes)) setTimeout(_ssSave, 0);   // [STEP8a] a new file is on disk: note its name for this tab
    d.bytes[fileIndex] = sent;
    if (d.start === 0) d.start = Date.now();
    d.last = { fileIndex, pct, speed, sent, total, eta };

    // Schedule single DOM update on next animation frame
    if (!d.raf) {
      d.raf = true;
      requestAnimationFrame(() => {
        d.raf = false;
        const x = d.last;
        if (!x) return;
        const smoothed = _smoothSpeed(d, x.speed);
        // [STEP10a] per file: speed over the last 8 s, and the ETA worked out from that same speed (the engine's figure is the average
        // since the file began, so it answered late to every change). Until there is 1.5 s of data the short average is shown, without ETA.
        const fw   = d.fwin[x.fileIndex] || (d.fwin[x.fileIndex] = []);
        const fspd = _rate(fw, Date.now(), x.sent);
        // [STEP10b] a frame that was queued before the file finished must not paint "99%" + a speed over the finished row (the receiver's row stayed that way)
        if (!(dir === "in" && d.done.has(x.fileIndex)))
        _setProgress(dir, x.fileIndex, x.pct, fspd > 0 ? fspd : smoothed,
                     fspd > 0 && x.total > x.sent ? Math.ceil((x.total - x.sent) / fspd) : null, false,
                     x.total > 0 ? `${_fmtBytes(x.sent)} of ${_fmtBytes(x.total)}` : "");   // [STEP10b]
        _updateOverallProgress(dir, smoothed);
        _updateNetQuality(smoothed);       // [UX-3]
      });
    }
  }

  // [UX-4] Rolling average speed smoother
  function _smoothSpeed(d, currentSpeed) {
    d.speedBuf.push(currentSpeed);
    if (d.speedBuf.length > _SPEED_BUF_N) d.speedBuf.shift();
    return d.speedBuf.reduce((a, b) => a + b, 0) / d.speedBuf.length;
  }

  // [STEP10a] Bytes per second over the last _RATE_WIN_MS. `win` holds {t, s} samples (s = bytes so far, a running total).
  // 0 until there are 1.5 s of data. A total that goes back (new file list, or a resume that starts again lower) starts the window over.
  function _rate(win, now, s) {
    const last = win[win.length - 1];
    if (last && s < last.s) win.length = 0;
    if (!win.length || now - win[win.length - 1].t >= 250) win.push({ t: now, s });
    while (win.length > 2 && now - win[0].t > _RATE_WIN_MS) win.shift();
    const a = win[0], b = win[win.length - 1], dt = (b.t - a.t) / 1000;
    return dt >= 1.5 ? Math.max(0, (b.s - a.s) / dt) : 0;
  }

  // [UX-1] Update the overall progress bar
  function _updateOverallProgress(dir, smoothedSpeed) {
    const d = _D[dir], c = _ctx(dir);
    const cumulativeSent = Object.values(d.bytes).reduce((a, b) => a + b, 0);
    const total = d.totalBytes;
    const pct   = total > 0 ? Math.min(100, Math.round(cumulativeSent / total * 100)) : 0;

    // [STEP10a] speed = bytes moved in the last 8 s. The old figure was all bytes so far / time since the first byte: after a resume the
    // bytes that were already on disk counted as just transferred (absurd speed, ETA near 0), and every pause dragged it down the other way.
    const now    = Date.now();
    const rate   = _rate(d.win, now, cumulativeSent);
    const spd    = rate > 0 ? rate : (smoothedSpeed > 0 ? smoothedSpeed : 0);
    const eta    = rate > 0 && total > cumulativeSent ? Math.ceil((total - cumulativeSent) / rate) : null;
    const showRt = !d.rtAt || now - d.rtAt >= 1000 || (total > 0 && cumulativeSent >= total);   // the two figures change once a second, not on every frame (the last update is never held back)
    if (showRt) d.rtAt = now;

    // Show bar on first call
    const op = $(c.box);
    if (op && op.classList.contains("hidden")) op.classList.remove("hidden");
    if (op) op.classList.toggle("op-single", d.totalCount <= 1);   // [STEP10b] with one file the row below shows the same figures

    const fill = $(`${c.op}-fill`);
    if (fill) fill.style.width = pct + "%";

    const pctEl = $(`${c.op}-pct`);
    if (pctEl) pctEl.textContent = pct + "%";

    const filesEl = $(`${c.op}-files`);
    if (filesEl) filesEl.textContent = `${d.completed} / ${d.totalCount} files`;

    const bytesEl = $(`${c.op}-bytes`);
    if (bytesEl) bytesEl.textContent = total > 0
      ? `${_fmtBytes(cumulativeSent)} of ${_fmtBytes(total)}`
      : "";

    const spdEl = $(`${c.op}-speed`);
    if (spdEl && showRt) spdEl.textContent = spd > 0 ? _fmtBytes(spd) + "/s" : "";

    const etaEl = $(`${c.op}-eta`);
    if (etaEl && showRt) etaEl.textContent = eta ? "ETA " + _fmtTime(eta) : (total > cumulativeSent && d.start > 0 ? "ETA …" : "");
  }

  function _setProgress(dir, idx, pct, speed, eta, done, bytesText) {
    const pfx  = _ctx(dir).p;
    const fill = $(`${pfx}pfill-${idx}`);
    const lbl  = $(`${pfx}plbl-${idx}`);
    const spd  = $(`${pfx}pspd-${idx}`);
    if (fill) fill.style.width = pct + "%";
    if (lbl)  lbl.textContent  = pct + "%";
    if (spd)  spd.textContent  = speed > 0
      ? (bytesText ? bytesText + " · " : "") + _fmtBytes(speed) + "/s" + (eta ? ` · ETA ${_fmtTime(eta)}` : "")
      : (bytesText || "");   // [STEP10b]
  }

  // ── [STEP7d] The joining device sends files: the owner of the key has to accept them first ─────────────────────────────
  // The joining device offers (names + sizes) over the encrypted DataChannel; the owner sees them, taps Accept or Decline;
  // only then are the files sent. Nothing about it goes through the server.
  function sendBack(input) {
    const files = Array.from(input.files || []);
    try { input.value = ""; } catch { }
    if (files.length) _sendBackFiles(files);
  }

  async function _sendBackFiles(newFiles) {
    if (_role !== "receiver" || !newFiles.length) return;
    if (_capHit) { _capToast(); return; }   // [STEP13]
    if (!_twoWay) { toast("The other device has an older DropKey page and cannot receive files from you. Ask it to reload the page.", "warn"); return; }
    if (!WebRTC.linkOpen()) { toast("Not connected to the other device right now — try again in a moment.", "warn"); return; }
    const ep = _epoch;
    const entries = [];
    let progs = 0;   // [STEP24]
    for (const f of newFiles) {
      const screen = await Optimizer.screenFile(f);
      if (ep !== _epoch) return;
      if (!screen.safe) { toast(screen.reason, "error", "FILE_BLOCKED"); continue; }
      if (screen.program) progs++;
      try {
        const opt  = await Optimizer.optimize(f, _netInfo);
        if (ep !== _epoch) return;
        const meta = {
          name: f.name, size: f.size,
          mimeType: opt.mime,
          wasCompressed: opt.wasCompressed,
          encoding: opt.encoding, compressionRatio: opt.compressionRatio,
        };
        entries.push({ blob: opt.blob, meta, file: f, decision: opt.decision });
      } catch (e) {
        toast(`Blocked: ${e.message}`, "error", "FILE_BLOCKED");
      }
    }
    if (!entries.length) return;
    if (!WebRTC.linkOpen()) { toast("The connection was lost while the files were being prepared — try again.", "warn"); return; }
    if (progs) _progToast(progs);   // [STEP24]
    const d = _D.out;
    const base = _backFiles.length;           // same index as the engine's queue gives them
    _unfinishBar("out");
    entries.forEach((e, k) => {
      _backFiles.push(e.file);
      _addRow("out", base + k, e.file.name, e.decision);
      txt(`xpint-${base + k}`, "⏳ Waiting for the other device to accept…");
      d.totalBytes += e.file.size;
      d.totalCount += 1;
    });
    txt("x-status", `Offered ${entries.length} file${entries.length !== 1 ? "s" : ""} — waiting for the other device to accept…`);
    if (_netInfo) WebRTC.setChunkSize(Optimizer.chunkSize(_netInfo.quality));
    WebRTC.appendQueue(entries.map(e => ({ blob: e.blob, meta: e.meta })));
  }

  // the key owner answered one of our offers
  function _onOfferAnswered({ batch, accepted, base, n }) {
    const d = _D.out;
    if (accepted) {
      _act.out = true; if (!_wlWanted) _wlAcquire();   // [STEP7c-2]
      txt("x-status", `Accepted — sending ${n} file${n !== 1 ? "s" : ""}…`);
      for (let i = base; i < base + n; i++) txt(`xpint-${i}`, "Accepted — sending…");
      return;
    }
    let sub = 0;
    for (let i = base; i < base + n; i++) {
      const f = _backFiles[i]; if (f) sub += f.size;
      txt(`xpint-${i}`, "✖ Declined by the other device");
      const row = $(`xfi-${i}`); if (row) row.style.borderColor = "var(--warn)";
      const lb = $(`xplbl-${i}`); if (lb) lb.textContent = "declined";
    }
    d.totalBytes = Math.max(0, d.totalBytes - sub); d.totalCount = Math.max(0, d.totalCount - n);
    _updateOverallProgress("out", 0);
    txt("x-status", `The other device declined ${n === 1 ? "the file" : n + " files"}.`);
  }

  // (key owner) the other device offers files
  function _onIncomingOffer({ batch, files }) {
    if (_role !== "sender") return;
    if (_capHit) { try { WebRTC.answerOffer(batch, false); } catch { } _capToast(); return; }   // [STEP13] declined: the time limit has been reached
    const act = document.querySelector(".screen.active");
    if (act && act.id === "scr-done") showScreen("scr-sender");   // the owner had pressed Done: this is a new request
    _offerQ.push({ batch, files });
    _showNextOffer();
  }

  // a different page of the other device took over: nothing it offered earlier counts any more
  function _onOfferReset() {
    _offerQ = [];
    if (_offerShown) { _offerShown = null; _hideOffer(); }
    const d = _D.in;
    d.done = new Set(); d.failed = new Set(); d.started = new Set(); d.bytes = {}; d.completed = 0; d.totalCount = 0; d.totalBytes = 0;
    ["y-file-list"].forEach(id => { const el = $(id); if (el) el.querySelectorAll("[id]").forEach(e => e.removeAttribute("id")); });   // old rows stay, new files get new ones
  }

  // ── [UX-3] Network Quality Indicator ─────────────────────────────────────────
  function _updateNetQuality(speedBps) {
    const q = speedBps >= 5 * 1024 * 1024 ? { label: "Excellent", cls: "net-excellent" }
            : speedBps >= 1 * 1024 * 1024 ? { label: "Good",      cls: "net-good"      }
            : speedBps >= 256 * 1024       ? { label: "Fair",      cls: "net-fair"      }
            : speedBps > 0                 ? { label: "Slow",      cls: "net-poor"      }
            :                               { label: "—",          cls: "net-fair"      };
    const b = $("net-badge");
    if (b) {
      b.classList.remove("hidden", "net-excellent", "net-good", "net-fair", "net-poor", "net-reconnecting");
      b.classList.add(q.cls);
      b.textContent = "● " + q.label;
    }
  }

  // ── [UX-2] Error / Reconnect ──────────────────────────────────────────────────
  function _onError({ code, message }) {
    console.error(`[Error] ${code}: ${message}`);

    // [UX-6] MAX_RETRIES failure — show detailed card
    if (code === "MAX_RETRIES") {
      _wlRelease();   // [STEP7c-2]
      hide("reconnect-banner");
      _clearRcCountdown();

      // Freeze the overall bars red (the ones that are not finished)
      document.querySelectorAll(".op-fill:not(.op-done)").forEach(f => { f.classList.remove("op-paused"); f.classList.add("op-failed"); });

      // Figure out how much was sent / received
      const _sum  = d => Object.values(d.bytes).reduce((a, b) => a + b, 0);
      const sent  = _sum(_D.out) + _sum(_D.in);
      const total = _D.out.totalBytes + _D.in.totalBytes;
      const sentStr = sent > 0
        ? `<strong>${_fmtBytes(sent)} of ${_fmtBytes(total)}</strong> was transferred before the disconnect.`
        : "No data was transferred.";

      const statusId = _role === "sender" ? "sender-status" : "recv-status";
      html(statusId, `
        <div class="fail-card">
          <span class="fail-icon">⚡</span>
          <div class="fail-body">
            <p class="fail-title">Connection could not be restored</p>
            <p class="fail-msg">5 reconnect attempts failed. ${sentStr}</p>
            <p class="fail-tip">Make sure both devices are online, then start a new transfer.</p>
            <button class="btn-secondary" data-click="reset">Start New Transfer</button>
          </div>
        </div>`);
      return;
    }

    toast(message, "error", code);
    if (_role === "sender") txt("sender-status", `⚠ ${message}`);
    else txt("recv-status", `⚠ ${message}`);
  }

  function _clearRcCountdown() {
    if (_rcCountdownTimer) { clearInterval(_rcCountdownTimer); _rcCountdownTimer = null; }
  }

  function _onReconnecting({ message, attempt, maxAttempts, delayMs }) {
    const banner = $("reconnect-banner");
    if (!banner) return;
    banner.classList.remove("hidden", "rc-success");

    // Main message with attempt counter
    txt("reconnect-msg", attempt
      ? `Reconnecting… (attempt ${attempt} of ${maxAttempts})`
      : (message || "Reconnecting…"));

    // Sub message
    txt("reconnect-sub", attempt > 1
      ? "Transfer will resume exactly where it left off"
      : "Connection interrupted — attempting to restore…");

    // Show "Progress saved" badge if transfer was in progress
    const sent = Object.values(_D.out.bytes).reduce((a, b) => a + b, 0) + Object.values(_D.in.bytes).reduce((a, b) => a + b, 0);
    if (sent > 0) show("rc-saved");

    // Countdown timer
    _clearRcCountdown();
    const cdEl = $("rc-countdown");
    if (cdEl && delayMs > 0) {
      let remaining = Math.ceil(delayMs / 1000);
      cdEl.textContent = `Retrying in ${remaining}s`;
      _rcCountdownTimer = setInterval(() => {
        remaining--;
        if (remaining <= 0) {
          cdEl.textContent = "Connecting…";
          _clearRcCountdown();
        } else {
          cdEl.textContent = `Retrying in ${remaining}s`;
        }
      }, 1000);
    } else if (cdEl) {
      cdEl.textContent = "";
    }

    // Freeze the overall progress bars (both directions)
    document.querySelectorAll(".op-fill:not(.op-done)").forEach(f => f.classList.add("op-paused"));

    // net-badge shows reconnecting
    const nb = $("net-badge");
    if (nb) {
      nb.classList.remove("hidden", "net-excellent", "net-good", "net-fair", "net-poor");
      nb.classList.add("net-reconnecting");
      nb.textContent = "○ Reconnecting";
    }
  }

  // Called when reconnect succeeds (inside _onConnInfo connection-type)
  function _hideReconnectBanner() {
    _clearRcCountdown();
    const banner = $("reconnect-banner");
    if (!banner || banner.classList.contains("hidden")) return;

    // Unfreeze the progress bars
    document.querySelectorAll(".op-fill.op-paused").forEach(f => f.classList.remove("op-paused"));

    // Flash green before hiding
    banner.classList.add("rc-success");
    setTimeout(() => {
      banner.classList.add("hidden");
      banner.classList.remove("rc-success");
    }, 900);
  }

  function _onConnInfo(info) {
    if (info.type === "connection-type") {
      const b = $("conn-badge");
      if (b) {
        // [STEP10a] the route comes from the pair that is in use (webrtc.js); a browser that cannot tell is not guessed for
        const how = info.local ? `this device: ${info.local}, other device: ${info.remote}${info.rtt != null ? ", " + info.rtt + " ms" : ""}` : "";
        if (info.unknown) {
          b.textContent = "🔗 Connected";
          b.className   = "conn-badge";
          b.title       = "The browser did not say whether this link is direct or goes through a relay.";
        } else if (info.isRelay) {
          b.textContent = "🔄 Relay (slower)";   // short on purpose: a longer text makes the phone header one row taller
          b.className   = "conn-badge relay";
          b.title       = `Through a relay server (${how}). The relay only forwards encrypted data. It is usually slower than a direct link.`;
        } else {
          b.textContent = "⚡ P2P Direct";
          b.className   = "conn-badge direct";
          b.title       = `Directly between the two devices (${how}).`;
        }
        b.classList.remove("hidden");
      }
      if (!info.changed) {   // a later change of route is not a new link
        _hideReconnectBanner();  // [UX-2] proper reconnect success handling
        clearToast();
      }
    }
    // [STEP10b] The header code ("🔑 ba:0d:a7:9f") is not shown any more. It was the first 4 bytes of the ECDH secret itself: 32 bits,
    // never explained, and not built to be compared (an attacker in the middle can search for a pair of keys whose codes match). Showing it
    // read like a check that nobody could use. The check that people can use (a code from both public keys) comes with the SAS step.
    if (info.type === "ice-state") txt("ice-state", info.state);
    if (info.type === "turn-fallback") toast(info.message, "warn", "TURN");
  }

  // ── Pause / Resume ─────────────────────────────────────────────────────────────
  function togglePause() {
    _isPaused = !_isPaused;
    const btn = $("btn-pause");
    if (_isPaused) { WebRTC.pauseTransfer();  if (btn) btn.textContent = "Resume"; }
    else           { WebRTC.resumeTransfer(); if (btn) btn.textContent = "Pause";  }
  }

  // ── Timer ──────────────────────────────────────────────────────────────────────
  function _startTimer(remaining) {
    if (_timerStarted) return;
    _timerStarted = true;
    clearInterval(_timerInterval);
    let secs = Math.max(0, Math.round(remaining));
    const total = secs;
    _timerInterval = setInterval(() => {
      secs--;
      txt("timer", _fmtTime(secs));
      const fill = $("timer-fill");
      if (fill) {
        fill.style.width = Math.max(0, secs / total * 100) + "%";
        if (secs <= 60) fill.style.background = "var(--warn)";
      }
      if (secs <= 0) {
        clearInterval(_timerInterval);
	if (_sessionInUse()) {   // [STEP7d] was: _transferInitiated, which only the key owner ever sets — the joining device was reset in the middle of a transfer
        txt("timer", "");
	} else {
        txt("timer", "EXPIRED");
        toast("Session key expired. Please generate a new one.", "error", "KEY_EXPIRED");
        reset();
	}
      }
    }, 1000);
  }

  // ── Network badge (initial, from detectNetwork) ────────────────────────────────
  function _updateNetBadge(info) {
    const b = $("net-badge");
    if (!b) return;
    const names = { excellent: "Excellent", good: "Good", fair: "Fair", poor: "Slow" };   // [STEP20a2] no emoji
    b.textContent = `Network: ${names[info.quality] || info.quality}${info.rtt ? ` · ${info.rtt} ms` : ""}`;
    b.className   = `net-badge net-${info.quality}`;
    b.classList.remove("hidden");
  }

  // ── [STEP7c-2] Keep the screen on while files are moving ────────────────────────────────────────────────────────────
  // A phone that dims and locks its screen pauses the page and its network, and a long transfer stalls. The Screen Wake Lock
  // API (Chrome 84+, Firefox 126+, Safari 16.4+, HTTPS only) asks the browser not to dim the screen. The browser drops the lock
  // whenever the page is hidden, so it is asked for again when the page comes back. It is held from the first progress
  // until the batch is done (both devices), on Back, and when the connection could not be restored. Where it is not
  // available (or the user's battery saver says no) nothing changes: the transfer just runs without it.
  let _wl = null, _wlWanted = false, _wlBusy = false;
  async function _wlAcquire() {
    _wlWanted = true;
    if (_wl || _wlBusy || !("wakeLock" in navigator) || document.visibilityState !== "visible") return;
    _wlBusy = true;
    try {
      const s = await navigator.wakeLock.request("screen");
      if (!_wlWanted) { s.release().catch(() => { }); return; }
      _wl = s;
      s.addEventListener("release", () => { if (_wl === s) _wl = null; });
    } catch { /* refused: carry on without it */ }
    finally { _wlBusy = false; }
  }
  function _wlRelease() { _wlWanted = false; const s = _wl; _wl = null; if (s) s.release().catch(() => { }); }
  document.addEventListener("visibilitychange", () => { if (document.visibilityState === "visible" && _wlWanted && !_wl) _wlAcquire(); });

  // ── Session limits [STEP13] ──────────────────────────────────────────────────────
  // A session is the key and the secrets made from it, held in this page. It ends when (1) someone presses End session or Back,
  // (2) nothing has moved and nobody has touched this page for _SESS.idle (a warning with a countdown comes first), or (3) _SESS.cap has
  // passed since the key was made. All three end it the same way: the server forgets the key, the other device is told, and this page
  // drops its keys and the files it holds. The idle clock waits while the link to the other device is down (a lost link must stay
  // resumable); the time limit never waits, except that files which are moving are allowed to finish (at most _SESS.grace more).
  // These clocks run in this page: they protect against a tab that was forgotten, not against someone who changes the page's code.
  const _SESS = { cap: 2 * 3600 * 1000, idle: 10 * 60 * 1000, warn: 60 * 1000, grace: 30 * 60 * 1000, moving: 20 * 1000, wake: 2 * 60 * 1000 };
  let _lastAct = Date.now(), _lastProg = 0, _lastTick = Date.now();
  let _sessEver = false;   // the link to the other device has been open at least once in this session
  let _capHit = false;     // the time limit came while files were moving: nothing new may start, the session ends when they are done
  let _sessEnded = "";     // the other device ended the session and this page still holds files: the text for the bar
  let _sessMode = "";      // what the dialog is for: "" (closed) | "confirm" | "idle"
  function _touch() { _lastAct = Date.now(); }
  ["pointerdown", "keydown", "touchstart", "wheel"].forEach(t => document.addEventListener(t, _touch, { passive: true, capture: true }));
  document.addEventListener("pointermove", e => { if (e.pointerType === "mouse") _lastAct = Date.now(); }, { passive: true, capture: true });
  function _fmtHMS(ms) {
    const s = Math.max(0, Math.ceil(ms / 1000)), h = Math.floor(s / 3600), m = Math.floor((s % 3600) / 60), x = s % 60;
    return h ? `${h}:${String(m).padStart(2, "0")}:${String(x).padStart(2, "0")}` : `${m}:${String(x).padStart(2, "0")}`;
  }
  function _idleWords() { return _SESS.idle >= 60000 ? Math.round(_SESS.idle / 60000) + " minutes" : Math.round(_SESS.idle / 1000) + " seconds"; }
  function _capToast() { toast("The time limit of this session has been reached: nothing new can start. It ends when the files that are moving are done.", "warn"); }
  function _paintSessBar() {
    const bar = $("sessbar"); if (!bar) return;
    let on = false, text = "", warn = false;
    if (_sessEnded) { on = true; text = _sessEnded; }
    else if (_key && _sessEver && _sessT) {
      on = true; warn = _capHit;
      text = _capHit ? "Time limit reached — this session ends when the files that are moving are done"
                     : "Session ends in " + _fmtHMS(_sessT + _SESS.cap - Date.now());
    }
    bar.classList.toggle("hidden", !on);
    bar.classList.toggle("warn", warn);
    bar.classList.toggle("ended", !!_sessEnded);
    if (on) txt("sessbar-text", text);
    const e = $("sessbar-end"), c = $("sessbar-close");
    if (e) e.classList.toggle("hidden", !!_sessEnded);
    if (c) c.classList.toggle("hidden", !_sessEnded);
  }
  function _showSess(mode) {
    const fresh = _sessMode !== mode; _sessMode = mode;
    if (mode === "idle") {
      txt("sess-title", "Still there?"); txt("sess-end", "End now");
      txt("sess-desc", `Nothing has happened for ${_idleWords()}. The session ends in ${_fmtHMS(_lastAct + _SESS.idle + _SESS.warn - Date.now())}, on both devices. Tap anywhere to keep it open.`);
    } else {
      txt("sess-title", "End this session?"); txt("sess-end", "End session");
      txt("sess-desc", "This closes the connection on both devices and the key stops working." +
        (_D.in.done.size ? " The files you received are removed from this page, so save them first." : ""));
    }
    if (!fresh) return;
    show("sess-wrap");
    const k = $("sess-keep"); if (k) k.focus();   // the safe answer is the default one
  }
  function _hideSess() { _sessMode = ""; hide("sess-wrap"); }
  // ends the session for good: the server forgets the key and the other device is told (see signaling.py, "bye" with end), then this page
  // is wiped the way Back always wiped it. Back and New Transfer call this too (App.reset).
  function _endNow() {
    try { if (_key && _ws && _ws.readyState === 1) _ws.send(JSON.stringify({ type: "bye", end: true })); } catch { }
    reset();
  }
  function _endBy(why) {
    const msg = why === "idle" ? `The session ended after ${_idleWords()} without activity.`
              : why === "cap"  ? "The time limit of this session was reached, so it ended."
              :                  "Session ended. The key does not work any more.";
    // an automatic end never throws away what was received and not yet saved: the keys and the connection go, the files stay on the page
    if (why !== "user" && _D.in.done.size) {
      try { if (_key && _ws && _ws.readyState === 1) _ws.send(JSON.stringify({ type: "bye", end: true })); } catch { }
      _softEnd(msg, why === "idle" ? "Session ended after no activity. What this page already received stays here until you close it."
                                    : "Session ended at its time limit. What this page already received stays here until you close it.");
      return;
    }
    _endNow();
    toast(msg, why === "user" ? "info" : "warn");
  }
  // the other device ended the session. With nothing on this page worth keeping the page goes back to the start; otherwise the files
  // it already received (and the rows of what was sent) stay, but every key, the connection and the stored secrets are dropped.
  function _onPeerEnded() {
    if (!_key) return;
    const note = "The other device ended the session.";
    if (!(_transferInitiated || _D.in.totalCount > 0 || _D.out.totalCount > 0)) { reset(); toast(note, "warn"); return; }
    _softEnd(note, "Session ended by the other device. What this page already received stays here until you close it.");
  }
  function _softEnd(note, bar) {
    _wlRelease(); _ssWipe(); _unlockTab(); _reloaded = false; _restoredPending = false;
    _epoch++;
    clearTimeout(_wsTimer); _wsTimer = null; _wsAttempt = 0; _sk = ""; _rtcStarted = false; _ecdhSig = "";
    clearInterval(_timerInterval); _clearRcCountdown();
    WebRTC.close();
    try { _ws?.close(); } catch { }
    _ws = null; _key = null; _timerStarted = false; _peerReady = false; _act.out = false; _act.in = false;
    _sas = null; _sasVerified = false; _sasReq = false; _hsKey = ""; _hsConfirmed = false; _ls = ""; _linkKey = ""; _linkSecret = ""; _paintSas();
    clearTimeout(_helloTimer); _helloTimer = null; _hideApprove(); _hideOffer(); _hideSess();
    $("reconnect-banner")?.classList.add("hidden"); hide("rc-saved");
    _sessEnded = bar;
    _paintSessBar();
    toast(note, "warn");
  }
  function _sessTick() {
    const now = Date.now(), gap = now - _lastTick; _lastTick = now;
    if (!_key || !_sessT) { if (_sessMode) _hideSess(); _paintSessBar(); return; }
    const link = WebRTC.linkOpen();
    if (link) _sessEver = true;
    // the page was asleep (laptop lid, phone in a pocket): whoever wakes it gets the warning's full countdown, not an instant end
    if (gap > _SESS.wake) _lastAct = Math.max(_lastAct, now - _SESS.idle);
    const left = _sessT + _SESS.cap - now;
    if (left <= 0) {
      if (now - _lastProg < _SESS.moving && -left < _SESS.grace) {
        if (!_capHit) { _capHit = true; _capToast(); }
      } else { _endBy("cap"); return; }
    }
    if (!link) { _lastAct = now; if (_sessMode === "idle") _hideSess(); }
    else {
      const idle = now - _lastAct;
      if (idle >= _SESS.idle + _SESS.warn) { _endBy("idle"); return; }
      if (idle >= _SESS.idle) { if (_sessMode !== "confirm") _showSess("idle"); }
      else if (_sessMode === "idle") _hideSess();
    }
    _paintSessBar();
  }
  setInterval(_sessTick, 1000);

  // ── Reset ──────────────────────────────────────────────────────────────────────
  function reset() {
    _wlRelease();   // [STEP7c-2]
    _ssWipe(); _unlockTab(); _reloaded = false; _restoredPending = false; _restartOut = false;   // [STEP8a]
    _epoch++;   // [STEP7c-0] everything still in flight from the old session is now stale
    _sessT = 0; _sessEver = false; _capHit = false; _sessEnded = ""; _hideSess(); _lastAct = Date.now(); _lastProg = 0; _paintSessBar();   // [STEP13]
    clearTimeout(_wsTimer); _wsTimer = null; _wsAttempt = 0; _sk = ""; _rtcStarted = false; _ecdhSig = "";   // [STEP7c-1]
    clearInterval(_timerInterval);
    _clearRcCountdown();
    WebRTC.close();
    _dlUrls.forEach(u => { try { URL.revokeObjectURL(u); } catch { } }); _dlUrls = [];   // [STEP7b]
    try { WebRTC.discardReceived(); } catch { }
    Crypto.reset();
    try { _ws?.close(); } catch { }

    _role = null; _key = null; _ws = null; _iceServers = []; _netInfo = null;
    _timerStarted = false; _wsRetries = 0; _files = []; _pendingQueue = null;
    _isPaused = false; _resumeFile = 0; _resumeChunk = 0;
    _ecdhReady = false; _ecdhPeerBuf = null; _ecdhSent = false;
    _sas = null; _sasVerified = false; _sasReq = false; _hsKey = ""; _hsConfirmed = false; _hsChain = Promise.resolve();   // [STEP11a]
    _ls = ""; _linkKey = ""; _linkSecret = ""; _sasAuto = false;   // [STEP11b]
    { const c = $("sas-req"); if (c) c.checked = false; } _paintSas();

    // [UX-1] Reset overall progress state
    // [STEP7a-2] old rows and the receiver's duplicate-delivery set must not survive into the next transfer
    _D = { out: _newDir(), in: _newDir() };
    // [STEP7d]
    _twoWay = false; _offerQ = []; _offerShown = null; _hideOffer(); _gateLabel = ""; _backFiles = []; _act.out = false; _act.in = false;
    stopScan(); hideQRFull();   // [STEP7e-1]
    _gate = { approved: null, cand: null, hold: false }; _myToken = null; _recvApproved = false;   // [STEP7e-2]
    clearTimeout(_helloTimer); _helloTimer = null; _hideApprove(); hide("link-note");
    txt("recv-wait-title", "Connected — Waiting for Sender"); txt("recv-status", "Waiting for sender to begin…");
    ["send-file-list", "file-list", "recv-file-list", "download-list", "x-file-list", "y-file-list", "y-download-list", "offer-list"].forEach(id => { const el = $(id); if (el) el.innerHTML = ""; });
    _transferInitiated = false; _peerReady = false;
    txt("x-status", ""); txt("y-status", "");   // [STEP7d]

    clearToast();
    $("reconnect-banner")?.classList.add("hidden");
    hide("overall-progress");
    hide("rop-overall-progress");
    hide("xop-overall-progress");   // [STEP7d]
    hide("yop-overall-progress");
    hide("net-badge");
    hide("rc-saved");

    // Reset overall bar state
    ["op-fill", "rop-fill", "xop-fill", "yop-fill"].forEach(id => {
      const el = $(id);
      if (el) {
        el.style.width = "0%";
        el.classList.remove("op-done", "op-paused", "op-failed");
      }
    });
    document.querySelectorAll(".overall-progress").forEach(el => el.classList.remove("op-all-done"));   // [STEP7d] these used to stay green into the next session
    ["op", "rop", "xop", "yop"].forEach(p => { const e = $(p + "-pct"); if (e) { e.style.color = ""; e.textContent = "0%"; } });

    // [STEP7a-2] first step of each .steps container, not only of the whole page
    document.querySelectorAll(".steps").forEach(c => {
      c.querySelectorAll(".step").forEach((s, i) => s.classList.toggle("hidden", i !== 0));   // [STEP10b] (the steps are inside the two panes now)
    });
    // [STEP7c-0] leftovers of the previous session that made the next one start wrong:
    //   the "Add More / Done Sending" buttons instead of Pause, the old key + QR, the chosen file, the typed key
    { const fi = $("file-input"); if (fi) fi.value = "";
      const ki = $("recv-key-input"); if (ki) ki.value = "";
      txt("key-display", "────────────"); hide("qr-wrap"); html("qr-canvas", ""); _setLive(false);   // [STEP10b]
      html("transfer-controls", `<button class="btn-secondary" id="btn-pause" data-click="togglePause">Pause</button>`);
      const gb = $("btn-gen"); if (gb) { gb.disabled = false; gb.textContent = "Generate Key"; } }
    showScreen("scr-home");
  }

  // ── Utilities ───────────────────────────────────────────────────────────────────
  function _fmtBytes(b) {
    if (!b) return "0 B";
    if (b < 1024) return b + " B";
    if (b < 1048576) return (b / 1024).toFixed(1) + " KB";
    if (b < 1073741824) return (b / 1048576).toFixed(2) + " MB";
    return (b / 1073741824).toFixed(2) + " GB";
  }
  function _fmtTime(s) {
    if (!s || s < 0) return "0:00";
    return `${Math.floor(s / 60)}:${String(Math.floor(s % 60)).padStart(2, "0")}`;
  }
  function _esc(str) {
    return String(str).replace(/[&<>"']/g, c =>
      ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);
  }

  // [STEP14] Clicks, file pickers, typing and Enter are handled here, not by inline "onclick" attributes in the markup (a page policy that
  // forbids inline scripts would block those). The markup only says WHAT to do — data-click="name" (+ data-arg), data-change="name",
  // data-enter="name", data-upper — and only the names in _ACT can be called, so injected markup cannot reach any other function.
  const _ACT = { chooseSender, chooseReceiver, generateKey, copyKey, filesSelected, removeFile, addMoreFiles, doneAdding,
                 joinSession, scanQR, sendBack, togglePause, reset: _endNow };
  function _dispatch(el, attr, arg) {
    const name = el.getAttribute(attr);
    if (Object.prototype.hasOwnProperty.call(_ACT, name)) _ACT[name](arg);
  }
  const _near = (ev, sel) => (ev.target instanceof Element ? ev.target.closest(sel) : null);
  document.addEventListener("click", ev => {
    const el = _near(ev, "[data-click]");
    if (!el || el.disabled) return;
    const a = el.getAttribute("data-arg");
    _dispatch(el, "data-click", a === null ? undefined : (/^\d+$/.test(a) ? Number(a) : a));
  }, true);
  document.addEventListener("change", ev => { const el = _near(ev, "[data-change]"); if (el) _dispatch(el, "data-change", el); }, true);
  document.addEventListener("input", ev => {
    const el = ev.target;
    if (el instanceof HTMLInputElement && el.hasAttribute("data-upper")) { const u = el.value.toUpperCase(); if (u !== el.value) el.value = u; }
  }, true);
  document.addEventListener("keydown", ev => { const el = _near(ev, "[data-enter]"); if (el && ev.key === "Enter") _dispatch(el, "data-enter"); }, true);

  return {
    chooseSender, chooseReceiver,
    generateKey, copyKey,
    filesSelected, removeFile, addMoreFiles, doneAdding,
    joinSession, scanQR, stopScan, parseKey, parseSecret, showQRFull, hideQRFull,   // [STEP7e-1]
    togglePause, reset: _endNow,   // [STEP13] Back and New Transfer end the session on the server too, and tell the other device
    sendBack,   // [STEP7d]
    sessionOpen: () => !!_key,   // [STEP10c] (the sidebar dot)
    toast,
  };
})();
