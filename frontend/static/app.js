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
    return fetch(url, opts);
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

  // ECDH
  let _ecdhReady   = false;
  let _ecdhPeerBuf = null;
  let _ecdhSent    = false;

  // Multi-file
  let _files        = [];
  let _pendingQueue = null;
  let _isPaused     = false;
  let _resumeFile   = 0;
  let _resumeChunk  = 0;

  // ── [UX-1] Overall Progress State ────────────────────────────────────────────
  let _totalBytes      = 0;      // sum of all file sizes in queue
  let _fileBytesSent   = {};     // {fileIndex: bytesForThatFile}
  let _completedFiles  = 0;      // count of fully completed files
  let _transferInitiated = false;   // NEW — tracks if THIS sender already started sending
  let _completedFileIndexes = new Set(); 	//NEW - prevent duplicate delivery
  let _totalFileCount  = 0;      // total files in queue
  let _transferStart   = 0;      // Date.now() when first chunk fires

  // [UX-4] rAF throttle + speed smoothing
  let _rafPending    = false;
  let _lastProgData  = {};
  const _speedBuf    = [];
  const _SPEED_BUF_N = 6;        // rolling average over 6 samples ≈ 600ms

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

  // ── Role Selection ────────────────────────────────────────────────────────────
  function chooseSender()   { _role = "sender";   showScreen("scr-sender"); }
  function chooseReceiver() { _role = "receiver";  showScreen("scr-receiver"); }

  // ── Generate Key ───────────────────────────────────────────────────────────────
  async function generateKey() {
    const btn = $("btn-gen");
    if (btn) { btn.disabled = true; btn.textContent = "Generating…"; }
    clearToast();
    try {
      const res  = await _safeFetch(BACKEND.http + "/generate-key", { method: "POST" });
      const data = await res.json();
      if (!res.ok) throw new Error(data.detail || data.message || `HTTP ${res.status}`);

      _key        = data.key;
      _iceServers = data.ice_servers || [];

      const remaining = Math.max(0, Math.round(data.expires_at_utc - data.server_time_utc));
      txt("key-display", _key);
      showStep("step-sharekey");
      showStep("step-files");
      _startTimer(remaining);
      _renderQR(_key);

      _netInfo = await Optimizer.detectNetwork(BACKEND.http);
      _updateNetBadge(_netInfo);

      await Crypto.generateKeypair();
      _ecdhReady = true;
      if (_ecdhPeerBuf) {
        await _processEcdhPeer(_ecdhPeerBuf.pubkey, _ecdhPeerBuf.saltB64);
        _ecdhPeerBuf = null;
      }
      _connectWS("sender");
    } catch (e) {
      toast("Server error: " + e.message, "error", "CONNECT_FAILED");
    } finally {
      if (btn) { btn.disabled = false; btn.textContent = "Generate Key"; }
    }
  }

  function copyKey() {
    navigator.clipboard.writeText(_key || "").then(() => {
      const b = document.querySelector(".copy-btn");
      if (b) { b.textContent = "✓ Copied"; setTimeout(() => b.textContent = "⎘ Copy", 2000); }
    });
  }

  // ── QR Code ──────────────────────────────────────────────────────────────────
  function _renderQR(key) {
    const el = $("qr-canvas");
    if (!el || typeof QRCode === "undefined") return;
    el.innerHTML = "";
    new QRCode(el, {
      text: key, width: 160, height: 160,
      colorDark: "#00e5a0", colorLight: "#111118",
      correctLevel: QRCode.CorrectLevel.M,
    });
    show("qr-wrap");
  }

  async function scanQR() {
    const video = $("qr-video");
    if (!video) return;
    show("qr-scan-wrap");
    try {
      const stream = await navigator.mediaDevices.getUserMedia({ video: { facingMode: "environment" } });
      video.srcObject = stream;
      video.play();
      const canvas = document.createElement("canvas");
      const ctx    = canvas.getContext("2d");
      const tick   = () => {
        if (video.readyState === video.HAVE_ENOUGH_DATA) {
          canvas.width = video.videoWidth; canvas.height = video.videoHeight;
          ctx.drawImage(video, 0, 0);
          const img = ctx.getImageData(0, 0, canvas.width, canvas.height);
          if (typeof jsQR !== "undefined") {
            const code = jsQR(img.data, img.width, img.height);
            if (code && code.data) {
              stream.getTracks().forEach(t => t.stop());
              hide("qr-scan-wrap");
              const inp = $("recv-key-input");
              if (inp) inp.value = code.data.toUpperCase();
              return;
            }
          }
        }
        requestAnimationFrame(tick);
      };
      requestAnimationFrame(tick);
    } catch (e) {
      hide("qr-scan-wrap");
      toast("Camera access denied or unavailable", "warn");
    }
  }

  // ── File Selection ────────────────────────────────────────────────────────────
  function filesSelected(input) {
    const newFiles = Array.from(input.files || []);
    if (!newFiles.length) return;
    _addFiles(newFiles);
  }

  async function _addFiles(newFiles) {
    for (const f of newFiles) {
      const screen = await Optimizer.screenFile(f);
      if (!screen.safe) { toast(screen.reason, "error", "FILE_BLOCKED"); continue; }
      _files.push({ file: f, blob: null, meta: null });
    }
    _renderFileList();
  }

  function _renderFileList() {
    const list = $("file-list");
    if (!list) return;
    if (_files.length === 0) { list.innerHTML = ""; return; }
    list.innerHTML = _files.map((f, i) => `
      <div class="file-item" id="fi-${i}">
        <span class="file-name">${_esc(f.file.name)}</span>
        <span class="file-size">${_fmtBytes(f.file.size)}</span>
        <button class="file-remove" onclick="App.removeFile(${i})">✕</button>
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


  async function addMoreFiles(input) {
    const newFiles = Array.from(input.files || []);
    if (!newFiles.length) return;
    const queue = [];
    for (const f of newFiles) {
      const screen = await Optimizer.screenFile(f);
      if (!screen.safe) { toast(screen.reason, "error", "FILE_BLOCKED"); continue; }
      try {
        const opt  = await Optimizer.optimize(f, _netInfo);
        const sha  = await Crypto.sha256(opt.blob);
        const meta = {
          name: f.name, size: f.size,
          mimeType: opt.mime, sha256: sha,
          wasCompressed: opt.wasCompressed,
        };
        queue.push({ blob: opt.blob, meta });
        _totalBytes     += f.size;
        _totalFileCount += 1;
        _files.push({ file: f, blob: opt.blob, meta });
      } catch (e) {
        toast(`Blocked: ${e.message}`, "error", "FILE_BLOCKED");
      }
    }
    if (!queue.length) return;
    _ws.send(JSON.stringify({
      type: "file-manifest",
      files: queue.map(q => ({
        name: q.meta.name, size: q.meta.size,
        mimeType: q.meta.mimeType,
        totalChunks: Math.ceil(q.blob.size / (Optimizer.chunkSize(_netInfo?.quality || "good"))),
        sha256: q.meta.sha256,
      })),
    }));
    WebRTC.appendQueue(queue);
    toast(`${queue.length} file(s) added to queue`, "success");
  }

  function doneAdding() {
    WebRTC.finalizeTransfer();
    const ctrl = $("transfer-controls");
    if (ctrl) {
      ctrl.innerHTML = `<button class="btn-secondary" id="btn-pause" onclick="App.togglePause()">⏸ Pause</button>`;
    }
    txt("sender-status", "Transfer complete.");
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

  // ── Receiver: Join ────────────────────────────────────────────────────────────
  let _joiningSession = false;

async function joinSession() {
    if (_joiningSession) return;
    _joiningSession = true;
    try {
      const key = ($("recv-key-input")?.value || "").trim().toUpperCase();
      if (key.length < 8) { toast("Enter the full session key", "error", "KEY_SHORT"); return; }
      _key = key;
      clearToast();
      try {
        const iceRes  = await _safeFetch(BACKEND.http + "/ice-servers");
        if (iceRes.ok) {
          const iceData = await iceRes.json();
          _iceServers   = iceData.ice_servers || [];
        }
      } catch { _iceServers = []; }
      _netInfo = await Optimizer.detectNetwork(BACKEND.http);
      _updateNetBadge(_netInfo);
      await Crypto.generateKeypair();
      _ecdhReady = true;
      _connectWS("receiver");
      showStep("step-recv-wait");
    } finally {
      _joiningSession = false;
    }
}	
  // ── WebSocket ──────────────────────────────────────────────────────────────────
  function _connectWS(role) {
    if (!_key) return;
    if (_backendBlocked) {
      toast("Backend origin validation failed — connection blocked.", "error", "ORIGIN_BLOCKED");
      return;
    }
    _ws = new WebSocket(`${BACKEND.ws}/ws/${_key}/${role}`);
    _ws.onopen  = () => { _wsRetries = 0; };
    _ws.onerror = () => {};
    _ws.onclose = ({ code }) => {
      if (_wsRetries < 3 && !["4001","4002"].includes(String(code))) {
        _wsRetries++;
        setTimeout(() => _connectWS(role), 1000 * _wsRetries);
      }
    };
    _ws.onmessage = ({ data }) => {
      try { _handleSignal(JSON.parse(data)); } catch { }
    };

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
    });
  }

  function _handleSignal(msg) {
    switch (msg.type) {
      case "connected":
        if (!_timerStarted) _startTimer(msg.time_remaining);
        _resumeFile  = msg.resume_file_index || 0;
        _resumeChunk = msg.resume_chunk      || 0;
        if (_role === "sender") txt("sender-status", `Session active · ${_fmtTime(msg.time_remaining)} remaining`);
        else txt("recv-status", `Connected — session expires in ${_fmtTime(msg.time_remaining)}`);
        return;
      case "ready":
        if (_role === "sender") _onBothReady();
        else txt("recv-status", "Sender connected — preparing…");
        return;
      case "waiting":
        txt("sender-status", msg.message);
        return;
      case "peer-disconnected":
        _onReconnecting({ message: msg.message });
        return;
      case "error":
        _onError({ code: msg.code, message: msg.message });
        return;
    }
    if (msg.type === "ecdh-pubkey") {
      _handleEcdh(msg.pubkey, msg.salt_b64);
      return;
    }
    WebRTC.handleSignal(msg);
  }

  // ── ECDH ───────────────────────────────────────────────────────────────────────
  async function _handleEcdh(pubkey, saltB64) {
    if (!_ecdhReady) { _ecdhPeerBuf = { pubkey, saltB64 }; return; }
    await _processEcdhPeer(pubkey, saltB64);
  }

  async function _processEcdhPeer(pubkey, saltB64) {
    try {
      const fp = await Crypto.deriveSharedKey(pubkey, saltB64);
      _onConnInfo({ type: "fingerprint", fingerprint: fp });
      if (_role === "receiver" && !_ecdhSent && _ws?.readyState === WebSocket.OPEN) {
        _ws.send(JSON.stringify({ type: "ecdh-pubkey", pubkey: Crypto.getPublicKeyB64() }));
        _ecdhSent = true;
      }
    } catch (e) {
      toast("Encryption handshake failed", "error", "ECDH_FAILED");
    }
  }

  // ── Transfer Initiation ───────────────────────────────────────────────────────
  async function _onBothReady(isReconnect = false) {
    if (_role !== "sender" || !_files.length) return;
    if (_transferInitiated && !isReconnect) return;
_transferInitiated = true;
    showStep("step-transferring");
    console.log("DEBUG _files at transfer start:", _files.length, _files.map(f => f.file.name));

    const queue = [];
    let totalSz = 0;
    for (let i = 0; i < _files.length; i++) {
      try {
        const opt = await Optimizer.optimize(_files[i].file, _netInfo);
        const sha = await Crypto.sha256(opt.blob);
        _files[i].blob = opt.blob;
        _files[i].meta = {
          name:          _files[i].file.name,
          size:          _files[i].file.size,
          mimeType:      opt.mime,
          sha256:        sha,
          wasCompressed: opt.wasCompressed,
        };
        queue.push({ blob: opt.blob, meta: _files[i].meta });
        totalSz += _files[i].file.size;

        // Build file row in send-file-list
	 const sendList = $("send-file-list");
        if (sendList && !$(`fi-${i}`)) {
          const div = document.createElement("div");
          div.className = "file-item"; div.id = `fi-${i}`;
          div.innerHTML = `<span class="file-name">${_esc(_files[i].file.name)}</span>
            <span class="file-size">${_esc(opt.decision)}</span>
            <div class="file-progress" id="fp-${i}">
              <div class="prog-bar"><div class="prog-fill" id="pfill-${i}"></div></div>
              <span class="prog-label" id="plbl-${i}">0%</span>
              <span class="prog-speed" id="pspd-${i}"></span>
              <span class="prog-int" id="pint-${i}"></span>
            </div>`;
          sendList.appendChild(div);
        }
      } catch (e) {
	console.error("DEBUG optimize failed:", _files[i].file.name, e);
        toast(`File "${_files[i].file.name}" blocked: ${e.message}`, "error", "FILE_BLOCKED");
        continue;
      }
    }

    // [UX-1] Initialise overall progress tracking
    _totalBytes     = totalSz;
    _totalFileCount = queue.length;
    _completedFiles = 0;
    _fileBytesSent  = {};
    _transferStart  = 0;
    _speedBuf.length = 0;

    _ws.send(JSON.stringify({
      type: "file-manifest",
      files: queue.map((q, i) => ({
        name:        q.meta.name,
        size:        q.meta.size,
        mimeType:    q.meta.mimeType,
        totalChunks: Math.ceil(q.blob.size / (_netInfo ? Optimizer.chunkSize(_netInfo.quality) : 65536)),
        sha256:      q.meta.sha256,
      })),
    }));

    if (!_ecdhSent && _ws?.readyState === WebSocket.OPEN) {
      const saltBytes = crypto.getRandomValues(new Uint8Array(32));
      const saltB64   = btoa(String.fromCharCode(...saltBytes));
      Crypto.setSenderSalt(saltBytes);
      _ws.send(JSON.stringify({
        type: "ecdh-pubkey", pubkey: Crypto.getPublicKeyB64(), salt_b64: saltB64,
      }));
      _ecdhSent = true;
    }

    if (_netInfo) WebRTC.setChunkSize(Optimizer.chunkSize(_netInfo.quality));
    WebRTC.setQueue(queue);
    _pendingQueue = queue;
    await WebRTC.createOffer(_resumeFile, _resumeChunk);
  }

  function _onReady(msg) {
    if (msg?.channelOpen) {
      _startActualTransfer();
    } else if (msg?.reconnect) {
      _ecdhSent    = false;
      _resumeFile  = msg.resumeFile  || 0;
      _resumeChunk = msg.resumeChunk || 0;
      _onBothReady(true);
    } else {
      _onBothReady();
    }
  }

  async function _startActualTransfer(waited = 0) {
    if (!_pendingQueue) return;
    if (!Crypto.isReady()) {
      if (waited >= 10000) { toast("Encryption handshake timed out", "error", "ECDH_TIMEOUT"); return; }
      const backoff = Math.min(800, 200 * Math.ceil((waited + 1) / 200));
      setTimeout(() => _startActualTransfer(waited + backoff), backoff);
      return;
    }
    await WebRTC.startTransfer(_resumeFile, _resumeChunk);
  }

  // ── Receiver callbacks ─────────────────────────────────────────────────────────
  function _onPeerMeta({ resumeFile, resumeChunk }) {
    if (_role !== "receiver") return;
    showStep("step-recv-transfer");
    txt("recv-status", "Receiving files…");
    if (!_ecdhSent && _ecdhReady && _ws?.readyState === WebSocket.OPEN) {
      _ws.send(JSON.stringify({ type: "ecdh-pubkey", pubkey: Crypto.getPublicKeyB64() }));
      _ecdhSent = true;
    }
  }

  function _onFileStart(meta) {
    if (_role !== "receiver") return;
    // Update total count for overall progress
    if (meta.queueLen) _totalFileCount = meta.queueLen;

    txt("recv-status", `Receiving "${_esc(meta.name)}" (file ${(meta.fileIndex||0)+1}/${meta.queueLen||1})`);
    let row = $(`rfi-${meta.fileIndex}`);
    if (!row) {
      const list = $("recv-file-list");
      if (list) {
        const div = document.createElement("div");
        div.className = "file-item"; div.id = `rfi-${meta.fileIndex}`;
        div.innerHTML = `<span class="file-name">${_esc(meta.name)}</span>
          <span class="file-size">${_fmtBytes(meta.size)}</span>
          <div class="file-progress" id="rfp-${meta.fileIndex}">
            <div class="prog-bar"><div class="prog-fill" id="rpfill-${meta.fileIndex}"></div></div>
            <span class="prog-label" id="rplbl-${meta.fileIndex}">0%</span>
            <span class="prog-speed" id="rpspd-${meta.fileIndex}"></span>
            <span class="prog-int"   id="rpint-${meta.fileIndex}"></span>
          </div>`;
        list.appendChild(div);
      }
    }
    // Accumulate total size for receiver overall progress
    if (meta.size) _totalBytes += meta.size;
  }

  function _onFileComplete({ buffer, meta, fileIndex }) {
    if (_completedFileIndexes.has(fileIndex)) return;
    _completedFileIndexes.add(fileIndex);
    const mime = meta.mimeType || "application/octet-stream";
    const blob = new Blob([buffer], { type: mime });
    const url  = URL.createObjectURL(blob);
    const a    = document.createElement("a");
    a.href      = url;
    a.download  = meta.name;
    a.textContent = `⬇ ${_esc(meta.name)} (${_fmtBytes(buffer.byteLength)})`;
    a.className = "dl-link";

    const dl = $("download-list");
    if (dl) dl.appendChild(a);
    showStep("step-downloads");

    // Mark file row green
    const rowId = _role === "sender" ? `fi-${fileIndex}` : `rfi-${fileIndex}`;
    const row   = $(rowId);
    if (row) row.classList.add("file-done");

    _setProgress(fileIndex, 100, 0, null, true);

    // [UX-1] Update completed count for overall progress
    _completedFiles++;
  }

  function _onAllComplete() {
    if (_role === "sender") showScreen("scr-done");
    else txt("recv-status", "All files received ✅");

    // [UX-5] Green success state on overall bar
    const pfx  = _role === "sender" ? "op" : "rop";
    const fill = $(`${pfx}-fill`);
    if (fill) { fill.classList.add("op-done"); fill.style.width = "100%"; }

    const pctEl = $(`${pfx}-pct`);
    if (pctEl) { pctEl.textContent = "100%"; pctEl.style.color = "var(--accent)"; }

    const elapsed = _transferStart > 0 ? Math.round((Date.now() - _transferStart) / 1000) : 0;
    const etaEl = $(`${pfx}-eta`);
    if (etaEl && elapsed > 0) etaEl.textContent = "Done in " + _fmtTime(elapsed);

    const filesEl = $(`${pfx}-files`);
    if (filesEl) filesEl.textContent = `All ${_totalFileCount} file${_totalFileCount !== 1 ? "s" : ""} complete`;

    const op = $(_role === "sender" ? "overall-progress" : "rop-overall-progress");
    if (op) op.classList.add("op-all-done");

    // Hide net-badge on complete
    hide("net-badge");

    toast(
      `All ${_totalFileCount} file${_totalFileCount !== 1 ? "s" : ""} transferred successfully ✓`,
      "success"
    );
  }


  function _onWaitingForMore() {
    if (_role !== "sender") return;
    const ctrl = $("transfer-controls");
    if (ctrl) {
      ctrl.innerHTML = `
        <label class="btn-secondary" for="more-file-input">
          ➕ Add More Files
        </label>
        <input type="file" id="more-file-input" multiple hidden
               onchange="App.addMoreFiles(this)"/>
        <button class="btn-primary" onclick="App.doneAdding()">
          ✅ Done Sending
        </button>`;
    }
    txt("sender-status", "Batch complete — add more files or click Done.");
  }

  function _onIntegrity({ ok, fileIndex, name, reason }) {
    const id = _role === "receiver" ? `rpint-${fileIndex}` : `pint-${fileIndex}`;
    txt(id, ok ? "✅ SHA-256 OK" : `❌ ${reason || "Hash mismatch"}`);
    if (!ok) toast(`File "${name}" integrity check failed`, "error", "INTEGRITY_FAIL");
  }

  // ── [UX-1] + [UX-4] Progress — throttled + overall update ────────────────────
  function _onProgress({ fileIndex, pct, speed, sent, total, eta }) {
    // Track bytes per file (for accurate cumulative total)
    _fileBytesSent[fileIndex] = sent;
    if (_transferStart === 0) _transferStart = Date.now();
    _lastProgData = { fileIndex, pct, speed, sent, total, eta };

    // Schedule single DOM update on next animation frame
    if (!_rafPending) {
      _rafPending = true;
      requestAnimationFrame(() => {
        _rafPending = false;
        const d = _lastProgData;
        const smoothed = _smoothSpeed(d.speed);
        _setProgress(d.fileIndex, d.pct, smoothed, d.eta, false);
        _updateOverallProgress(smoothed);
        _updateNetQuality(smoothed);       // [UX-3]
      });
    }
  }

  // [UX-4] Rolling average speed smoother
  function _smoothSpeed(currentSpeed) {
    _speedBuf.push(currentSpeed);
    if (_speedBuf.length > _SPEED_BUF_N) _speedBuf.shift();
    return _speedBuf.reduce((a, b) => a + b, 0) / _speedBuf.length;
  }

  // [UX-1] Update the overall progress bar
  function _updateOverallProgress(smoothedSpeed) {
    const cumulativeSent = Object.values(_fileBytesSent).reduce((a, b) => a + b, 0);
    const total = _totalBytes;
    const pct   = total > 0 ? Math.round(cumulativeSent / total * 100) : 0;

    const elapsed = (Date.now() - _transferStart) / 1000;
    const spd     = elapsed > 0 ? cumulativeSent / elapsed : 0;
    const eta     = spd > 0 && total > 0 ? Math.ceil((total - cumulativeSent) / spd) : null;

    const isSender = _role === "sender";
    const pfx = isSender ? "op" : "rop";
    const opId = isSender ? "overall-progress" : "rop-overall-progress";

    // Show bar on first call
    const op = $(opId);
    if (op && op.classList.contains("hidden")) op.classList.remove("hidden");

    const fill = $(`${pfx}-fill`);
    if (fill) fill.style.width = pct + "%";

    const pctEl = $(`${pfx}-pct`);
    if (pctEl) pctEl.textContent = pct + "%";

    const filesEl = $(`${pfx}-files`);
    if (filesEl) filesEl.textContent = `${_completedFiles} / ${_totalFileCount} files`;

    const bytesEl = $(`${pfx}-bytes`);
    if (bytesEl) bytesEl.textContent = total > 0
      ? `${_fmtBytes(cumulativeSent)} of ${_fmtBytes(total)}`
      : "";

    const spdEl = $(`${pfx}-speed`);
    if (spdEl) spdEl.textContent = spd > 0 ? _fmtBytes(spd) + "/s" : "";

    const etaEl = $(`${pfx}-eta`);
    if (etaEl) etaEl.textContent = eta ? "ETA " + _fmtTime(eta) : "";
  }

  function _setProgress(idx, pct, speed, eta, done) {
    const pfx  = _role === "sender" ? "" : "r";
    const fill = $(`${pfx}pfill-${idx}`);
    const lbl  = $(`${pfx}plbl-${idx}`);
    const spd  = $(`${pfx}pspd-${idx}`);
    if (fill) fill.style.width = pct + "%";
    if (lbl)  lbl.textContent  = pct + "%";
    if (spd)  spd.textContent  = speed > 0
      ? _fmtBytes(speed) + "/s" + (eta ? ` · ETA ${_fmtTime(eta)}` : "")
      : "";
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
      hide("reconnect-banner");
      _clearRcCountdown();

      // Freeze overall bar red
      const pfx  = _role === "sender" ? "op" : "rop";
      const fill = $(`${pfx}-fill`);
      if (fill) {
        fill.classList.remove("op-paused");
        fill.classList.add("op-failed");
      }

      // Figure out how much was sent
      const sent  = Object.values(_fileBytesSent).reduce((a, b) => a + b, 0);
      const total = _totalBytes;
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
            <button class="btn-secondary" onclick="App.reset()">Start New Transfer</button>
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
    const sent = Object.values(_fileBytesSent).reduce((a, b) => a + b, 0);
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

    // Freeze overall progress bar
    const pfx  = _role === "sender" ? "op" : "rop";
    const fill = $(`${pfx}-fill`);
    if (fill) fill.classList.add("op-paused");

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

    // Unfreeze progress bar
    const pfx  = _role === "sender" ? "op" : "rop";
    const fill = $(`${pfx}-fill`);
    if (fill) fill.classList.remove("op-paused");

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
        b.textContent = info.isRelay ? "🔄 TURN Relay" : "⚡ P2P Direct";
        b.className   = `conn-badge ${info.isRelay ? "relay" : "direct"}`;
        b.classList.remove("hidden");
      }
      _hideReconnectBanner();  // [UX-2] proper reconnect success handling
      clearToast();
    }
    if (info.type === "fingerprint") {
      txt("fp-display", "🔑 " + info.fingerprint);
      show("fp-wrap");
    }
    if (info.type === "ice-state") txt("ice-state", info.state);
    if (info.type === "turn-fallback") toast(info.message, "warn", "TURN");
  }

  // ── Pause / Resume ─────────────────────────────────────────────────────────────
  function togglePause() {
    _isPaused = !_isPaused;
    const btn = $("btn-pause");
    if (_isPaused) { WebRTC.pauseTransfer();  if (btn) btn.textContent = "▶ Resume"; }
    else           { WebRTC.resumeTransfer(); if (btn) btn.textContent = "⏸ Pause";  }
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
        txt("timer", "EXPIRED");
        toast("Session key expired. Please generate a new one.", "error", "KEY_EXPIRED");
        reset();
      }
    }, 1000);
  }

  // ── Network badge (initial, from detectNetwork) ────────────────────────────────
  function _updateNetBadge(info) {
    const b = $("net-badge");
    if (!b) return;
    const icons = { excellent: "📶", good: "📶", fair: "📡", poor: "🐢" };
    b.textContent = `${icons[info.quality] || "📡"} ${info.quality.toUpperCase()}${info.rtt ? ` (${info.rtt}ms)` : ""}`;
    b.className   = `net-badge net-${info.quality}`;
    b.classList.remove("hidden");
  }

  // ── Reset ──────────────────────────────────────────────────────────────────────
  function reset() {
    clearInterval(_timerInterval);
    _clearRcCountdown();
    WebRTC.close();
    Crypto.reset();
    try { _ws?.close(); } catch { }

    _role = null; _key = null; _ws = null; _iceServers = []; _netInfo = null;
    _timerStarted = false; _wsRetries = 0; _files = []; _pendingQueue = null;
    _isPaused = false; _resumeFile = 0; _resumeChunk = 0;
    _ecdhReady = false; _ecdhPeerBuf = null; _ecdhSent = false;

    // [UX-1] Reset overall progress state
    _totalBytes = 0; _fileBytesSent = {}; _completedFiles = 0;
    _totalFileCount = 0; _transferStart = 0; _transferInitiated = false;
    _rafPending = false; _lastProgData = {};
    _speedBuf.length = 0;

    clearToast();
    $("reconnect-banner")?.classList.add("hidden");
    hide("overall-progress");
    hide("rop-overall-progress");
    hide("net-badge");
    hide("rc-saved");

    // Reset overall bar state
    ["op-fill", "rop-fill"].forEach(id => {
      const el = $(id);
      if (el) {
        el.style.width = "0%";
        el.classList.remove("op-done", "op-paused", "op-failed");
      }
    });

    document.querySelectorAll(".step").forEach((s, i) => {
      i === 0 ? s.classList.remove("hidden") : s.classList.add("hidden");
    });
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

  return {
    chooseSender, chooseReceiver,
    generateKey, copyKey,
    filesSelected, removeFile, addMoreFiles, doneAdding,
    joinSession, scanQR,
    togglePause, reset,
    toast,
  };
})();
