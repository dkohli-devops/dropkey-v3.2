/**
 * webrtc.js v4 — Production WebRTC DataChannel Engine  [STEP7b: large files]
 *
 * Features:
 *   - Multi-file queue: sends files[0..N] sequentially
 *   - ECDH key exchange (pubkey sent before offer)
 *   - AES-GCM per-chunk encryption; the chunk position is authenticated (see Crypto.sealChunk)
 *   - Integrity: every chunk is authenticated, and the whole file is checked against a SHA-256 digest of the
 *     per-chunk SHA-256 hashes — computed while sending/receiving, so nothing ever needs the whole file in memory
 *   - Receiver writes each chunk at its own offset (Sink: RAM for small files, browser private storage for big ones)
 *   - Flow control: the sender may have at most WINDOW_BYTES unacknowledged, so a slow disk cannot pile data up in RAM
 *   - Repair: chunks that are missing or damaged are asked for again (__need) instead of re-sending the whole file
 *   - TURN fallback: on ICE fail → recreate PC with relay-only policy
 *   - Reconnection: 5 retries, exponential backoff (1.5s base)
 *   - DataChannel backpressure (bufferedAmountLowThreshold)
 *   - Transfer pause / resume
 *
 * DataChannel protocol v2 (JSON text frames + binary chunk frames, both directions):
 *   sender  → receiver  {__meta}  start of a file          binary  chunk frame (Crypto.sealChunk)
 *                        {__eof}   all chunks sent + digest {__abort} sender cannot continue with this file
 *   receiver → sender   {__rack}  progress / credit         {__need}  re-send these chunk ranges
 *   (integrity-ok / integrity-fail travel over the signaling socket as before, and — since 7c-2 — also as {__done} over the DataChannel;
 *    [STEP12a] the signaling copy only says "file number N" — names, hashes and reasons stay on the DataChannel)
 *   sender → receiver   {__ping}  "are you there?" (7c-2)    receiver → sender   {__pong}
 *
 * [STEP7d] Both devices can send. "flow 0" = files sent by the device that made the key (always was), "flow 1" = files
 * sent by the device that joined with it. Every message belongs to one engine by its TYPE, so nothing needs a flow field:
 *   about files someone sends TO us   {__meta} {__eof} {__abort} {__offer} + binary frames   -> incoming engine
 *   about files WE send               {__rack} {__need} {__done} {__accept} {__decline}      -> outgoing engine
 *   either way                        {__hello} (capabilities)  {__ping} {__pong}
 * Each flow has its own AES key (Crypto). Flow 1 needs the owner's consent: {__offer} -> user decides -> {__accept} / {__decline}.
 */
const WebRTC = (() => {

  // ── Constants ───────────────────────────────────────────────────────────────
  const MAX_RETRIES    = 5;
  const RETRY_BASE_MS  = 1500;
  const MAX_BUF        = 8 * 1024 * 1024;
  const LOW_BUF        = 1 * 1024 * 1024;
  const MIB            = 1024 * 1024;
  const WINDOW_BYTES   = 32 * MIB;     // [STEP7b] unacknowledged data the sender may have out (bounds the receiver's queue)
  const ACK_BYTES      = 2 * MIB;      // [STEP7b] receiver acknowledges about this often
  const MAX_REPAIRS    = 5;            // [STEP7b] repair rounds per file attempt before the whole file is retried
  const MAX_NEED_RANGES = 200;
  const MAX_TRANSFER   = 12 * 1024 * MIB;
  const MAX_GUNZIP     = 64 * MIB;     // [STEP7b] the sender only compresses files up to this size (optimizer.js)
  const PROTO          = 2;
  const PROBE_MS       = 5000;         // [STEP7c-2] no data from the other side for this long after a probe = the link is dead
  const FLOWS          = 2;            // [STEP7d] capability: "I can send and receive in both directions"
  const MAX_OFFER_FILES = 200;         // [STEP7d] files in one offer

  // ── State ───────────────────────────────────────────────────────────────────
  let _pc        = null;
  let _dc        = null;
  let _ws        = null;
  let _role      = null;
  let _iceServers = [];
  let _sending = false;
  let _hold = false, _holdPending = false;   // [STEP11a] see setHold
  let _finalizedFiles = new Set();
  let _chunkSize  = 64 * 1024;

  // TURN fallback
  let _turnForced      = false;
  let _reconnecting    = false;
  let _retryCount      = 0;
  let _retryTimer      = null;

  // [STEP7c-1]
  let _peerAway   = false;   // signaling says the other device is not on the server right now
  let _offered    = false;   // (sender) an offer was sent on the current peer connection
  let _wsOutbox   = [];      // messages that must survive a signaling drop (integrity-ok / integrity-fail), sent when it is back

  // [STEP7c-2]
  let _linkDead   = false;   // (sender) a probe found the link silent; cleared as soon as a new peer connection is made
  let _probing    = null;    // the peer connection a probe is running on right now
  const _doneInfo = new Map();   // (receiver) fileIndex -> what was verified, so the verdict can be repeated if the sender missed it

  // [STEP7d]
  let _peer2      = false;       // the other device said {__hello, flows >= 2}
  let _nextBatch  = 0;           // (flow-1 sender) id of the next offer
  const _batches  = new Map();   // (flow-1 sender) batch -> {batch, base, n, answered, accepted}
  const _inOffers = new Map();   // (flow-1 receiver) batch -> {base, files, answered, accepted}
  let _acceptedIn = [];          // (flow-1 receiver) [{from, to, files}] file indexes the user said yes to, with the names / sizes that were offered
  let _nonce      = "";          // (flow-1 sender) random id of this page: a different page of the joining device must not inherit old answers
  let _offerNonce = null;        // (flow-1 receiver) the id the offers we hold came from
  let _peerNonce  = null;        // [STEP8a] id of the other device's page (from its __hello): a new one = that page was reloaded
  let _resumeWait = null;        // [STEP8a] (joining device) channel whose owner __hello we still wait for before carrying on with our own sending
  let _kaSent     = false;       // the "session is in use" signal for the server went out
  let _offerSeq   = 0;           // [STEP8b] (key owner) number of the offer we sent last; the receiver repeats it in its answer
  let _sigChain   = Promise.resolve();   // [STEP8b] signaling messages are handled strictly one after the other
  let _connWatch  = null;        // [STEP8b] (key owner) timer: a link we offered should be open by now
  let _connWatchTries = 0;       // [STEP8b] how often that timer had to build a new link since the last time one was open
  const CONN_WATCH_MS = 15000, CONN_WATCH_MAX = 2;

  // ICE candidate buffer (for slow signaling)
  let _iceBuf      = [];
  let _remoteSet   = false;

  // ── Sender state ────────────────────────────────────────────────────────────
  let _queue          = [];   // [{blob, meta}]
  let _queueIdx       = 0;    // current file index
  let _tx             = null; // [STEP7b] the file being sent (see _sendNextFile)
  let _sendPaused     = false;
  let _resumeFileIdx  = 0;
  let _resumeChunk    = 0;
  const MAX_FILE_RETRIES = 2;     // [STEP7] re-sends of a file that failed its integrity check
  let _failTries = {};            // [STEP7] fileIndex -> failed attempts so far

  // ── Receiver state ──────────────────────────────────────────────────────────
  let _rf        = null;   // [STEP7b] the file being received (see _onMeta)
  let _rq        = [];     // [STEP7b] incoming DataChannel messages, handled strictly one at a time
  let _rqBusy    = false;
  let _rqMax     = 0;

  // [STEP9a] A big file that was only partly received when this page was reloaded (or the other device's page was) stays in
  // private storage. When the other device offers that same file again, what is stored is read back and checked against the
  // other device's copy, and the transfer goes on from there instead of from the start.
  const _partials = new Map();   // "name|size|encoding" -> {entry, name, size, transferSize, encoding, mime, chunkSize, contigBytes}
  let _peerRS = false;           // the other page can answer a resume check (__have / __go)
  const MAX_PARTIALS = 8;

  // ── Callbacks ────────────────────────────────────────────────────────────────
  let cb = {};

  // [P1] Ping/pong keepalive
  let _pingTimer = null;

  // ── Public API ───────────────────────────────────────────────────────────────

  function init(ws, role, iceServers, callbacks) {
    _ws         = ws;
    _role       = role;
    _iceServers = iceServers || [];
    _retryCount = 0;
    _turnForced = false;
    _reconnecting = false;
    _peerAway = false; _wsOutbox = [];   // [STEP7c-1]
    try { _nonce = Array.from(crypto.getRandomValues(new Uint8Array(6)), b => b.toString(16).padStart(2, "0")).join(""); }
    catch { _nonce = String(Date.now()).slice(-12).padStart(12, "0"); }   // [STEP7d]
    cb = callbacks;
    _createPC();
  }

  function setChunkSize(sz) { _chunkSize = sz; }

  // [STEP11a] The page of the device that made the key holds its files back until the key is confirmed and, if the owner asked for it,
  // until the owner has compared the verification codes. Every way a file can start goes through _sendNextFile, which looks at this.
  function setHold(on) {
    _hold = !!on;
    if (!_hold && _holdPending) { _holdPending = false; _sendNextFile(); }
  }

  function setQueue(files) {
    // files = [{blob, meta: {name, size, sha256, mimeType, wasCompressed}}]
    _queue    = files;
    _queueIdx = 0;
    _failTries = {};
  }
  // [STEP7d] Which flow do the files THIS device sends belong to / which flow arrives here.
  function _fOut() { return _role === "sender" ? 0 : 1; }
  function _fIn()  { return 1 - _fOut(); }

  function appendQueue(files) {
    const base = _queue.length;
    if (_fOut() === 1) {
      // [STEP7d] Files for the device that made the key: its owner has to say yes first (see __offer).
      files.forEach(f => { f.st = "wait"; });
      _queue = _queue.concat(files);
      const b = { batch: _nextBatch++, base, n: files.length, answered: false, accepted: false };
      _batches.set(b.batch, b);
      _sendOffer(b);
      return b.batch;
    }
    _queue = _queue.concat(files);
    if (_queueIdx >= base) _sendNextFile();
    return -1;
  }
  function _sendOffer(b) {
    _dcSend({ __offer: true, nonce: _nonce, batch: b.batch, base: b.base,
              files: _queue.slice(b.base, b.base + b.n).map(e => ({ name: e.meta.name, size: e.meta.size, mimeType: e.meta.mimeType || "" })) });
  }

  function finalizeTransfer() {
    (cb.onAllComplete || _noop)();
  }

async function startTransfer(resumeFileIdx = 0, resumeChunk = 0) {
    if (_sending) return;
    _sending = true;
    _resumeFileIdx = resumeFileIdx;
    _resumeChunk   = resumeChunk;
    _queueIdx      = resumeFileIdx;
    await _sendNextFile();
}
  async function createOffer(resumeFileIdx = 0, resumeChunk = 0) {
    _resumeFileIdx = resumeFileIdx;
    _resumeChunk   = resumeChunk;
    const pc = _pc;   // [STEP8b] a reconnect can replace the peer connection while we wait below: then this offer is obsolete
    _dc = pc.createDataChannel("dropkey", { ordered: true });
    _setupDC(_dc);
    const offer = await pc.createOffer();
    if (pc !== _pc) return;
    await pc.setLocalDescription(offer);
    if (pc !== _pc) return;
    // [STEP8b] number of this offer: the receiver repeats it in its answer, so that an answer to an older offer is never used
    _wsSend({ type: "offer", sdp: pc.localDescription, resume_file: resumeFileIdx, oid: ++_offerSeq });   // [STEP12a] no chunk position: how far a file got is not for the server (the receiver tells what it holds over the DataChannel)
    _offered = true;   // [STEP7c-1]
    _armConnWatch(pc);   // [STEP8b]
  }

  // [STEP8b] Messages from the signaling socket used to be handled as they came, several at once. A new offer replaces the
  // receiver's peer connection while the previous offer is still being answered, and two answers could reach the sender for
  // two offers (seen after the receiver reloaded: "Called in wrong state: stable", link down for a long time). Now strictly in order.
  function handleSignal(msg) {
    if (msg && msg.type === "ping") { _wsSend({ type: "pong" }); return Promise.resolve(); }   // the keepalive never waits in the line
    const run = () => _handleSignalNow(msg);
    const p = _sigChain.then(run, run);
    _sigChain = p.catch(() => {});
    return p;
  }
  async function _handleSignalNow(msg) {
    try {
      switch (msg.type) {
        // [STEP11a] "ecdh-pubkey" (the handshake with the verification code) is handled by app.js and never gets here
        case "offer": {
          // [STEP7c-1] A new offer = the sender is (re)starting the link. The receiver never starts connections by itself,
          // so whatever peer connection it still holds from before (dead, failed, or already negotiated) is replaced here.
          if (_role === "receiver" && _pc && (_pc.remoteDescription || _pc.signalingState !== "stable" ||
              _pc.connectionState === "closed" || _pc.connectionState === "failed")) _rebuildPC();
          await _pc.setRemoteDescription(new RTCSessionDescription(msg.sdp));
          _remoteSet = true;
          await _flushIceBuf();
          _resumeFileIdx = msg.resume_file  || 0;
          _resumeChunk   = msg.resume_chunk || 0;
          (cb.onPeerMeta || _noop)({ resumeFile: _resumeFileIdx, resumeChunk: _resumeChunk });
          const ans = await _pc.createAnswer();
          await _pc.setLocalDescription(ans);
          _wsSend({ type: "answer", sdp: _pc.localDescription, oid: Number.isSafeInteger(msg.oid) ? msg.oid : undefined });   // [STEP8b]
          break;
        }
        case "answer":
          // [STEP8b] Only the answer to the LAST offer counts. An answer to an older one (the sender rebuilt the link meanwhile),
          // or one that arrives when no offer is waiting, is dropped — it used to be applied to the wrong peer connection or to throw.
          if (_role === "sender") {
            if (Number.isSafeInteger(msg.oid) && msg.oid !== _offerSeq) { console.info("[WebRTC] ignoring the answer to an older offer"); break; }
            if (!_pc || _pc.signalingState !== "have-local-offer") { console.info("[WebRTC] ignoring an answer: no offer is waiting for it"); break; }
          }
          await _pc.setRemoteDescription(new RTCSessionDescription(msg.sdp));
          _remoteSet = true;
          await _flushIceBuf();
          break;
        case "ice-candidate":
          if (msg.candidate) {
            if (_remoteSet) {
              try { await _pc.addIceCandidate(new RTCIceCandidate(msg.candidate)); }
              catch { /* non-fatal */ }
            } else { _iceBuf.push(msg.candidate); }
          }
          break;
        case "ping":
          // [P1] Server keepalive ping — respond with pong immediately
          _wsSend({ type: "pong" });
          break;
        case "pong":
          // [P1] Server pong response — discard silently
          break;
        // [STEP7d] "transfer-pause / -resume / -ack" relayed from the other device used to act on the sender's own state.
        // Both devices can send now, so a relayed message must never pause or move the files THIS device is sending.
        case "transfer-pause":
        case "transfer-resume":
        case "transfer-ack":
          break;
        // [STEP7b] Damaged / missing chunks are now repaired over the DataChannel (__need), so a "chunk-retry"
        // from an older receiver is just logged.
        case "chunk-retry":
          console.warn(`[WebRTC] chunk-retry ignored (file=${msg.file_index} chunk=${msg.chunk_index})`);
          break;
        // [STEP7d] the verdicts that arrive over the signaling socket are the ones for flow 0 (the key owner's files)
        case "integrity-ok":
          if (_role === "sender") _onVerdict({ ok: true, file_index: msg.file_index, name: _nameOf(msg.file_index) });   // [STEP12a] the name comes from our own queue
          break;
        case "integrity-fail":
          if (_role === "sender") _onVerdict({ ok: false, file_index: msg.file_index, name: _nameOf(msg.file_index), reason: msg.reason, fatal: !!msg.fatal, attempt: msg.attempt });
          break;
        case "ready":
          (cb.onReady || _noop)(msg);
          break;
        case "peer-disconnected":
          (cb.onReconnecting || _noop)({ message: msg.message });
          _scheduleReconnect();
          break;
        case "error":
          (cb.onError || _noop)({ code: msg.code, message: msg.message });
          break;
      }
    } catch (e) {
      console.error("[WebRTC] signal error:", e);
      (cb.onError || _noop)({ code: "SIGNAL_ERROR", message: e.message });
  }
  }

  function pauseTransfer()  { _sendPaused = true;  _wsSend({ type: "transfer-pause" }); }
  function resumeTransfer() { _sendPaused = false;  _wsSend({ type: "transfer-resume" }); _sendLoop(); }

  function close() {
    if (_retryTimer) { clearTimeout(_retryTimer); _retryTimer = null; }
    if (_pingTimer)  { clearInterval(_pingTimer);  _pingTimer  = null; }  // [P1]
    _clearConnWatch(); _connWatchTries = 0;   // [STEP8b]
    _stopRouteWatch();                        // [STEP10a]
    if (_dc) try { _dc.close(); } catch { }
    if (_pc) try { _pc.close(); } catch { }
    _dc = null; _pc = null;
    _peerAway = false; _offered = false; _wsOutbox = [];   // [STEP7c-1]
    _linkDead = false; _probing = null; _doneInfo.clear();   // [STEP7c-2]
    _peer2 = false; _nextBatch = 0; _batches.clear(); _inOffers.clear(); _acceptedIn = []; _kaSent = false; _offerNonce = null; _peerNonce = null; _resumeWait = null;   // [STEP7d] [STEP8a]
    _sending = false; _hold = false; _holdPending = false;   // [STEP11a]
    _finalizedFiles.clear();
    _queue = []; _queueIdx = 0; _failTries = {}; _resumeFileIdx = 0; _resumeChunk = 0;   // [STEP7d]
    _tx = null; _rq = []; _rqMax = 0;                                       // [STEP7b]
    if (_rf) { const r = _rf; _rf = null; r.done = true; try { r.sink.abort(); } catch { } }
    _peerRS = false; dropPartials();   // [STEP9a] the session ends: the stored parts of unfinished files go too
    Crypto.reset();
  }

  // [STEP7b] Files received so far live in the browser's private storage until this is called
  // (the app calls it when a new transfer starts, after revoking the download links).
  function discardReceived() { try { return Sink.discardAll(); } catch { } }

  // [STEP7b] diagnostics only (used by the automated tests)
  function debug() {
    return { rqLen: _rq.length, rqMax: _rqMax, sink: _rf && _rf.sink ? _rf.sink.kind : null,
             tx: _tx ? { fi: _tx.fi, next: _tx.next, frames: _tx.frames, acked: _tx.acked, window: _tx.window, total: _tx.total, rcv: _tx.rcv } : null,
             peerAway: _peerAway, offered: _offered, reconnecting: _reconnecting, retry: _retryCount, dc: _dc ? _dc.readyState : null,
             pc: _pc ? _pc.connectionState + "/" + _pc.iceConnectionState : null, linkDead: _linkDead,
             peer2: _peer2, queue: _queue.map(e => e.st || "ok").join(","), queueIdx: _queueIdx };   // [STEP7c-1]
  }

  // ── Private: Peer Connection ──────────────────────────────────────────────

  let _ecdhSent = false;

  function _createPC() {
    _iceBuf    = [];
    _offered   = false;   // [STEP7c-1]
    _linkDead  = false;   // [STEP7c-2]
    _remoteSet = false;
    _ecdhSent  = false;
    _pc = new RTCPeerConnection({
      iceServers: _iceServers,
      iceCandidatePoolSize: 10,
      iceTransportPolicy: _turnForced ? "relay" : "all",
    });
    _pc.onicecandidate = ({ candidate }) => {
      if (candidate) _wsSend({ type: "ice-candidate", candidate });
    };
    _pc.oniceconnectionstatechange = () => {
      const s = _pc.iceConnectionState;
      (cb.onConnectionInfo || _noop)({ type: "ice-state", state: s });
      if (s === "failed") {
        const hasTurn = _iceServers.some(srv => {
          const u = Array.isArray(srv.urls) ? srv.urls : [srv.urls];
          return u.some(x => x && (x.startsWith("turn:") || x.startsWith("turns:")));
        });
        if (!_turnForced && hasTurn) {
          _turnForced = true;
          (cb.onConnectionInfo || _noop)({ type: "turn-fallback", message: "Switching to TURN relay..." });
          _scheduleReconnect(true);
        } else {
          _scheduleReconnect();
        }
      }
      if (s === "disconnected") {
        if (_retryTimer) { clearTimeout(_retryTimer); _retryTimer = null; }
        _retryTimer = setTimeout(() => {
          _retryTimer = null;
          if (_pc && _pc.iceConnectionState === "disconnected") _scheduleReconnect();
        }, 5000);
      }
      if (s === "connected" || s === "completed") {
        _retryCount = 0; _reconnecting = false;
        if (_retryTimer) { clearTimeout(_retryTimer); _retryTimer = null; }
        _startRouteWatch();   // [STEP10a]
        _reportConnType();
      }
    };
    _pc.onconnectionstatechange = () => {
      if (_pc.connectionState === "failed") _scheduleReconnect();
    };
    if (_role === "receiver") {
      _pc.ondatachannel = ({ channel }) => _setupDC(channel);
  }
  }

  function _setupDC(dc) {
    _dc = dc;
    dc.binaryType = "arraybuffer";
    dc.bufferedAmountLowThreshold = LOW_BUF;
    let opened = false;
    const onOpen = () => {
      if (opened || _dc !== dc) return;
      opened = true;
      _linkDead = false;   // [STEP8b] a channel that has just opened is alive; an earlier "link is dead" mark (relink / probe) belonged to the link it replaced
      _clearConnWatch(); _connWatchTries = 0;   // [STEP8b]
      _dcSend({ __hello: true, v: PROTO, flows: FLOWS, nonce: _nonce, rs: 1 });   // [STEP7d] what this page can do   [STEP8a] and which page this is
      if (_role === "sender") (cb.onReady || _noop)({ role: "sender", channelOpen: true });
      else {   // [STEP8a] carry on with our own sending only after the owner's __hello: it tells whether the owner's page is the same one
        _resumeWait = dc;
        setTimeout(() => { if (_resumeWait === dc) { _resumeWait = null; if (_dc === dc) _resumeOutgoing(); } }, 1500);   // an owner that never says hello: as before
      }
    };
    dc.onopen  = onOpen;
    dc.onerror = (e) => {
      const m = e?.error?.message || String(e);
      // [STEP8b] "User-Initiated Abort ... Close called": the other page closed the channel itself (it reloaded or left). Not an error to show: the link is rebuilt from the signaling socket's peer-disconnected / ready messages, not from this event.
      if (/User-Initiated Abort/i.test(m)) { console.info("[WebRTC] the other device closed the channel"); return; }
      (cb.onError || _noop)({ code: "DC_ERROR", message: m });
    };
    dc.onbufferedamountlow = () => {
      if (!_sendPaused && _tx) _sendLoop();   // [STEP7d] both devices can be sending
    };
    dc.onmessage = ({ data }) => {
      if (typeof data === "string") {
        if (data.startsWith('{"__ping"')) { _dcSend({ __pong: true }); return; }   // [STEP7c-2] answered at once, not queued behind file data
        let m; try { m = JSON.parse(data); } catch { return; }
        if (!m || typeof m !== "object") return;
        // [STEP7d] by type: answers about the files WE send / capabilities / offers / the rest is about files sent TO us
        if (m.__rack || m.__need || m.__done || m.__accept || m.__decline || m.__have) { _onSenderMsg(m); return; }
        if (m.__hello) { _onHello(m); return; }
        if (m.__offer) { _onOffer(m); return; }
        if (m.__pong) return;
      }
      _rq.push(data);                                                                          // [STEP7b] one message at a time
      if (_rq.length > _rqMax) _rqMax = _rq.length;
      if (!_rqBusy) _drainRecv();
    };
    if (_role === "receiver" && dc.readyState === "open") setTimeout(onOpen, 0);   // announced already open: no open event may follow
  }

  // [STEP7d] ── capabilities, offers ───────────────────────────────────────────────────────────────────────────────────
  function _onHello(m) {
    _peer2 = ((m.flows | 0) >= 2);
    _peerRS = (m.rs === 1);   // [STEP9a]
    if (typeof m.nonce === "string" && /^[0-9a-f]{12}$/.test(m.nonce)) {   // [STEP8a]
      if (_peerNonce && _peerNonce !== m.nonce) _peerPageRestarted();
      _peerNonce = m.nonce;
    }
    // The joining device's first __hello can get lost: it is sent the moment ITS side of the channel is open, which can be before the
    // owner's side is (seen in tests: about 1 run in 4 without this). A hello that arrives is therefore answered once, so the other
    // device is sure to hear from us after it has heard from the owner. (A reply is not answered again.)
    if (!m.re) _dcSend({ __hello: true, v: PROTO, flows: FLOWS, nonce: _nonce, re: true, rs: 1 });   // [STEP8a]
    if (_resumeWait && _role !== "sender") { _resumeWait = null; setTimeout(_resumeOutgoing, 0); }   // [STEP8a] after the app has heard about it
    (cb.onPeerCaps || _noop)({ flows: m.flows | 0, twoWay: _peer2 });
  }
  function peerCan2Way() { return _peer2; }

  // [STEP8a] The other device opened a NEW load of its page (reload, or the browser discarded the tab): what it had sent us or
  // offered us belongs to a page that no longer exists. Forget the half-received file and the verdicts; files that are already
  // saved stay saved (the app only hears about it).
  function _peerPageRestarted() {
    _doneInfo.clear(); _finalizedFiles.clear();
    _inOffers.clear(); _acceptedIn = []; _offerNonce = null;
    if (_rf) { const r = _rf; _rf = null; try { _parkRf(r).catch(() => { }); } catch { } }   // [STEP9a] was: abort
    // (joining device) what WE were sending went to the page that is gone: its owner never heard of those offers. Drop it all;
    // the app tells the person to add the files again.
    let outLost = false;
    if (_fOut() === 1) {
      outLost = _queue.length > 0 || _batches.size > 0;
      _queue = []; _queueIdx = 0; _tx = null; _batches.clear(); _failTries = {}; _resumeFileIdx = 0; _resumeChunk = 0; _sending = false;
    }
    (cb.onPeerRestart || _noop)({ outLost });
  }

  // (device that made the key) the other device wants to send us files
  function _onOffer(m) {
    if (_fIn() !== 1) return;                                        // only the key owner is ever offered files
    const ok = typeof m.nonce === "string" && /^[0-9a-f]{12}$/.test(m.nonce)
            && Number.isInteger(m.batch) && m.batch >= 0 && m.batch < 1e6 && Number.isInteger(m.base) && m.base >= 0 && m.base < 1e6
            && Array.isArray(m.files) && m.files.length >= 1 && m.files.length <= MAX_OFFER_FILES;
    if (!ok) return;
    if (_offerNonce !== m.nonce) {                                   // a different page of the other device: nothing of an earlier one carries over
      _inOffers.clear(); _acceptedIn = [];
      _doneInfo.clear(); _finalizedFiles.clear();
      if (_rf) { const r = _rf; _rf = null; try { _parkRf(r).catch(() => { }); } catch { } }   // [STEP9a] was: abort
      _offerNonce = m.nonce;
      (cb.onOfferReset || _noop)();
    }
    if (_inOffers.size >= 100 && !_inOffers.has(m.batch)) return;     // a flood of offers is not an offer
    const files = [];
    for (const f of m.files) {
      if (!f || typeof f.name !== "string" || !f.name || f.name.length > 255 || !Number.isInteger(f.size) || f.size < 1 || f.size > MAX_TRANSFER) return;
      files.push({ name: f.name, size: f.size, mimeType: typeof f.mimeType === "string" ? f.mimeType.slice(0, 100) : "" });
    }
    const old = _inOffers.get(m.batch);
    if (old) { if (old.answered) _dcSend(old.accepted ? { __accept: true, batch: m.batch } : { __decline: true, batch: m.batch }); return; }   // offered again after a reconnect
    _inOffers.set(m.batch, { base: m.base, files, answered: false, accepted: false });
    (cb.onIncomingOffer || _noop)({ batch: m.batch, files });
  }

  // the app (the owner's tap) answers an offer
  function answerOffer(batch, accept) {
    const o = _inOffers.get(batch);
    if (!o || o.answered) return;
    o.answered = true; o.accepted = !!accept;
    if (accept) _acceptedIn.push({ from: o.base, to: o.base + o.files.length, files: o.files });
    _dcSend(accept ? { __accept: true, batch } : { __decline: true, batch });
  }
  // the entry the user accepted for this file index, if the header the other device now sends is exactly that file
  function _acceptedFile(fi, name, size) {
    for (const r of _acceptedIn) {
      if (fi < r.from || fi >= r.to) continue;
      const f = r.files[fi - r.from];
      if (f && f.name === name && f.size === size) return f;
    }
    return null;
  }

  // (joining device) the owner answered one of our offers
  function _onOfferAnswer(m) {
    const b = _batches.get(m.batch);
    if (!b || b.answered) return;
    b.answered = true; b.accepted = !!m.__accept;
    for (let i = b.base; i < b.base + b.n; i++) { const e = _queue[i]; if (e && e.st === "wait") { if (b.accepted) delete e.st; else e.st = "no"; } }
    (cb.onOfferAnswered || _noop)({ batch: b.batch, accepted: b.accepted, base: b.base, n: b.n });
    if (b.accepted && !_kaSent) { _kaSent = true; _wsSend({ type: "transfer-ack", file_index: 999999, chunk_index: 0 }); }   // tells the server the session is in use (it keeps it for hours); 999999 = no file of the key owner's
    if (!_tx && _queueIdx < _queue.length) _sendNextFile();    // starts the accepted files, or steps over declined ones
  }

  // (joining device) a new data channel is open: tell the owner about offers it has not answered and carry on with the
  // file that was being sent (from what the owner confirmed to hold). The key owner does the same through the app.
  function _resumeOutgoing() {
    if (_fOut() !== 1) return;
    for (const b of _batches.values()) if (!b.answered) _sendOffer(b);
    if (_queueIdx < _queue.length) {
      _resumeFileIdx = _queueIdx;
      _resumeChunk   = (_tx && _tx.fi === _queueIdx) ? _tx.rcv : 0;
      _sending = true;
      _sendNextFile();
    }
  }

  // ── Send ──────────────────────────────────────────────────────────────────

  // Chunk size actually used: what the optimizer asked for, but never more than the DataChannel accepts.
  function _pickChunkSize() {
    let cs = _chunkSize || 65536;
    try {
      const max = _pc && _pc.sctp && _pc.sctp.maxMessageSize;
      if (max && isFinite(max)) { const room = max - 256; if (cs > room) cs = Math.max(4096, Math.floor(room / 1024) * 1024); }
    } catch { }
    return Math.max(4096, Math.min(cs, MIB));
  }

  async function _sendNextFile() {
    if (_queueIdx >= _queue.length) {
      _tx = null;
      (cb.onWaitingForMore || _noop)();
      return;
    }
    if (!_dc || _dc.readyState !== "open") return;
    if (_hold && _fOut() === 0) { _holdPending = true; return; }   // [STEP11a]
    const ent = _queue[_queueIdx];
    if (ent.st === "no")   { _queueIdx++; return _sendNextFile(); }   // [STEP7d] the owner declined it
    if (ent.st === "wait") { _tx = null; return; }                    // [STEP7d] not answered yet: __accept starts it
    const { blob, meta } = ent;
    const chunkSize = _pickChunkSize();
    const total     = Math.max(1, Math.ceil(blob.size / chunkSize));
    const resumeAt  = _queueIdx === _resumeFileIdx ? Math.max(0, Math.min(_resumeChunk | 0, total)) : 0;
    const attempt   = _failTries[_queueIdx] || 0;
    const tx = _tx = {
      fi: _queueIdx, blob, size: blob.size, chunkSize, total, attempt,
      next: resumeAt,            // next chunk to send for the first time
      frames: 0, acked: 0,       // frames sent / frames the receiver says it has processed (this attempt)
      window: Math.max(8, Math.floor(WINDOW_BYTES / chunkSize)),
      rcv: 0,                    // receiver's contiguous prefix (resume point after a reconnect)
      hashes: new Uint8Array(32 * total), hashed: new Uint8Array(total),
      needQ: [], needSet: new Set(), eofSent: false, digest: null,
      queued: resumeAt * chunkSize, start: Date.now(), tick: 0,
      base: resumeAt * chunkSize,   // [STEP9a] bytes that were already there when this attempt began (not counted in the speed)
      waitHave: false, haveBusy: false, haveTimer: null,
    };
    _sendPaused = false;
    // [STEP9a] A big file, sent from the start, to a page that can answer: first ask what it already holds of this very file.
    const probe = !!(_peerRS && resumeAt === 0 && tx.size >= ((typeof Sink !== "undefined" && Sink.MEM_LIMIT) || 64 * MIB));

    _dc.send(JSON.stringify({
      probe,        // [STEP9a]
      __meta:       true,
      v:            PROTO,
      fileIndex:    tx.fi,
      name:         meta.name,
      size:         meta.size,
      transferSize: tx.size,
      totalChunks:  total,
      chunkSize,
      mimeType:     meta.mimeType,
      resumeFrom:   resumeAt,
      attempt,
      queueLen:     _queue.filter(e => e.st !== "no" && e.st !== "wait").length,   // [STEP7d] declined / unanswered ones do not count
      // "compressed" = the bytes on the wire are gzip of the real file (small files only); the receiver unpacks them.
      compressionRatio: meta.compressionRatio || 1.0,
      encoding:         meta.encoding || "passthrough",
    }));
    if (probe) { _waitHave(tx); return; }   // [STEP9a] the chunks start when the answer has been checked (see _onHave)
    await _sendLoop();
  }

  // [STEP9a] ── resume check, sender side ───────────────────────────────────────────────────────────────────────────────
  function _waitHave(tx) {
    tx.waitHave = true;
    tx.haveTimer = setTimeout(() => { if (tx === _tx && tx.waitHave && !tx.haveBusy) _onHave(tx, { contig: 0 }); }, 120000);   // never wait for ever
    (cb.onResumeCheck || _noop)({ dir: "out", fileIndex: tx.fi, name: _name(tx), phase: "wait" });
  }
  // The receiver says it holds the first k chunks of this file, with a digest over them. Read the same chunks from OUR file and
  // compare. Same: send from chunk k. Different (another file with the same name and size, damaged storage): from the start.
  async function _onHave(tx, m) {
    if (!tx.waitHave || tx.haveBusy || tx !== _tx) return;
    tx.haveBusy = true; clearTimeout(tx.haveTimer);
    let from = 0;
    const k = Number.isInteger(m.contig) ? m.contig : 0;
    if (k > 0 && k <= tx.total && m.chunkSize === tx.chunkSize && typeof m.pd === "string" && /^[0-9a-f]{64}$/.test(m.pd)) {
      try {
        for (let ci = 0; ci < k; ci++) {
          if (tx !== _tx) return;
          if (!tx.hashed[ci]) { const buf = await _readChunk(tx, ci); tx.hashes.set(await Crypto.digest32(buf), ci * 32); tx.hashed[ci] = 1; }   // the digest at the end needs these anyway
          if (ci % 64 === 63) { (cb.onResumeCheck || _noop)({ dir: "out", fileIndex: tx.fi, name: _name(tx), phase: "check", done: ci + 1, total: k }); await _yield(); }
        }
        const mine = await Crypto.treeDigest(tx.chunkSize, k >= tx.total ? tx.size : k * tx.chunkSize, tx.hashes.subarray(0, 32 * k));
        if (mine === m.pd) from = k;
        else console.warn("[WebRTC] what the other device stored of \"" + _name(tx) + "\" is not this file — sending it from the start");
      } catch (e) { console.warn("[WebRTC] could not check what the other device stored:", e && e.message); }
    }
    if (tx !== _tx || !_dc || _dc.readyState !== "open") return;
    tx.next = from; tx.rcv = from; tx.queued = from >= tx.total ? tx.size : from * tx.chunkSize; tx.base = tx.queued; tx.start = Date.now();
    tx.waitHave = false;
    _dc.send(JSON.stringify({ __go: true, fileIndex: tx.fi, from }));
    (cb.onResumeCheck || _noop)({ dir: "out", fileIndex: tx.fi, name: _name(tx), phase: "done", from, total: tx.total });
    _sendLoop();
  }

  // [STEP7] Only ONE pump loop may run at a time. onbufferedamountlow / ack / resume / next-file used to start a
  // second loop while the first was awaiting crypto; both read the same position and one chunk went out twice.
  // [STEP7b] A wake-up that arrives while the loop is busy is remembered and the loop runs once more.
  let _loopActive = false, _loopWake = false;
  async function _sendLoop() {
    if (_loopActive) { _loopWake = true; return; }
    _loopActive = true;
    try {
      do {
        _loopWake = false;
        try { await _sendLoopBody(); }
        catch (e) {
          console.warn("[WebRTC] send loop stopped:", e && e.message);
          if (e && e.code === "READ_FAILED") _abortCurrentSend(e.message);   // starts the next file: it wakes this loop again
        }
      } while (_loopWake);
    } finally { _loopActive = false; }
  }

  async function _sendLoopBody() {
    const tx = _tx;
    if (!tx || !_dc || _dc.readyState !== "open") return;

    for (;;) {
      if (tx !== _tx) return;                                // a newer file replaced this one (skipped / retried)
      if (tx.waitHave) return;                               // [STEP9a] the receiver's answer (what it already holds) is not in yet
      if (_sendPaused) return;
      if (!_dc || _dc.readyState !== "open") return;
      if (_dc.bufferedAmount > MAX_BUF) return;              // onbufferedamountlow wakes us
      if (tx.frames - tx.acked >= tx.window) return;         // a __rack wakes us (receiver is still working through its queue)

      let ci, repair = false;
      if (tx.needQ.length) { ci = tx.needQ.shift(); tx.needSet.delete(ci); repair = true; }
      else if (tx.next < tx.total) { ci = tx.next++; }
      else break;

      await _sendChunk(tx, ci, repair);
      if (tx !== _tx) return;

      const sent    = Math.min(tx.size, Math.max(0, tx.queued - (_dc ? _dc.bufferedAmount : 0)));   // bytes that really left
      const elapsed = (Date.now() - tx.start) / 1000;
      const speed   = elapsed > 0 ? Math.max(0, sent - (tx.base | 0)) / elapsed : 0;   // [STEP9a] not counting what was already there
      const pct     = Math.min(99, Math.floor((sent / tx.size) * 100));
      const eta     = speed > 0 ? Math.ceil((tx.size - sent) / speed) : null;
      (cb.onProgress || _noop)({ dir: "out", fileIndex: tx.fi, pct, speed, sent, total: tx.size, eta });   // [STEP7d]

      if (++tx.tick % 16 === 0) await _yield();   // [STEP7c-2]
    }

    // Every chunk (and every repair asked for so far) is out: close the file with its digest.
    if (tx !== _tx || tx.eofSent) return;
    await _ensureHashes(tx);
    if (tx !== _tx) return;
    if (!tx.digest) tx.digest = await Crypto.treeDigest(tx.chunkSize, tx.size, tx.hashes);
    if (tx !== _tx || !_dc || _dc.readyState !== "open") return;
    tx.eofSent = true;
    _dc.send(JSON.stringify({ __eof: true, fileIndex: tx.fi, digest: tx.digest, chunks: tx.total }));
    (cb.onProgress || _noop)({ dir: "out", fileIndex: tx.fi, pct: 100, speed: 0, sent: tx.size, total: tx.size, eta: 0 });
  }

  function _readFail(msg) { const e = new Error(msg); e.code = "READ_FAILED"; return e; }
  function _same32(a, off, b) { for (let i = 0; i < 32; i++) if (a[off + i] !== b[i]) return false; return true; }

  async function _readChunk(tx, ci) {
    const start = ci * tx.chunkSize, end = Math.min(start + tx.chunkSize, tx.size);
    let buf;
    try { buf = await tx.blob.slice(start, end).arrayBuffer(); }
    catch (e) { throw _readFail(`Could not read "${_name(tx)}" (${(e && e.message) || e}). Was it moved, deleted or changed while sending?`); }
    if (buf.byteLength !== end - start) throw _readFail(`Could not read all of "${_name(tx)}" — it changed while sending.`);
    return buf;
  }
  function _name(tx) { const q = _queue[tx.fi]; return (q && q.meta && q.meta.name) || "the file"; }

  async function _sendChunk(tx, ci, repair) {
    const buf = await _readChunk(tx, ci);
    const [h, frame] = await Promise.all([Crypto.digest32(buf), Crypto.sealChunk(tx.fi, ci, buf, _fOut())]);   // [STEP7d] own key per direction
    if (tx !== _tx) return;
    if (!tx.hashed[ci]) { tx.hashes.set(h, ci * 32); tx.hashed[ci] = 1; }
    else if (!_same32(tx.hashes, ci * 32, h)) throw _readFail(`"${_name(tx)}" changed while it was being sent.`);
    _dc.send(frame);
    tx.frames++;
    if (!repair) tx.queued += buf.byteLength;
  }

  // Hashes of chunks that were not read in this attempt (we resumed part-way): read them once so the digest covers the file.
  async function _ensureHashes(tx) {
    for (let ci = 0; ci < tx.total; ci++) {
      if (tx !== _tx) return;
      if (tx.hashed[ci]) continue;
      const buf = await _readChunk(tx, ci);
      tx.hashes.set(await Crypto.digest32(buf), ci * 32); tx.hashed[ci] = 1;
      if (ci % 16 === 15) await _yield();   // [STEP7c-2]
    }
  }

  // The sender could not read the file any more: tell the receiver, report it, carry on with the next file.
  function _abortCurrentSend(reason) {
    const tx = _tx; if (!tx) return;
    const fi = tx.fi, name = _name(tx);
    try { if (_dc && _dc.readyState === "open") _dc.send(JSON.stringify({ __abort: true, fileIndex: fi, reason })); } catch { }
    _tx = null;
    (cb.onIntegrity || _noop)({ dir: "out", ok: false, fileIndex: fi, name, reason, fatal: true, attempt: 0, willRetry: false, maxRetries: MAX_FILE_RETRIES });
    _queueIdx = fi + 1;
    _sendNextFile();
  }

  // receiver → sender control messages
  function _onSenderMsg(m) {
    if (m.__done) {   // [STEP7c-2] the receiver's verdict for a file (the signaling socket may be down, so it also comes this way)
      _onVerdict(m.ok ? { ok: true, file_index: m.fileIndex, name: m.name }
                      : { ok: false, file_index: m.fileIndex, name: m.name, reason: m.reason, fatal: !!m.fatal, attempt: m.attempt });
      return;
    }
    if (m.__accept || m.__decline) { _onOfferAnswer(m); return; }   // [STEP7d]
    const tx = _tx;
    if (!tx || m.fileIndex !== tx.fi) return;
    if (m.__have) { _onHave(tx, m); return; }   // [STEP9a]
    if (m.__rack) {
      if (m.n > tx.acked) tx.acked = Math.min(m.n, tx.frames);
      if (m.contig > tx.rcv) tx.rcv = Math.min(m.contig | 0, tx.total);
      _sendLoop();
    } else if (m.__need && Array.isArray(m.ranges)) {
      let added = 0;
      for (const r of m.ranges.slice(0, 1000)) {
        if (!Array.isArray(r)) continue;
        const a = Math.max(0, r[0] | 0), b = Math.min(tx.total, r[1] | 0);
        for (let ci = a; ci < b; ci++) if (!tx.needSet.has(ci)) { tx.needSet.add(ci); tx.needQ.push(ci); added++; }
      }
      if (added) { tx.eofSent = false; console.warn(`[WebRTC] receiver asked for ${added} chunk(s) again (file ${tx.fi})`); }
      _sendLoop();
    }
  }

  // [STEP7d] The other device's verdict on a file WE sent: from the signaling socket (flow 0) or {__done} on the DataChannel.
  // [STEP12a] The signaling socket no longer carries file names: the verdict names the file by its number, the sender looks the name up.
  function _nameOf(fi) { const e = _queue[fi]; return (e && e.meta && e.meta.name) || ""; }

  function _onVerdict(m) {
    if (m.file_index !== _queueIdx) return;   // [STEP7b] only the file being sent can be answered; a repeated / stale message used to skip a file
    if (m.ok) {
      (cb.onIntegrity || _noop)({ dir: "out", ok: true, fileIndex: m.file_index, name: m.name });
      _tx = null;
      _queueIdx++;
      _sendNextFile();
      return;
    }
    // [STEP7] The sender only advanced on integrity-ok, so one failed file froze the whole batch.
    // Re-send that file up to MAX_FILE_RETRIES times, then skip it so the other files still go out.
    // [STEP7a-2] ...and tell the UI which of the two is happening.
    // [STEP7b] "fatal" (receiver out of space, file too big for this browser): re-sending cannot help, skip it.
    if (typeof m.attempt === "number" && _tx && _tx.fi === m.file_index && m.attempt !== _tx.attempt) return;   // [STEP7c-2] a copy of a verdict already handled
    const fi = m.file_index;
    const fatal   = !!m.fatal;
    const attempt = fatal ? 0 : (_failTries[fi] = (_failTries[fi] || 0) + 1);
    const willRetry = !fatal && attempt <= MAX_FILE_RETRIES;
    (cb.onIntegrity || _noop)({ dir: "out", ok: false, fileIndex: fi, name: m.name, reason: m.reason, fatal,
                                attempt, willRetry, maxRetries: MAX_FILE_RETRIES });
    _tx = null;
    _queueIdx = willRetry ? fi : fi + 1;
    _sendNextFile();
  }

  // ── Receive ───────────────────────────────────────────────────────────────

  function _dcSend(obj) { try { if (_dc && _dc.readyState === "open") _dc.send(JSON.stringify(obj)); } catch { } }

  async function _drainRecv() {
    _rqBusy = true;
    try {
      while (_rq.length) {
        const d = _rq.shift();
        try { await _recvOne(d); }
        catch (e) {
          console.error("[WebRTC] receive error:", e);
          (cb.onError || _noop)({ code: "RECV_ERROR", message: (e && e.message) || String(e) });
        }
      }
    } finally { _rqBusy = false; }
  }

  async function _recvOne(data) {
    if (typeof data === "string") {
      let msg; try { msg = JSON.parse(data); } catch { return; }
      if (msg.__meta)  return _onMeta(msg);
      if (msg.__go)    return _onGo(msg);   // [STEP9a]
      if (msg.__eof)   return _onEof(msg);
      if (msg.__abort) return _onAbort(msg);
      return;
    }
    if (data instanceof ArrayBuffer) return _onFrame(data);
  }

  function _validMeta(m) {
    const int = (v, lo, hi) => Number.isInteger(v) && v >= lo && v <= hi;
    if (!int(m.fileIndex, 0, 1e6) || !int(m.transferSize, 1, MAX_TRANSFER) || !int(m.chunkSize, 4096, MIB)) return "bad file header";
    if (m.totalChunks !== Math.ceil(m.transferSize / m.chunkSize)) return "bad chunk count";
    if (!int(m.size, 1, MAX_TRANSFER)) return "bad file size";
    if (m.encoding === "compressed") { if (m.transferSize > MAX_GUNZIP || m.size > MAX_GUNZIP) return "compressed file too large"; }
    else if (m.size !== m.transferSize) return "size mismatch";
    return null;
  }

  function _storageMessage(e) {
    const n = (e && e.name) || "", c = e && e.code;
    if (c === "NO_SPACE" || c === "TOO_BIG") return e.message;
    if (n === "QuotaExceededError" || /quota|space|short write/i.test((e && e.message) || ""))
      return "This device ran out of storage space while saving the file.";
    return "Could not save the file on this device (" + ((e && e.message) || n || "storage error") + ").";
  }

  // ── [STEP9a] Resuming a big file after a page reload ──────────────────────────────────────────────────────────────
  // What is kept: for each big file that was only partly received, a note {entry (its file in private storage), name, sizes, chunk size,
  // how many bytes from the start are certainly there}. The app keeps these notes for this tab (sessionStorage) and hands them back
  // after a reload. Nothing is trusted: when the file is offered again, the stored bytes are READ BACK and hashed, and the other
  // device compares that with its own copy of the file before a single chunk is skipped. Whatever fails, the file starts from 0.
  function _pKey(name, transferSize, encoding) { return name + "|" + transferSize + "|" + (encoding === "compressed" ? "compressed" : "passthrough"); }
  function _bytesOf(k, total, chunkSize, transferSize) { return k >= total ? transferSize : k * chunkSize; }
  function getPartials() { return Array.from(_partials.values()).map(p => Object.assign({}, p)); }
  function _partialsChanged() { try { (cb.onPartials || _noop)(); } catch { } }
  function restorePartials(list) {
    if (!Array.isArray(list)) return;
    const int = (v, lo, hi) => Number.isInteger(v) && v >= lo && v <= hi;
    for (const p of list.slice(0, MAX_PARTIALS)) {
      if (!p || typeof p.entry !== "string" || !/^dk-[0-9a-z]{1,12}-[0-9a-z]{1,12}-\d{1,7}$/.test(p.entry)) continue;
      if (typeof p.name !== "string" || !p.name || p.name.length > 255) continue;
      if (!int(p.transferSize, 1, MAX_TRANSFER) || !int(p.size, 1, MAX_TRANSFER) || !int(p.chunkSize, 4096, MIB) || !int(p.contigBytes, 1, p.transferSize)) continue;
      const enc = p.encoding === "compressed" ? "compressed" : "passthrough";
      _partials.set(_pKey(p.name, p.transferSize, enc), { entry: p.entry, name: p.name, size: p.size, transferSize: p.transferSize, encoding: enc,
        mime: typeof p.mime === "string" ? p.mime.slice(0, 100) : "", chunkSize: p.chunkSize, contigBytes: p.contigBytes });
    }
  }
  function _dropPartial(key, removeFile) {
    const p = key ? _partials.get(key) : null; if (!p) return;
    _partials.delete(key);
    if (removeFile) { try { const pr = Sink.remove(p.entry); if (pr && pr.catch) pr.catch(() => { }); } catch { } }
    _partialsChanged();
  }
  function dropPartials() { for (const k of Array.from(_partials.keys())) _dropPartial(k, true); }
  function _setPartial(rf, k) {
    _partials.set(rf.pkey, { entry: rf.sink.entry, name: rf.name, size: rf.size, transferSize: rf.transferSize, encoding: rf.encoding === "compressed" ? "compressed" : "passthrough",
      mime: rf.mime || "", chunkSize: rf.chunkSize, contigBytes: _bytesOf(k, rf.total, rf.chunkSize, rf.transferSize) });
    while (_partials.size > MAX_PARTIALS) { const old = _partials.keys().next().value; if (old === rf.pkey) break; _dropPartial(old, true); }
    _partialsChanged();
  }
  // keep the note about the file being received up to date: only what is certainly in storage (flushed) is claimed
  async function _notePartial(rf) {
    if (rf.sink.kind !== "opfs" || rf.contig < 1) return;
    const c = rf.contig;
    try { await rf.sink.flush(); } catch { return; }
    if (_rf !== rf || rf.done) return;
    rf.noted = c;
    _setPartial(rf, c);
  }
  // the other device's page was replaced: keep what a big file has so far, for when it is offered again
  async function _parkRf(r) {
    r.done = true;
    if (r.sink.kind === "opfs" && r.contig >= 1) {
      try { await r.sink.park(); } catch { try { await r.sink.abort(); } catch { } _dropPartial(r.pkey, false); return; }
      _setPartial(r, r.contig);
    } else { try { await r.sink.abort(); } catch { } _dropPartial(r.pkey, false); }
  }
  // the stored part of this very file, taken over and READ BACK: {sink, k, hashes}, or null when there is nothing usable
  async function _reuseStored(msg, pkey) {
    const p = _partials.get(pkey);
    if (!p || p.size !== msg.size) return null;
    const c = msg.chunkSize, total = msg.totalChunks;
    const k = p.contigBytes >= msg.transferSize ? total : Math.min(total, Math.floor(p.contigBytes / c));
    if (k < 1) return null;
    let sink = null;
    try { sink = await Sink.reopen({ entry: p.entry, size: msg.transferSize, mime: msg.mimeType }); } catch { sink = null; }
    if (!sink) return null;
    const hashes = new Uint8Array(32 * total);
    try {
      for (let ci = 0; ci < k; ci++) {
        const len = ci === total - 1 ? msg.transferSize - ci * c : c;
        const buf = await sink.read(ci * c, len);
        hashes.set(await Crypto.digest32(buf), ci * 32);
        if (ci % 64 === 63) { (cb.onResumeCheck || _noop)({ dir: "in", fileIndex: msg.fileIndex, name: msg.name, phase: "check", done: ci + 1, total: k }); await _yield(); }
      }
    } catch { try { await sink.abort(); } catch { } return null; }
    return { sink, k, hashes };
  }
  // tell the other device what we hold of this file (how many chunks from the start, and a digest over them)
  async function _sayHave(rf) {
    const k = Math.min(rf.contig, rf.total);
    let pd = null;
    if (k > 0) pd = await Crypto.treeDigest(rf.chunkSize, _bytesOf(k, rf.total, rf.chunkSize, rf.transferSize), rf.hashes.subarray(0, 32 * k));
    if (_rf !== rf || rf.done) return;
    rf.goK = k; rf.awaitGo = true;
    _dcSend({ __have: true, fileIndex: rf.fi, contig: k, chunkSize: rf.chunkSize, pd });
  }
  // the other device's answer: go on from chunk `from` (0 = it did not trust what we hold, or we hold nothing)
  async function _onGo(msg) {
    const rf = _rf;
    if (!rf || rf.done || msg.fileIndex !== rf.fi || !rf.awaitGo) return;
    rf.awaitGo = false;
    const from = Number.isInteger(msg.from) ? Math.max(0, Math.min(msg.from, rf.goK | 0)) : 0;
    if (from < rf.contig) {   // not used: forget it (the bytes in storage are overwritten as the chunks arrive)
      rf.have.fill(0, from); rf.hashes.fill(0, 32 * from);
      rf.got = from; rf.contig = from; rf.bytes = _bytesOf(from, rf.total, rf.chunkSize, rf.transferSize); rf.noted = 0;
      _dropPartial(rf.pkey, false);
    }
    rf.base = rf.bytes; rf.start = Date.now();
    (cb.onResumeCheck || _noop)({ dir: "in", fileIndex: rf.fi, name: rf.name, phase: "done", from, total: rf.total });
  }

  async function _onMeta(msg) {
    if (msg.v !== PROTO) {
      (cb.onError || _noop)({ code: "VERSION", message: "The sender is using an older DropKey page. Ask them to reload it and send again." });
      return;
    }
    if (_fIn() === 1 && !_acceptedFile(msg.fileIndex, msg.name, msg.size)) { console.warn("[WebRTC] file " + msg.fileIndex + " was not accepted (or does not match what was offered) — ignored"); return; }   // [STEP7d] only exactly what the owner said yes to
    const bad = _validMeta(msg);
    if (bad) { (cb.onError || _noop)({ code: "BAD_META", message: "The sender sent an invalid file header (" + bad + ")." }); return; }

    // [STEP7c-2] The sender offers a file we have already received and verified (it never saw our verdict, e.g. its signaling
    // socket was down at that moment). Do not receive it a second time — repeat the verdict, the sender then moves on.
    const was = _doneInfo.get(msg.fileIndex);
    if (was && was.name === msg.name && was.transferSize === msg.transferSize && was.attempt === (msg.attempt | 0)) { _announceOk(msg.fileIndex, was); return; }

    const same = _rf && !_rf.done && _rf.fi === msg.fileIndex && _rf.attempt === (msg.attempt | 0)
              && _rf.name === msg.name && _rf.transferSize === msg.transferSize && _rf.chunkSize === msg.chunkSize;
    if (same) {                       // the sender picked the same file up again (reconnect): keep what we already have
      _rf.frames = 0; _rf.ackedAt = 0; _rf.rounds = 0;
      if (msg.probe === true) await _sayHave(_rf);   // [STEP9a] the sender asks what we hold
      return;
    }
    if (_rf) { const old = _rf; _rf = null; old.done = true; try { await old.sink.abort(); } catch { } _dropPartial(old.pkey, false); }

    (cb.onFileStart || _noop)(Object.assign({}, msg, { dir: "in" }));   // the UI row exists before anything can go wrong   [STEP7d]
    let sink, reuse = null;
    const pkey = _pKey(msg.name, msg.transferSize, msg.encoding);   // [STEP9a]
    if (msg.probe === true) reuse = await _reuseStored(msg, pkey);   // [STEP9a] a stored part of this file from an earlier page
    if (reuse) sink = reuse.sink;
    else {
      if (_partials.has(pkey)) _dropPartial(pkey, true);   // a stored part that cannot be used any more
      try {
        sink = await Sink.create({ fileIndex: msg.fileIndex, name: msg.name, size: msg.transferSize, mime: msg.mimeType, total: msg.totalChunks });
      } catch (e) {
        _reportFail({ fi: msg.fileIndex, name: msg.name }, _storageMessage(e), true);
        return;
      }
    }
    _finalizedFiles.delete(msg.fileIndex); _doneInfo.delete(msg.fileIndex);   // [STEP7c-2]
    _rf = {
      fi: msg.fileIndex, name: msg.name, size: msg.size, transferSize: msg.transferSize, chunkSize: msg.chunkSize,
      total: msg.totalChunks, mime: msg.mimeType, encoding: msg.encoding, attempt: msg.attempt | 0, meta: msg, sink,
      have: new Uint8Array(msg.totalChunks), hashes: new Uint8Array(32 * msg.totalChunks),
      got: 0, contig: 0, bytes: 0, frames: 0, ackedAt: 0, rounds: 0, wsAck: 0, done: false, start: Date.now(),
      ackEvery: Math.max(2, Math.floor(ACK_BYTES / msg.chunkSize)),
    };
    _rf.pkey = pkey; _rf.noted = 0; _rf.base = 0;   // [STEP9a]
    if (reuse) {
      const k = reuse.k;
      _rf.hashes = reuse.hashes; _rf.have.fill(1, 0, k);
      _rf.got = k; _rf.contig = k; _rf.noted = k; _rf.bytes = _bytesOf(k, _rf.total, _rf.chunkSize, _rf.transferSize); _rf.base = _rf.bytes;
    }
    if (msg.probe === true) await _sayHave(_rf);
  }

  async function _onFrame(buf) {
    const rf = _rf;
    if (!rf || rf.done || buf.byteLength < 36) return;
    const dv = new DataView(buf);
    if (dv.getUint32(0) !== rf.fi) return;                     // late frame of another file
    const ci = dv.getUint32(4);
    rf.frames++;

    let plain = null;
    if (ci < rf.total) {
      try { plain = await Crypto.openChunk(buf, _fIn()); }   // [STEP7d] the key of the direction it arrives from
      catch { console.warn(`[Recv] chunk ${ci} of file ${rf.fi} failed authentication — will be asked for again`); }
    }
    if (plain) {
      const expect = ci === rf.total - 1 ? rf.transferSize - ci * rf.chunkSize : rf.chunkSize;
      if (plain.byteLength !== expect) plain = null;
    }
    if (_rf !== rf || rf.done) return;
    if (plain && !rf.have[ci]) {
      const len = plain.byteLength;                           // read before write(): the private-storage sink takes the buffer over
      const h = await Crypto.digest32(plain);
      try { await rf.sink.write(ci, ci * rf.chunkSize, new Uint8Array(plain)); }
      catch (e) { if (_rf === rf && !rf.done) await _failFile(rf, _storageMessage(e), true); return; }
      if (_rf !== rf || rf.done) return;
      rf.hashes.set(h, ci * 32); rf.have[ci] = 1; rf.got++; rf.bytes += len;
      while (rf.contig < rf.total && rf.have[rf.contig]) rf.contig++;
      if (rf.contig - (rf.noted | 0) >= 64) { await _notePartial(rf); if (_rf !== rf || rf.done) return; }   // [STEP9a]
    }

    if (rf.frames - rf.ackedAt >= rf.ackEvery) {
      rf.ackedAt = rf.frames;
      _dcSend({ __rack: true, fileIndex: rf.fi, n: rf.frames, contig: rf.contig });
    }
    if (_role === "receiver" && !_kaSent && rf.got >= 64) {      // the server keeps a session that is in use for hours (flow 0 only: [STEP7d])
      _kaSent = true;   // [STEP12a] once, and without a file number or a position (it used to report the position every 64 chunks)
      _wsSend({ type: "transfer-ack", file_index: 999999, chunk_index: 0 });
    }

    const elapsed = (Date.now() - rf.start) / 1000;
    const speed   = elapsed > 0 ? Math.max(0, rf.bytes - (rf.base | 0)) / elapsed : 0;   // [STEP9a] not counting what was already there
    const pct     = Math.min(99, Math.floor((rf.bytes / rf.transferSize) * 100));
    const eta     = speed > 0 ? Math.ceil((rf.transferSize - rf.bytes) / speed) : null;
    (cb.onProgress || _noop)({ dir: "in", fileIndex: rf.fi, pct, speed, sent: rf.bytes, total: rf.transferSize, eta });
  }

  function _missingRanges(rf) {
    const out = [];
    let ci = 0;
    while (ci < rf.total && out.length < MAX_NEED_RANGES) {
      if (rf.have[ci]) { ci++; continue; }
      const a = ci;
      while (ci < rf.total && !rf.have[ci]) ci++;
      out.push([a, ci]);
    }
    return out;
  }

  async function _onEof(msg) {
    const rf = _rf;
    if (!rf || rf.done || msg.fileIndex !== rf.fi) return;
    if (rf.got < rf.total) {                                    // everything the sender had queued has been handled: the rest is truly missing
      if (++rf.rounds > MAX_REPAIRS) { await _failFile(rf, "Some parts of the file kept going missing or arriving damaged.", false); return; }
      _dcSend({ __need: true, fileIndex: rf.fi, ranges: _missingRanges(rf) });
      return;
    }
    const mine = await Crypto.treeDigest(rf.chunkSize, rf.transferSize, rf.hashes);
    if (_rf !== rf || rf.done) return;
    if (!msg.digest || mine !== msg.digest) {
      await _failFile(rf, `SHA-256 mismatch for "${rf.name}". File may be corrupted.`, false);
      return;
    }
    await _completeFile(rf, mine);
  }

  async function _onAbort(msg) {
    const rf = _rf;
    if (!rf || rf.done || msg.fileIndex !== rf.fi) return;
    rf.done = true; _rf = null;
    try { await rf.sink.abort(); } catch { }
    _dropPartial(rf.pkey, false);   // [STEP9a]
    (cb.onIntegrity || _noop)({ dir: "in", ok: false, fileIndex: rf.fi, name: rf.name, reason: String(msg.reason || "The sender stopped sending this file."), fatal: true });
  }

  // Tell the sender (signaling socket, as before) and the UI that this file did not make it.
  function _reportFail(rf, reason, fatal) {
    if (_role === "receiver") _wsSend({ type: "integrity-fail", file_index: rf.fi, fatal: !!fatal, attempt: rf.attempt }, true);   // [STEP7c-1]  (the server only tracks flow 0: [STEP7d])  [STEP12a] no name, no reason: the DataChannel copy below has them
    _dcSend({ __done: true, ok: false, fileIndex: rf.fi, name: rf.name, reason, fatal: !!fatal, attempt: rf.attempt });          // [STEP7c-2]
    (cb.onIntegrity || _noop)({ dir: "in", ok: false, fileIndex: rf.fi, name: rf.name, reason, fatal: !!fatal });
  }
  // [STEP7c-2] The verdict goes out on both paths: the signaling socket (held and re-sent when it is down) and the DataChannel.
  function _announceOk(fi, d) {
    if (_role === "receiver") _wsSend({ type: "integrity-ok", file_index: fi }, true);   // [STEP7d] only flow 0 is tracked by the server  [STEP12a] no name, no hash: the DataChannel copy below has them
    _dcSend({ __done: true, ok: true, fileIndex: fi, name: d.name, sha256: d.sha, attempt: d.attempt });
  }
  async function _failFile(rf, reason, fatal) {
    rf.done = true;
    if (_rf === rf) _rf = null;
    try { await rf.sink.abort(); } catch { }
    _dropPartial(rf.pkey, false);   // [STEP9a]
    _reportFail(rf, reason, fatal);
  }

  async function _completeFile(rf, digest) {
    let blob;
    try { blob = await rf.sink.finish(); }
    catch (e) { await _failFile(rf, _storageMessage(e), true); return; }
    rf.done = true;
    _dropPartial(rf.pkey, false);   // [STEP9a]
    _finalizedFiles.add(rf.fi);
    if (_rf === rf) _rf = null;
    _doneInfo.set(rf.fi, { name: rf.name, transferSize: rf.transferSize, sha: digest, attempt: rf.attempt });   // [STEP7c-2]
    _announceOk(rf.fi, _doneInfo.get(rf.fi));   // [STEP7c-1] must not be lost

    let meta = rf.meta;
    if (rf.encoding === "compressed") {
      try { blob = await _gunzip(blob, rf.size, rf.mime); }
      catch (e) {
        // Deliver what we have rather than nothing: the .gz opens with any archiver.
        console.error("[WebRTC] Decompression failed for", rf.name, e);
        meta = Object.assign({}, meta, { name: meta.name + ".gz", mimeType: "application/gzip" });
        (cb.onError || _noop)({ code: "DECOMPRESS_FAILED", message: `"${rf.name}" arrived intact but could not be unpacked; it is saved as a .gz file.` });
      }
    }
    (cb.onIntegrity || _noop)({ dir: "in", ok: true, fileIndex: rf.fi, name: rf.name });
    (cb.onFileComplete || _noop)({ dir: "in", blob, meta, fileIndex: rf.fi });
  }

  async function _gunzip(blob, expectSize, mime) {
    if (typeof DecompressionStream === "undefined") throw new Error("this browser cannot unpack gzip");
    let n = 0;
    const cap = new TransformStream({
      transform(chunk, ctl) { n += chunk.byteLength; if (n > expectSize) ctl.error(new Error("expanded beyond the declared size")); else ctl.enqueue(chunk); },
    });
    const out = await new Response(blob.stream().pipeThrough(new DecompressionStream("gzip")).pipeThrough(cap)).blob();
    if (out.size !== expectSize) throw new Error(`unpacked size ${out.size} does not match ${expectSize}`);
    return mime ? out.slice(0, out.size, mime) : out;
  }

  // ── Reconnection ──────────────────────────────────────────────────────────

  function _scheduleReconnect(immediate = false) {
    if (_reconnecting) return;
    // [STEP7c-1] The receiver never starts a new connection by itself (two sides rebuilding at the same time used to
    // destroy each other's fresh link): the sender offers, the receiver rebuilds when the offer arrives.
    if (_role === "receiver") {
      console.info("[WebRTC] link lost — waiting for the sender to reconnect");
      (cb.onReconnecting || _noop)({ message: "Connection lost — waiting for the sender to reconnect…" });
      return;
    }
    // [STEP7c-1] Nobody to offer to (the other device is away, or our own signaling socket is down): wait, and do NOT
    // use up the retries — peerBack() / setSocket() continue from here when the other side is reachable again.
    if (_peerAway || !_ws || _ws.readyState !== WebSocket.OPEN) {
      console.info("[WebRTC] link lost — waiting (" + (_peerAway ? "other device away" : "signaling down") + ")");
      (cb.onReconnecting || _noop)({ message: _peerAway ? "The other device went away — waiting for it to come back…"
                                                         : "Connection to the server lost — waiting to reconnect…" });
      return;
    }
    if (_retryCount >= MAX_RETRIES) {
      (cb.onError || _noop)({ code: "MAX_RETRIES",
        message: `Failed after ${MAX_RETRIES} retries. Start a new transfer.` });
      return;
  }
    if (_retryTimer) { clearTimeout(_retryTimer); _retryTimer = null; }
    const delay  = immediate ? 100 : RETRY_BASE_MS * Math.pow(2, _retryCount);
    _retryCount++;
    _reconnecting = true;
    (cb.onReconnecting || _noop)({ attempt: _retryCount, maxAttempts: MAX_RETRIES, delayMs: delay });

    _retryTimer = setTimeout(() => {
      _retryTimer   = null;
      _reconnecting = false;
      _dropPC();   // [STEP7c-1]
      _createPC();
      _sending = false;
      // [STEP7b] resume from what the receiver confirmed to hold (its contiguous prefix), not from what was merely sent
      (cb.onReady || _noop)({ reconnect: true, resumeFile: _queueIdx, resumeChunk: (_tx && _tx.fi === _queueIdx) ? _tx.rcv : 0 });
    }, delay);
  }

  async function _flushIceBuf() {
    for (const c of _iceBuf) {
      try { await _pc.addIceCandidate(new RTCIceCandidate(c)); } catch { }
  }
    _iceBuf = [];
  }

  // [STEP10a] Which way does the data really go? The old check read candidate-pair.localCandidateType / .remoteCandidateType - fields
  // that a candidate-pair does not have in Chrome (measured, Chromium 153) - so it could never say "relay"; and it looked at every
  // pair that had succeeded, not at the one in use. The pair in use is named by the transport stats (selectedCandidatePairId; Firefox
  // marks it selected, others nominated); its two candidates are separate stats objects that carry candidateType
  // (host / srflx / prflx / relay). If the browser does not say, the answer is "unknown" - nothing is guessed.
  function _routeFromStats(stats) {
    const byId = new Map();
    stats.forEach(r => { if (r && r.id) byId.set(r.id, r); });
    let pair = null;
    byId.forEach(r => { if (!pair && r.type === "transport" && r.selectedCandidatePairId) pair = byId.get(r.selectedCandidatePairId) || null; });
    if (!pair) byId.forEach(r => { if (!pair && r.type === "candidate-pair" && r.state === "succeeded" && (r.selected === true || r.nominated === true)) pair = r; });
    if (!pair) return null;
    const lc = byId.get(pair.localCandidateId), rc = byId.get(pair.remoteCandidateId);
    const lt = lc && lc.candidateType, rt = rc && rc.candidateType;
    const relay = lt === "relay" || rt === "relay";
    if (!relay && !(lt && rt)) return null;   // direct is only claimed when both ends are known
    const rtt = typeof pair.currentRoundTripTime === "number" ? Math.round(pair.currentRoundTripTime * 1000) : null;
    return { relay, local: lt || "?", remote: rt || "?", rtt };
  }

  let _routeKey = "", _routeTimer = null;
  async function _reportConnType() {
    const pc = _pc;
    if (!pc) return;
    try {
      const rt = _routeFromStats(await pc.getStats());
      if (pc !== _pc) return;   // the link was replaced while we were asking
      const key = rt ? (rt.relay ? "relay" : "direct") + "|" + rt.local + "|" + rt.remote : "unknown";
      if (key === _routeKey) return;
      const first = _routeKey === "";
      _routeKey = key;
      (cb.onConnectionInfo || _noop)(rt
        ? { type: "connection-type", mode: rt.relay ? "TURN Relay" : "P2P Direct", isRelay: rt.relay, local: rt.local, remote: rt.remote, rtt: rt.rtt, changed: !first }
        : { type: "connection-type", unknown: true, changed: !first });
    } catch { }
  }
  // The pair in use can change after the first "connected" (a relay pair is often ready first, a direct one can take over a moment later).
  function _startRouteWatch() { _stopRouteWatch(); _routeTimer = setInterval(_reportConnType, 3000); }
  function _stopRouteWatch() { if (_routeTimer) { clearInterval(_routeTimer); _routeTimer = null; } _routeKey = ""; }

  // [STEP7c-1] keep = true: if the socket is down right now, hold the message and send it as soon as a new socket is open
  function _wsSend(obj, keep) {
    if (_ws && _ws.readyState === WebSocket.OPEN) _ws.send(JSON.stringify(obj));
    else if (keep) { _wsOutbox.push(obj); if (_wsOutbox.length > 20) _wsOutbox.shift(); }
  }

  // [STEP7c-1] Drop the peer connection completely; its late events must not touch the new one.
  function _dropPC() {
    const pc = _pc, dc = _dc;
    _clearConnWatch();   // [STEP8b]
    _stopRouteWatch();   // [STEP10a]
    _dc = null; _pc = null;
    if (dc) { dc.onopen = dc.onerror = dc.onbufferedamountlow = dc.onmessage = dc.onclose = null; try { dc.close(); } catch { } }
    if (pc) { pc.onicecandidate = pc.oniceconnectionstatechange = pc.onconnectionstatechange = pc.ondatachannel = null; try { pc.close(); } catch { } }
  }
  function _rebuildPC() { _dropPC(); _createPC(); }

  // [STEP8b] A link that was offered can stay half-built for a long time without any event telling us so (seen once in testing:
  // the other device's fresh peer connection never produced a single ICE candidate, so ours sat in "checking" until the browser
  // gave up). If no channel is open 15 s after our offer, build a new link, twice at most before the next successful one.
  function _clearConnWatch() { if (_connWatch) { clearTimeout(_connWatch); _connWatch = null; } }
  function _armConnWatch(pc) {
    _clearConnWatch();
    if (_role !== "sender" || _connWatchTries >= CONN_WATCH_MAX) return;
    _connWatch = setTimeout(() => {
      _connWatch = null;
      if (pc !== _pc || linkOpen()) return;
      if (_peerAway || !_ws || _ws.readyState !== WebSocket.OPEN) return;   // nobody to offer to: peerBack() / setSocket() continue from there
      _connWatchTries++;
      console.warn("[WebRTC] the link did not open within " + (CONN_WATCH_MS / 1000) + " s — building a new one");
      _scheduleReconnect(true);
    }, CONN_WATCH_MS);
  }

  // [STEP8a] (key owner) the receiver reloaded its page: the link we hold belongs to a page that is gone. Build a new one now
  // (the app has already set the resume point back to the start).
  function relink() {
    if (_role !== "sender") return false;
    _peerAway = false; _linkDead = true; _retryCount = 0; _connWatchTries = 0;   // [STEP8b]
    _scheduleReconnect(true);
    return true;
  }

  // ── [STEP7c-1] used by app.js ─────────────────────────────────────────────
  // An open channel on a transport that is still alive. (A failed / closed transport can leave readyState at "open" for a long time.)
  function linkOpen() {
    if (!_dc || _dc.readyState !== "open") return false;
    if (_linkDead) return false;   // [STEP7c-2] a probe found it silent
    if (_pc) {
      const c = _pc.connectionState, i = _pc.iceConnectionState;
      if (c === "failed" || c === "closed" || i === "failed" || i === "closed") return false;
    }
    return true;
  }
  function _linkHealthy() { return linkOpen() && !(_pc && (_pc.iceConnectionState === "disconnected" || _pc.connectionState === "disconnected")); }
  function peerAway() { _peerAway = true; }
  // The other device is on the server again ("ready"). If our link to it died meanwhile, the sender starts a new one right away
  // with a fresh retry budget (resuming from what the receiver holds). Returns true when it did.
  function peerBack() {
    _peerAway = false;
    if (_role !== "sender" || !_offered) return false;
    if (_linkHealthy()) { probeLink(); return false; }   // [STEP7c-2] it looks fine, but the other device just had a problem: make sure
    console.info("[WebRTC] other device is back and the link is down — reconnecting now");
    _retryCount = 0;
    _scheduleReconnect(true);
    return true;
  }
  // A new signaling socket replaces a lost one: the peer connection is left alone.
  function setSocket(ws) {
    _ws = ws;
    const flush = () => { const out = _wsOutbox; _wsOutbox = []; out.forEach(o => _wsSend(o)); probeLink(); };   // [STEP7c-2] our own socket was down: was the link hit too?
    if (ws.readyState === WebSocket.OPEN) flush(); else ws.addEventListener("open", flush, { once: true });
  }

  // ── [STEP7c-2] Is the link really alive? ─────────────────────────────────────────────────────────────────────────────
  // A link can die without any event (phone changes network, laptop wakes up, router restarts) and the browser needs 10-35 s
  // to notice. When something suggests it may have died — the other device came back, our own signaling socket came back,
  // the page woke up — the sender asks "are you there?" over the DataChannel and watches the bytes that really arrive on the
  // transport (data only: ICE keep-alives are not counted — measured). Nothing for PROBE_MS = dead: build a new link now.
  async function _rxBytes(pc) {
    try {
      const st = await pc.getStats(); let n = null;
      st.forEach(r => { if (r.type === "transport" && typeof r.bytesReceived === "number") n = (n || 0) + r.bytesReceived; });
      return n;
    } catch { return null; }
  }
  async function probeLink() {
    const pc = _pc, dc = _dc;
    if (_role !== "sender" || !_offered || !pc || !dc || _probing === pc || !linkOpen()) return;
    _probing = pc;
    try {
      const before = await _rxBytes(pc);
      if (before === null) return;                                       // this browser does not report it: the normal checks decide
      _dcSend({ __ping: true });
      const t0 = Date.now();
      while (Date.now() - t0 < PROBE_MS) {
        await _sleep(500);
        if (pc !== _pc || dc !== _dc || dc.readyState !== "open" || _linkDead) return;   // replaced or closed meanwhile
        const now = await _rxBytes(pc);
        if (now === null || now > before) return;                        // something arrived: the link is alive
      }
      console.warn("[WebRTC] nothing arrived for " + PROBE_MS / 1000 + " s — the link is dead, building a new one");
      _linkDead = true; _retryCount = 0;
      _scheduleReconnect(true);
    } finally { if (_probing === pc) _probing = null; }
  }

  // [STEP7c-2] Let other tasks run without a timer: in a hidden tab browsers run setTimeout at most once a second, so
  // "wait 0 ms every 16 chunks" capped a hidden sender at about 16 chunks per second. A message on a MessageChannel is not slowed.
  const _yq = [];
  const _mc = (typeof MessageChannel !== "undefined") ? new MessageChannel() : null;
  if (_mc) _mc.port1.onmessage = () => { const f = _yq.shift(); if (f) f(); };
  function _yield() { return _mc ? new Promise(r => { _yq.push(r); _mc.port2.postMessage(0); }) : _sleep(0); }

  function _sleep(ms) { return new Promise(r => setTimeout(r, ms)); }
  function _noop() {}

  return {
    init, setChunkSize, setHold, setQueue, appendQueue, finalizeTransfer, createOffer, startTransfer,
    handleSignal, pauseTransfer, resumeTransfer, close, discardReceived, debug,
    linkOpen, peerAway, peerBack, setSocket,   // [STEP7c-1]
    getPartials, restorePartials, dropPartials,   // [STEP9a]
    relink,                                    // [STEP8a]
    probeLink,                                 // [STEP7c-2]
    answerOffer, peerCan2Way,                  // [STEP7d]
    routeFromStats: _routeFromStats,           // [STEP10a] (pure; also used by the tests)
  };
})();
