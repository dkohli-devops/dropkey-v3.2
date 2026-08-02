/**
 * webrtc.js v3 — Production WebRTC DataChannel Engine
 *
 * Features:
 *   - Multi-file queue: sends files[0..N] sequentially
 *   - ECDH key exchange (pubkey sent before offer)
 *   - AES-GCM per-chunk encryption
 *   - SHA-256 integrity verification per file
 *   - TURN fallback: on ICE fail → recreate PC with relay-only policy
 *   - Reconnection: 5 retries, exponential backoff (1.5s base)
 *   - Resume: locked chunk size, offset = resumeChunk * lockedChunkSize
 *   - DataChannel backpressure (bufferedAmountLowThreshold)
 *   - Transfer pause / resume
 */
const WebRTC = (() => {

  // ── Constants ───────────────────────────────────────────────────────────────
  const MAX_RETRIES    = 5;
  const RETRY_BASE_MS  = 1500;
  const MAX_BUF        = 8 * 1024 * 1024;
  const LOW_BUF        = 1 * 1024 * 1024;

  // ── State ───────────────────────────────────────────────────────────────────
  let _pc        = null;
  let _dc        = null;
  let _ws        = null;
  let _role      = null;
  let _iceServers = [];
  let _sending = false;
  let _finalizedFiles = new Set();
  let _chunkSize  = 64 * 1024;

  // TURN fallback
  let _turnForced      = false;
  let _reconnecting    = false;
  let _retryCount      = 0;
  let _retryTimer      = null;

  // ICE candidate buffer (for slow signaling)
  let _iceBuf      = [];
  let _remoteSet   = false;

  // ── Sender state ────────────────────────────────────────────────────────────
  let _queue          = [];   // [{blob, meta}]
  let _queueIdx       = 0;    // current file index
  let _sendBlob       = null;
  let _sendMeta       = null;
  let _sendOffset     = 0;
  let _sendTotal      = 0;
  let _sendChunkIdx   = 0;
  let _lockedChunk    = 64 * 1024;
  let _sendStartTime  = 0;
  let _sendPaused     = false;
  let _resumeFileIdx  = 0;
  let _resumeChunk    = 0;

  // ── Receiver state ──────────────────────────────────────────────────────────
  let _recvMeta    = null;
  let _recvChunks  = [];
  let _recvBytes   = 0;
  let _recvStart   = 0;
  let _recvAck     = 0;
  let _recvFileIdx = 0;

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
    cb = callbacks;
    _createPC();
  }

  function setChunkSize(sz) { _chunkSize = sz; }

  function setQueue(files) {
    // files = [{blob, meta: {name, size, sha256, mimeType, wasCompressed}}]
    _queue    = files;
    _queueIdx = 0;
  }
  function appendQueue(files) {
    _queue = _queue.concat(files);
    if (_role === "sender" && _queueIdx >= (_queue.length - files.length)) {
      _sendNextFile();
    }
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
    _dc = _pc.createDataChannel("dropkey", { ordered: true });
    _setupDC(_dc);
    const offer = await _pc.createOffer();
    await _pc.setLocalDescription(offer);
    _wsSend({ type: "offer", sdp: _pc.localDescription, resume_file: resumeFileIdx, resume_chunk: resumeChunk });
  }

  async function handleSignal(msg) {
    try {
      switch (msg.type) {
        case "ecdh-pubkey": {
          const fp = await Crypto.deriveSharedKey(msg.pubkey);
          (cb.onConnectionInfo || _noop)({ type: "fingerprint", fingerprint: fp });
          if (_role === "receiver" && !_ecdhSent) {
            _wsSend({ type: "ecdh-pubkey", pubkey: Crypto.getPublicKeyB64() });
            _ecdhSent = true;
          }
          break;
        }
        case "offer": {
          await _pc.setRemoteDescription(new RTCSessionDescription(msg.sdp));
          _remoteSet = true;
          await _flushIceBuf();
          _resumeFileIdx = msg.resume_file  || 0;
          _resumeChunk   = msg.resume_chunk || 0;
          (cb.onPeerMeta || _noop)({ resumeFile: _resumeFileIdx, resumeChunk: _resumeChunk });
          const ans = await _pc.createAnswer();
          await _pc.setLocalDescription(ans);
          _wsSend({ type: "answer", sdp: _pc.localDescription });
          break;
        }
        case "answer":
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
        case "transfer-pause":   _sendPaused = true;  break;
        case "transfer-resume":  _sendPaused = false; await _sendLoop(); break;
        case "transfer-ack":
          _resumeChunk = msg.chunk_index;
          break;
        // NEW v3.1: Per-chunk retry — receiver detected hash mismatch on a single chunk.
        // Re-send ONLY that chunk; do not restart the entire file transfer.
        case "chunk-retry": {
          const fi = msg.file_index;
          const ci = msg.chunk_index;
          console.warn(`[WebRTC] Chunk retry requested: file=${fi} chunk=${ci}`);
          (cb.onChunkRetry || _noop)({ fileIndex: fi, chunkIndex: ci });
          if (_role === "sender") {
            await _resendChunk(fi, ci);
          }
          break;
        }
        case "integrity-ok":
          (cb.onIntegrity || _noop)({ ok: true, fileIndex: msg.file_index, name: msg.name });
	  if (_role === "sender") { _queueIdx++; _sendNextFile(); }
		      // if (_role === "sender") _sendNextFile();
          break;
        case "integrity-fail":
          (cb.onIntegrity || _noop)({ ok: false, fileIndex: msg.file_index, name: msg.name, reason: msg.reason });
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
    if (_dc) try { _dc.close(); } catch { }
    if (_pc) try { _pc.close(); } catch { }
    _dc = null; _pc = null;
    _sending = false;
    _finalizedFiles.clear();
    Crypto.reset();
  }

  // ── Private: Peer Connection ──────────────────────────────────────────────

  let _ecdhSent = false;

  function _createPC() {
    _iceBuf    = [];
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
    dc.onopen  = () => {
      if (_role === "sender") (cb.onReady || _noop)({ role: "sender", channelOpen: true });
    };
    dc.onerror = (e) => (cb.onError || _noop)({ code: "DC_ERROR", message: e?.error?.message || String(e) });
    dc.onbufferedamountlow = () => {
      if (_role === "sender" && !_sendPaused && _sendBlob && _sendOffset < _sendTotal) _sendLoop();
    };
    dc.onmessage = ({ data }) => _handleRecv(data);
  }

  // ── Send ──────────────────────────────────────────────────────────────────

  async function _sendNextFile() {
    if (_queueIdx >= _queue.length) {
      (cb.onWaitingForMore || _noop)();
      return;
    }
    const { blob, meta } = _queue[_queueIdx];
    _sendBlob      = blob;
    _sendMeta      = meta;
    _sendTotal     = blob.size;
    _lockedChunk   = _chunkSize;
    const totalChunks = Math.ceil(_sendTotal / _lockedChunk);
    const resumeAt    = _queueIdx === _resumeFileIdx ? _resumeChunk : 0;
    _sendChunkIdx  = resumeAt;
    _sendOffset    = resumeAt * _lockedChunk;
    _sendStartTime = Date.now();
    _sendPaused    = false;

    // Send file header
    _dc.send(JSON.stringify({
      __meta:       true,
      fileIndex:    _queueIdx,
      name:         meta.name,
      size:         meta.size,
      transferSize: _sendTotal,
      totalChunks,
      chunkSize:    _lockedChunk,
      mimeType:     meta.mimeType,
      sha256:       meta.sha256,
      resumeFrom:   resumeAt,
      queueLen:     _queue.length,
      // NEW v3.1: Signal to receiver that per-chunk hashes are included
      chunkHashes:  true,
      // FIX 1 — Adaptive compression: tell receiver whether to decompress.
      // compressionRatio < 1.0 means the file was compressed before chunking.
      // encoding = "compressed" | "passthrough" (set by Optimizer.optimize())
      compressionRatio: meta.compressionRatio || 1.0,
      encoding:         meta.encoding || "passthrough",
    }));
    await _sendLoop();
  }

  async function _sendLoop() {
    if (!_dc || _dc.readyState !== "open" || !_sendBlob) return;

    while (_sendOffset < _sendTotal) {
      if (_sendPaused) return;
      if (_dc.bufferedAmount > MAX_BUF) return; // resume via onbufferedamountlow

      const end = Math.min(_sendOffset + _lockedChunk, _sendTotal);
      const buf = await _sendBlob.slice(_sendOffset, end).arrayBuffer();

      // NEW v3.1: compute SHA-256 of the raw (pre-encryption) chunk for per-chunk integrity.
      // The hash is of the plaintext so receiver can verify after decryption.
      const chunkHash = await Crypto.sha256(buf);

      const enc = await Crypto.encrypt(buf);
      _dc.send(enc);

      // NEW v3.1: Send chunk hash as a separate JSON frame immediately after
      // the encrypted binary frame.  Receiver pairs each binary+hash frame.
      _dc.send(JSON.stringify({
        __chunk_hash: true,
        chunkIndex:   _sendChunkIdx,
        fileIndex:    _queueIdx,
        hash:         chunkHash,
      }));

      _sendOffset    += buf.byteLength;
      _sendChunkIdx  += 1;

      const elapsed = (Date.now() - _sendStartTime) / 1000;
      const speed   = elapsed > 0 ? _sendOffset / elapsed : 0;
      const pct     = Math.min(100, Math.round((_sendOffset / _sendTotal) * 100));
      const eta     = speed > 0 ? Math.ceil((_sendTotal - _sendOffset) / speed) : null;
      (cb.onProgress || _noop)({ fileIndex: _queueIdx, pct, speed, sent: _sendOffset, total: _sendTotal, eta });

      if (_sendChunkIdx % 16 === 0) await _sleep(0);
  }

    // EOF marker
    _dc.send(JSON.stringify({ __eof: true, fileIndex: _queueIdx }));
    (cb.onProgress || _noop)({ fileIndex: _queueIdx, pct: 100, speed: 0, sent: _sendTotal, total: _sendTotal, eta: 0 });
  }

  /**
   * NEW v3.1: Re-send a single chunk by its index.
   * Called when receiver sends chunk-retry for a specific chunk index.
   * Does NOT restart the file — only re-sends the one failed chunk.
   */
  async function _resendChunk(fileIndex, chunkIndex) {
    if (!_dc || _dc.readyState !== "open") {
      console.warn("[WebRTC] Cannot resend chunk — DataChannel not open");
      return;
  }
    // Find the correct blob from the queue
    const entry = _queue[fileIndex];
    if (!entry) {
      console.warn(`[WebRTC] Chunk retry: file index ${fileIndex} not in queue`);
      return;
  }
    const blob = entry.blob;
    const start = chunkIndex * _lockedChunk;
    const end   = Math.min(start + _lockedChunk, blob.size);
    if (start >= blob.size) {
      console.warn(`[WebRTC] Chunk retry: chunk ${chunkIndex} out of range`);
      return;
  }

    const buf       = await blob.slice(start, end).arrayBuffer();
    const chunkHash = await Crypto.sha256(buf);
    const enc       = await Crypto.encrypt(buf);

    console.log(`[WebRTC] Re-sending chunk ${chunkIndex} of file ${fileIndex} (${enc.byteLength} bytes)`);
    _dc.send(enc);
    _dc.send(JSON.stringify({
      __chunk_hash: true,
      chunkIndex,
      fileIndex,
      hash:     chunkHash,
      isRetry:  true,
    }));
  }

  // ── Receive ───────────────────────────────────────────────────────────────

  // NEW v3.1: Per-chunk state for hash verification
  let _pendingChunkBuf  = null;   // decrypted bytes of the last received binary frame
  let _pendingChunkIdx  = null;   // chunk index for the pending buffer (set by __chunk_hash)
  let _chunkHashEnabled = false;  // true when sender signals chunkHashes:true in __meta

  async function _handleRecv(data) {
    if (typeof data === "string") {
      let msg;
      try { msg = JSON.parse(data); } catch { return; }

      if (msg.__meta) {
        _recvMeta        = msg;
        _recvChunks      = [];
        _recvBytes       = 0;
        _recvStart       = Date.now();
        _recvAck         = msg.resumeFrom || 0;
        _recvFileIdx     = msg.fileIndex  || 0;
        _pendingChunkBuf = null;
        _pendingChunkIdx = null;
        _chunkHashEnabled = !!msg.chunkHashes;  // NEW v3.1
        if (msg.chunkSize) _lockedChunk = msg.chunkSize;
        (cb.onFileStart || _noop)(msg);
        return;
      }

      // NEW v3.1: Per-chunk hash frame — verify the pending decrypted buffer
      if (msg.__chunk_hash) {
        if (_pendingChunkBuf !== null && _chunkHashEnabled) {
          const expectedHash = msg.hash;
          const chunkIndex   = msg.chunkIndex;
          const fileIndex    = msg.fileIndex;

          // Compute hash of the decrypted chunk we just received
          const actualHash = await Crypto.sha256(_pendingChunkBuf.buffer);

          if (actualHash !== expectedHash) {
            // Hash mismatch — request only this chunk be re-sent
            console.warn(`[Recv] Chunk ${chunkIndex} hash mismatch (file ${fileIndex})`
              + ` expected=${expectedHash.slice(0,8)}… got=${actualHash.slice(0,8)}…`);

            // Remove the bad chunk from the accumulator (last appended)
            _recvChunks.pop();
            _recvBytes -= _pendingChunkBuf.byteLength;

            // Signal server (which relays to sender) to re-send this chunk only
            _wsSend({
              type:        "chunk-retry",
              file_index:  fileIndex,
              chunk_index: chunkIndex,
              reason:      "chunk hash mismatch",
            });
            (cb.onChunkRetry || _noop)({ fileIndex, chunkIndex, direction: "receiver" });
          }
          // Either good or bad — clear the pending slot
          _pendingChunkBuf = null;
          _pendingChunkIdx = null;
        }
        return;
      }

      if (msg.__eof) {
        await _finalizeRecv(msg.fileIndex);
        return;
      }
      return;
  }

    if (!(data instanceof ArrayBuffer) || !_recvMeta) return;

    try {
      const dec = await Crypto.decrypt(data);
      const u8  = new Uint8Array(dec);
      _recvChunks.push(u8);
      _recvBytes += u8.byteLength;
      _recvAck++;

      // NEW v3.1: Hold reference for upcoming __chunk_hash frame
      if (_chunkHashEnabled) {
        _pendingChunkBuf = u8;
        _pendingChunkIdx = _recvAck - 1;
      }

      // ACK every 32 chunks for resume tracking
      if (_recvAck % 32 === 0) {
        _wsSend({ type: "transfer-ack", file_index: _recvFileIdx, chunk_index: _recvAck });
      }

      const elapsed = (Date.now() - _recvStart) / 1000;
      const speed   = elapsed > 0 ? _recvBytes / elapsed : 0;
      const total   = _recvMeta.transferSize || 0;
      const pct     = total ? Math.min(99, Math.round((_recvBytes / total) * 100)) : 0;
      const eta     = speed > 0 && total ? Math.ceil((total - _recvBytes) / speed) : null;
      (cb.onProgress || _noop)({ fileIndex: _recvFileIdx, pct, speed, sent: _recvBytes, total, eta });
    } catch (e) {
      (cb.onError || _noop)({ code: "DECRYPT_FAILED", message: "Decryption failed: " + e.message });
  }
  }

  async function _finalizeRecv(fileIndex) {
    if (_finalizedFiles.has(fileIndex)) return;
    _finalizedFiles.add(fileIndex);
    const chunks     = _recvChunks.filter(Boolean);
    const totalBytes = chunks.reduce((s, c) => s + c.length, 0);
    const result     = new Uint8Array(totalBytes);
    let off = 0;
    for (const c of chunks) { result.set(c, off); off += c.length; }
    _recvChunks = [];

    const buffer = result.buffer;
    const meta   = _recvMeta;

    // SHA-256 integrity check
    let integrityOk = true;
    if (meta.sha256) {
      const hash = await Crypto.sha256(buffer);
      integrityOk = hash === meta.sha256;
      _wsSend({
        type: integrityOk ? "integrity-ok" : "integrity-fail",
        file_index: fileIndex,
        name: meta.name,
        reason: integrityOk ? undefined : `Expected ${meta.sha256}, got ${hash}`,
      });
      if (!integrityOk) {
        (cb.onError || _noop)({ code: "INTEGRITY_FAIL",
          message: `SHA-256 mismatch for "${meta.name}". File may be corrupted.` });
        return;
      }
  }

    // FIX 1 — Adaptive compression: decompress if sender marked file as compressed.
    // Decompression happens AFTER integrity check so SHA-256 covers compressed bytes.
    // If encoding is "passthrough" or absent, buffer is used as-is.
    let finalBuffer = buffer;
    if (meta.encoding === "compressed" && typeof DecompressionStream !== "undefined") {
      try {
        const stream = new ReadableStream({
          start(controller) {
            controller.enqueue(new Uint8Array(buffer));
            controller.close();
          }
        }).pipeThrough(new DecompressionStream("gzip"));
        const reader = stream.getReader();
        const decompChunks = [];
        for (;;) {
          const { value, done } = await reader.read();
          if (done) break;
          decompChunks.push(value);
        }
        const totalLen = decompChunks.reduce((s, c) => s + c.length, 0);
        const decompBuf = new Uint8Array(totalLen);
        let pos = 0;
        for (const c of decompChunks) { decompBuf.set(c, pos); pos += c.length; }
        finalBuffer = decompBuf.buffer;
        console.debug('[WebRTC] Decompressed file', meta.name,
          'ratio', meta.compressionRatio, 'bytes', buffer.byteLength, '->', finalBuffer.byteLength);
      } catch (decompErr) {
        // Decompression failed — deliver compressed bytes and let the app handle it
        console.error('[WebRTC] Decompression failed for', meta.name, decompErr);
        finalBuffer = buffer;
      }
  }

    (cb.onFileComplete || _noop)({ buffer: finalBuffer, meta, fileIndex });
  }

  // ── Reconnection ──────────────────────────────────────────────────────────

  function _scheduleReconnect(immediate = false) {
    if (_reconnecting) return;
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
      if (_dc) try { _dc.close(); } catch { }
      if (_pc) try { _pc.close(); } catch { }
      _dc = null; _pc = null;
      _createPC();
      _sending = false;
      (cb.onReady || _noop)({ reconnect: true, resumeFile: _queueIdx, resumeChunk: _sendChunkIdx });
    }, delay);
  }

  async function _flushIceBuf() {
    for (const c of _iceBuf) {
      try { await _pc.addIceCandidate(new RTCIceCandidate(c)); } catch { }
  }
    _iceBuf = [];
  }

  async function _reportConnType() {
    if (!_pc) return;
    try {
      const stats = await _pc.getStats();
      stats.forEach(r => {
        if (r.type === "candidate-pair" && r.state === "succeeded") {
          const relay = r.remoteCandidateType === "relay" || r.localCandidateType === "relay";
          (cb.onConnectionInfo || _noop)({ type: "connection-type", mode: relay ? "TURN Relay" : "P2P Direct", isRelay: relay });
        }
      });
    } catch { }
  }

  function _wsSend(obj) {
    if (_ws && _ws.readyState === WebSocket.OPEN) _ws.send(JSON.stringify(obj));
  }
  function _sleep(ms) { return new Promise(r => setTimeout(r, ms)); }
  function _noop() {}

  return {
    init, setChunkSize, setQueue, appendQueue, finalizeTransfer, createOffer, startTransfer,
    handleSignal, pauseTransfer, resumeTransfer, close,
  };
})();
