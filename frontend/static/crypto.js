/**
 * crypto.js v3 — End-to-End Encryption + File Integrity (Enterprise Hardened)
 *
 * CHANGES (Enterprise Hardening):
 *   [W11] HKDF salt is no longer the hardcoded string "DropKey-v3".
 *         - Sender generates a random 32-byte salt at session start and stores it
 *           via setSenderSalt(). It is included in the ecdh-pubkey message as salt_b64.
 *         - Both peers derive the AES key using the same random salt.
 *         - console.warn is emitted if salt_b64 is missing in the message (backward compat).
 *         - Fallback to the legacy hardcoded salt for backward compatibility,
 *           but a console.warn is printed.
 *
 * Security model:
 *   1. Each peer generates an ephemeral ECDH P-256 keypair
 *   2. Public keys exchanged via signaling (safe — they're public)
 *   3. Shared secret derived locally via ECDH math (server never sees it)
 *   4. Shared secret → AES-GCM 256-bit key via HKDF with RANDOM salt [W11]
 *   5. Every chunk encrypted with a fresh random IV prepended to ciphertext
 *   6. File SHA-256 hash computed before send; receiver verifies after assembly
 */
const Crypto = (() => {
  let _keypair     = null;    // ECDH {privateKey, publicKey}
  let _aesKey      = null;    // AES-GCM derived key
  let _pubB64      = null;    // our serialized public key
  let _fingerprint = null;    // display fingerprint (first 4 bytes of shared secret)
  let _senderSalt  = null;    // [W11] Uint8Array(32), set by sender before ECDH msg

  // ── ECDH ───────────────────────────────────────────────────────────────────

  async function generateKeypair() {
    _keypair = await crypto.subtle.generateKey(
      { name: "ECDH", namedCurve: "P-256" }, true, ["deriveKey", "deriveBits"]
    );
    const raw = await crypto.subtle.exportKey("raw", _keypair.publicKey);
    _pubB64 = _b2b64(raw);
    return _pubB64;
  }

  function getPublicKeyB64() { return _pubB64; }
  function isReady()         { return _aesKey !== null; }
  function getFingerprint()  { return _fingerprint; }

  /**
   * [W11] Called by the sender before sending the ecdh-pubkey message.
   * Stores the random salt so deriveSharedKey() can use it.
   */
  function setSenderSalt(saltBytes) {
    _senderSalt = saltBytes instanceof Uint8Array ? saltBytes : new Uint8Array(saltBytes);
  }

  /**
   * Derive the shared AES-GCM key.
   *
   * @param {string} peerB64   - Peer's base64-encoded ECDH public key.
   * @param {string|null} saltB64 - [W11] Base64-encoded 32-byte random salt
   *                               (from the ecdh-pubkey signaling message).
   *                               If null/undefined, falls back to the legacy
   *                               hardcoded salt with a console.warn.
   */
  async function deriveSharedKey(peerB64, saltB64 = null) {
    const peerKey = await crypto.subtle.importKey(
      "raw", _b642b(peerB64),
      { name: "ECDH", namedCurve: "P-256" },
      false, []
    );
    const bits = await crypto.subtle.deriveBits(
      { name: "ECDH", public: peerKey }, _keypair.privateKey, 256
    );

    // Fingerprint for user to verify out-of-band
    const arr = new Uint8Array(bits);
    _fingerprint = Array.from(arr.slice(0, 4))
      .map(b => b.toString(16).padStart(2, "0")).join(":");

    // [W11] Determine HKDF salt
    let hkdfSalt;
    if (_senderSalt) {
      // Sender path: use our own pre-generated random salt
      hkdfSalt = _senderSalt;
    } else if (saltB64) {
      // Receiver path: decode the salt the sender included in ecdh-pubkey
      hkdfSalt = new Uint8Array(_b642b(saltB64));
    } else {
      // [W11] Backward compat: salt missing — warn and use legacy hardcoded salt
      console.warn(
        "[W11] HKDF salt missing from ecdh-pubkey message — " +
        "falling back to legacy hardcoded salt. " +
        "Upgrade both peers to DropKey v3.1+ for per-session random salts."
      );
      hkdfSalt = new TextEncoder().encode("DropKey-v3");
    }

    // HKDF → AES-GCM 256
    const base = await crypto.subtle.importKey(
      "raw", bits, { name: "HKDF" }, false, ["deriveKey"]
    );
    _aesKey = await crypto.subtle.deriveKey(
      {
        name: "HKDF",
        hash: "SHA-256",
        salt: hkdfSalt,           // [W11] random per-session salt
        info: new TextEncoder().encode("aes-gcm-file-transfer"),
      },
      base,
      { name: "AES-GCM", length: 256 },
      false, ["encrypt", "decrypt"]
    );
    return _fingerprint;
  }

  // ── AES-GCM chunk encryption ────────────────────────────────────────────────

  async function encrypt(buf) {
    if (!_aesKey) throw new Error("AES key not ready");
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv, tagLength: 128 }, _aesKey, buf);
    const out = new Uint8Array(12 + ct.byteLength);
    out.set(iv, 0);
    out.set(new Uint8Array(ct), 12);
    return out.buffer;
  }

  async function decrypt(buf) {
    if (!_aesKey) throw new Error("AES key not ready");
    const a = new Uint8Array(buf);
    if (a.length < 28) throw new Error("Ciphertext too short");
    return crypto.subtle.decrypt(
      { name: "AES-GCM", iv: a.slice(0, 12), tagLength: 128 },
      _aesKey, a.slice(12)
    );
  }

  // ── SHA-256 integrity ───────────────────────────────────────────────────────

  async function sha256(fileOrBuffer) {
    let buf;
    if (fileOrBuffer instanceof ArrayBuffer || fileOrBuffer instanceof Uint8Array) {
      buf = fileOrBuffer;
    } else {
      buf = await fileOrBuffer.arrayBuffer();
    }
    const digest = await crypto.subtle.digest("SHA-256", buf);
    return Array.from(new Uint8Array(digest))
      .map(b => b.toString(16).padStart(2, "0")).join("");
  }

  // ── Utilities ───────────────────────────────────────────────────────────────

  function _b2b64(buf) {
    return btoa(String.fromCharCode(...new Uint8Array(buf)));
  }
  function _b642b(b64) {
    const s = atob(b64);
    const a = new Uint8Array(s.length);
    for (let i = 0; i < s.length; i++) a[i] = s.charCodeAt(i);
    return a.buffer;
  }

  function reset() {
    _keypair = null; _aesKey = null; _pubB64 = null;
    _fingerprint = null; _senderSalt = null;
  }

  return {
    generateKeypair, getPublicKeyB64, deriveSharedKey,
    getFingerprint, isReady, encrypt, decrypt, sha256,
    setSenderSalt,   // [W11] exposed for app.js
    reset,
  };
})();
