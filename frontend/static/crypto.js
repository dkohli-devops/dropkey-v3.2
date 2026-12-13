/**
 * crypto.js v3 — End-to-End Encryption + File Integrity (Enterprise Hardened)
 *
 * CHANGES (Enterprise Hardening):
 *   [W11] HKDF salt is no longer the hardcoded string "DropKey-v3".
 *         - Sender generates a random 32-byte salt at session start and stores it
 *           via setSenderSalt(). It is included in the ecdh-pubkey message as salt_b64.
 *         - Both peers derive the AES key using the same random salt.
 *         - [STEP11a] The legacy hardcoded salt is gone: every handshake has a random salt (see "Handshake with a short code").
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
  let _aesKey      = null;    // AES-GCM derived key  (flow 0: files sent by the device that made the key)
  let _aesKey1     = null;    // [STEP7d] AES-GCM key for flow 1 (files sent by the device that entered the key): one key per direction
  let _pubB64      = null;    // our serialized public key
  let _hs          = null;    // [STEP11a] the handshake in progress (see "Handshake with a short code")
  let _auth        = null;    // [STEP11b] HMAC key made from the link secret, or null (the key was typed, there is no link secret)
  let _authFor     = "";      // the secret _auth was made from

  // ── ECDH ───────────────────────────────────────────────────────────────────

  async function generateKeypair() {
    // [STEP11a] the private key is not exportable (it used to be created exportable, although nothing ever exported it)
    _keypair = await crypto.subtle.generateKey(
      { name: "ECDH", namedCurve: "P-256" }, false, ["deriveKey", "deriveBits"]
    );
    const raw = await crypto.subtle.exportKey("raw", _keypair.publicKey);
    _pubB64 = _b2b64(raw);
    return _pubB64;
  }

  function getPublicKeyB64() { return _pubB64; }
  function isReady()         { return _aesKey !== null; }

  // ── [STEP11a] Handshake with a short code (SAS) ─────────────────────────────
  // Four messages through the signalling server. S = the device that made the key, R = the one that entered it.
  //   1  S -> R  commit          SHA-256("DKsas1c" | pkS | salt | nS): S has fixed its key, salt and nonce but shows none of them yet
  //   2  R -> S  pkR, nR         R's key and nonce, chosen after it has seen the commit
  //   3  S -> R  pkS, salt, nS   S opens the commit; R recomputes it and refuses the handshake if it does not match
  //   4  R -> S  conf            HMAC over the transcript with a key only the two holders of the shared secret can derive
  // Both sides then hold  th = SHA-256("DKsas1t" | pkS | pkR | salt | nS | nR)  and the 6-digit code made from it; the AES keys are
  // bound to th as well. S commits before it sees nR, and R answers before it sees nS, so somebody in the middle cannot choose keys
  // that make the two codes equal: one attempt matches with a chance of about 1 in a million, and a failed attempt shows.
  const _enc = new TextEncoder();
  const PK_LEN = 65, SALT_LEN = 32, N_LEN = 16;     // raw P-256 point, HKDF salt, nonces
  const _ascii = s => _enc.encode(s);
  const _sha = async u8 => new Uint8Array(await crypto.subtle.digest("SHA-256", u8));
  function _cat(...parts) {
    let n = 0; for (const p of parts) n += p.length;
    const o = new Uint8Array(n); let i = 0; for (const p of parts) { o.set(p, i); i += p.length; }
    return o;
  }
  function _same(a, b) { if (a.length !== b.length) return false; let d = 0; for (let i = 0; i < a.length; i++) d |= a[i] ^ b[i]; return d === 0; }
  // base64 from the other side: the wrong type, a wrong length or bad characters are refused
  function _bytes(b64, len, what) {
    if (typeof b64 !== "string" || b64.length > 200) throw new Error("bad " + what);
    const u = new Uint8Array(_b642b(b64));
    if (u.length !== len) throw new Error("bad " + what);
    return u;
  }

  // [STEP11b] The link secret. A share link or QR code is  #k=KEY&s=SECRET ; what follows the # is never sent to a server. When both devices
  // know SECRET, each proves it with an HMAC over the handshake transcript (th): somebody in the middle, who cannot know SECRET, cannot
  // answer for either side, and a receiver that holds SECRET refuses a handshake that does not prove it. Without SECRET (the key was typed)
  // nothing changes: the code is compared by hand.
  async function setLinkSecret(b64url) {
    if (!b64url) { _auth = null; _authFor = ""; return; }
    if (b64url === _authFor && _auth) return;
    if (typeof b64url !== "string" || !/^[A-Za-z0-9_-]{22}$/.test(b64url)) throw new Error("bad link secret");
    const raw = new Uint8Array(_b642b(b64url.replace(/-/g, "+").replace(/_/g, "/") + "=="));
    if (raw.length !== 16) throw new Error("bad link secret");
    const base = await crypto.subtle.importKey("raw", raw, { name: "HKDF" }, false, ["deriveKey"]);
    _auth = await crypto.subtle.deriveKey(
      { name: "HKDF", hash: "SHA-256", salt: _ascii("DropKey link secret v1"), info: _ascii("auth") },
      base, { name: "HMAC", hash: "SHA-256", length: 256 }, false, ["sign", "verify"]);
    _authFor = b64url;
  }
  const _authMsg = who => _cat(_ascii("DKauth-" + who), _hs.th);
  async function _authTag(who) { return _b2b64(await crypto.subtle.sign("HMAC", _auth, _authMsg(who))); }
  async function _authOk(who, tagB64) {
    let tag; try { tag = _bytes(tagB64, 32, "link proof"); } catch { return false; }
    return crypto.subtle.verify("HMAC", _auth, tag, _authMsg(who));
  }

  // S, step 1: returns the commit (base64) that goes into message 1
  async function hsBegin() {
    const salt = crypto.getRandomValues(new Uint8Array(SALT_LEN)), nS = crypto.getRandomValues(new Uint8Array(N_LEN));
    const pkS = _bytes(_pubB64, PK_LEN, "own key");
    const commit = _b2b64(await _sha(_cat(_ascii("DKsas1c"), pkS, salt, nS)));
    _hs = { role: "S", stage: 1, salt, nS, pkS, commit };
    return commit;
  }

  // R, on message 1: returns what goes into message 2
  function hsOnCommit(commitB64) {
    const commit = _bytes(commitB64, 32, "commit");
    _hs = { role: "R", stage: 1, commit, nR: crypto.getRandomValues(new Uint8Array(N_LEN)) };
    return { pubkey: _pubB64, n: _b2b64(_hs.nR) };
  }

  // S, on message 2: derives the keys; returns { code, pkS, pkR, reveal } (reveal = the body of message 3, with S's proof of the link secret
  // when there is one), or null when message 2 is not expected. Only the first answer to a commit counts.
  async function hsOnReply(pkRB64, nRB64) {
    if (!_hs || _hs.role !== "S" || _hs.stage !== 1) return null;
    const pkR = _bytes(pkRB64, PK_LEN, "peer key"), nR = _bytes(nRB64, N_LEN, "peer nonce");
    if (_same(pkR, _hs.pkS)) throw new Error("our own key came back");
    const res = await _derive(_hs.pkS, pkR, _hs.salt, _hs.nS, nR, pkR);   // (an unusable answer throws here and changes nothing: the real one can still come)
    const reveal = { pubkey: _pubB64, salt_b64: _b2b64(_hs.salt), n: _b2b64(_hs.nS) };
    if (_auth) reveal.auth = await _authTag("S");
    _install(); _hs.stage = 2;
    return { ...res, reveal };
  }

  // R, on message 3: checks the commit and, when R holds the link secret, S's proof of it; derives the keys.
  // Returns { code, pkS, pkR, conf, auth?, linkVerified } (conf and auth = the body of message 4), or null when not expected.
  async function hsOnReveal(pkSB64, saltB64, nSB64, authB64) {
    if (!_hs || _hs.role !== "R" || _hs.stage !== 1) return null;
    const pkS = _bytes(pkSB64, PK_LEN, "peer key"), salt = _bytes(saltB64, SALT_LEN, "salt"), nS = _bytes(nSB64, N_LEN, "peer nonce");
    const pkR = _bytes(_pubB64, PK_LEN, "own key");
    if (_same(pkS, pkR)) throw new Error("our own key came back");
    const commit = await _sha(_cat(_ascii("DKsas1c"), pkS, salt, nS));
    if (!_same(commit, _hs.commit)) throw new Error("the commit does not match");   // stage stays 1: the real message 3 can still come
    const res = await _derive(pkS, pkR, salt, nS, _hs.nR, pkS);
    if (_auth && !(await _authOk("S", authB64))) throw new Error("the other device did not prove the link secret");   // keys are not installed
    _install(); _hs.stage = 2;
    const conf = _b2b64(await crypto.subtle.sign("HMAC", _hs.kc, _cat(_ascii("DKconf-R"), _hs.th)));
    const out = { ...res, conf, linkVerified: !!_auth };
    if (_auth) out.auth = await _authTag("R");
    return out;
  }

  // S, on message 4: did R derive the same keys, and did it prove the link secret?
  // -> "link" (it proved it), "manual" (no proof: the key was typed), null (wrong confirmation or wrong proof)
  async function hsConfirm(confB64, authB64) {
    if (!_hs || _hs.role !== "S" || _hs.stage !== 2 || !_hs.kc) return null;
    let tag; try { tag = _bytes(confB64, 32, "confirmation"); } catch { return null; }
    if (!(await crypto.subtle.verify("HMAC", _hs.kc, tag, _cat(_ascii("DKconf-R"), _hs.th)))) return null;
    if (authB64 === undefined || authB64 === null) return "manual";
    if (!_auth) return null;
    return (await _authOk("R", authB64)) ? "link" : null;
  }

  // computes the transcript hash, the confirmation key, the code and the AES keys; the AES keys are only installed by _install()
  async function _derive(pkS, pkR, salt, nS, nR, peerPk) {
    const peerKey = await crypto.subtle.importKey("raw", peerPk, { name: "ECDH", namedCurve: "P-256" }, false, []);
    const bits = await crypto.subtle.deriveBits({ name: "ECDH", public: peerKey }, _keypair.privateKey, 256);
    const th = await _sha(_cat(_ascii("DKsas1t"), pkS, pkR, salt, nS, nR));
    const base = await crypto.subtle.importKey("raw", bits, { name: "HKDF" }, false, ["deriveKey"]);
    const key = (label, alg, use) => crypto.subtle.deriveKey(
      { name: "HKDF", hash: "SHA-256", salt, info: _cat(_ascii(label), th) }, base, alg, false, use);
    const aes = { name: "AES-GCM", length: 256 };
    const k0 = await key("DropKey aes-gcm flow0 v2", aes, ["encrypt", "decrypt"]);
    const k1 = await key("DropKey aes-gcm flow1 v2", aes, ["encrypt", "decrypt"]);   // [STEP7d] one key per direction
    const kc = await key("DropKey key-confirm v2", { name: "HMAC", hash: "SHA-256", length: 256 }, ["sign", "verify"]);
    const d = await _sha(_cat(_ascii("DKsas1d"), th));
    const n = ((d[0] << 24 | d[1] << 16 | d[2] << 8 | d[3]) >>> 0) % 1000000;
    _hs.th = th; _hs.kc = kc; _hs.k0 = k0; _hs.k1 = k1;
    return { code: String(n).padStart(6, "0"), pkS: _b2b64(pkS), pkR: _b2b64(pkR) };
  }
  function _install() { _aesKey1 = _hs.k1; _aesKey = _hs.k0; }   // _aesKey last: isReady() is true only when both keys exist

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

  // ── [STEP7b] Chunk frames ────────────────────────────────────────────────────
  // One DataChannel message = one chunk:  [u32 fileIndex][u32 chunkIndex][iv 12][AES-GCM ciphertext + 16-byte tag]
  // The 8-byte header is the GCM "additional data": a frame that is moved to another position (or another file)
  // fails authentication, so chunks can be written at their own offset without trusting arrival order.
  const FRAME_HDR = 8, FRAME_MIN = FRAME_HDR + 12 + 16;

  // [STEP7d] flow 0 = sent by the device that generated the key (as always), flow 1 = sent by the device that joined with it
  async function sealChunk(fileIndex, chunkIndex, plain, flow = 0) {
    const key = flow ? _aesKey1 : _aesKey;
    if (!key) throw new Error("AES key not ready");
    const out = new Uint8Array(FRAME_HDR + 12 + plain.byteLength + 16);
    const dv  = new DataView(out.buffer);
    dv.setUint32(0, fileIndex >>> 0);
    dv.setUint32(4, chunkIndex >>> 0);
    const iv = crypto.getRandomValues(new Uint8Array(12));
    out.set(iv, FRAME_HDR);
    const ct = await crypto.subtle.encrypt(
      { name: "AES-GCM", iv, tagLength: 128, additionalData: out.slice(0, FRAME_HDR) }, key, plain);
    out.set(new Uint8Array(ct), FRAME_HDR + 12);
    return out.buffer;
  }

  // Throws if the frame was altered, truncated or does not belong at the position its header claims.
  async function openChunk(frame, flow = 0) {
    const key = flow ? _aesKey1 : _aesKey;
    if (!key) throw new Error("AES key not ready");
    const u8 = new Uint8Array(frame);
    if (u8.length < FRAME_MIN) throw new Error("Frame too short");
    return crypto.subtle.decrypt(
      { name: "AES-GCM", iv: u8.slice(FRAME_HDR, FRAME_HDR + 12), tagLength: 128, additionalData: u8.slice(0, FRAME_HDR) },
      key, u8.subarray(FRAME_HDR + 12));
  }

  async function digest32(buf) { return new Uint8Array(await crypto.subtle.digest("SHA-256", buf)); }

  // File digest without reading the whole file into memory: SHA-256 over the list of per-chunk SHA-256 hashes
  // ("DKv2" | chunk size | transfer size | h0 | h1 | ...). Both sides compute it from the chunks they handled.
  async function treeDigest(chunkSize, size, hashes) {
    const head = new Uint8Array(16);
    head.set([0x44, 0x4B, 0x76, 0x32], 0);
    const dv = new DataView(head.buffer);
    dv.setUint32(4, chunkSize >>> 0);
    dv.setUint32(8, Math.floor(size / 4294967296));
    dv.setUint32(12, size >>> 0);
    const all = new Uint8Array(16 + hashes.length);
    all.set(head, 0); all.set(hashes, 16);
    return Array.from(await digest32(all)).map(b => b.toString(16).padStart(2, "0")).join("");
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
    _keypair = null; _aesKey = null; _aesKey1 = null; _pubB64 = null; _hs = null; _auth = null; _authFor = "";   // [STEP11a] [STEP11b]
  }

  return {
    generateKeypair, getPublicKeyB64, isReady, encrypt, decrypt, sha256,
    hsBegin, hsOnCommit, hsOnReply, hsOnReveal, hsConfirm, setLinkSecret,   // [STEP11a] [STEP11b]
    sealChunk, openChunk, digest32, treeDigest,   // [STEP7b]
    reset,
  };
})();
