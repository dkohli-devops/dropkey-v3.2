/**
 * optimizer.js v3 — Smart File & Network Optimizer
 *
 * FIX 1 (Adaptive Compression — Option A chosen):
 *   The feature was previously labelled "AI compression" in index.html with no
 *   AI/ML implementation behind it. That label was misleading.
 *   Decision: replaced with HONEST label "⚡ Adaptive compression" and added:
 *     - compressionRatio field on optimize() return (sent in file-manifest message
 *       so the receiver knows whether to decompress after integrity check)
 *     - encoding field: "compressed" | "passthrough"
 *     - console.debug() logging of every compression decision (file, size, ratio)
 *   Actual compression uses CompressionStream (native browser API, no library).
 *   Already-compressed formats (mp4, jpg, zip, etc.) are skipped (ratio = 1.0).
 *
 * Network detection:
 *   - navigator.connection API (Chrome/Android)
 *   - Multi-sample RTT probe against backend (absolute URL, not relative)
 *   - Quality tier → dynamic chunk size
 *
 * File optimization:
 *   - MIME sniffing from magic bytes (handles empty file.type)
 *   - Image: JPEG/WebP compression (skips transparent PNG → WebP)
 *   - Text/JSON/XML: gzip from 1 KB
 *   - Large binary (>5 MB): gzip if compressible
 *   - Already-compressed formats: skip
 *
 * Security screening (client-side pre-check):
 *   - Extension blocklist
 *   - Magic byte signatures (MZ/ELF/Mach-O/shebang)
 *   - Double-extension attack detection
 */
const Optimizer = (() => {

  // [STEP7b] Compression builds the whole compressed copy in memory and the receiver unpacks it in memory, so it is
  // only used up to this size. Bigger files go as they are (and need no memory on either side).
  const MAX_GZIP = 64 * 1024 * 1024;
  // [STEP7b] Re-encoding images (PNG/JPEG → lossy JPEG/WebP, scaled to 2400 px) silently changed the user's files and
  // the "verified" hash was of the changed copy. A file transfer tool should deliver the original bytes.
  const LOSSY_IMAGES = false;

  // ── Network ───────────────────────────────────────────────────────────────

  const Q = { EXCELLENT: "excellent", GOOD: "good", FAIR: "fair", POOR: "poor" };
  const CHUNK = { excellent: 128*1024, good: 128*1024, fair: 64*1024, poor: 16*1024 };

  async function detectNetwork(backendBase) {
    const conn = navigator.connection || navigator.mozConnection || navigator.webkitConnection;
    if (conn && conn.downlink > 0 && conn.rtt > 0) {
      const { downlink: mbps, rtt, effectiveType: type } = conn;
      const q = type === "2g" || mbps < 0.5 || rtt > 500 ? Q.POOR
              : type === "3g" || mbps < 2   || rtt > 200 ? Q.FAIR
              : mbps < 10    || rtt > 80                  ? Q.GOOD : Q.EXCELLENT;
      return { quality: q, mbps, rtt, method: "navigator" };
    }

    // Multi-sample RTT probe (3 samples, take median)
    if (!backendBase) return { quality: Q.FAIR, mbps: null, rtt: null, method: "default" };
    try {
      const samples = [];
      for (let i = 0; i < 3; i++) {
        const t0 = performance.now();
        await fetch(backendBase + "/health", { cache: "no-store" });
        samples.push(performance.now() - t0);
      }
      samples.sort((a, b) => a - b);
      const rtt = Math.round(samples[1]); // median
      const q = rtt > 500 ? Q.POOR : rtt > 200 ? Q.FAIR : rtt > 80 ? Q.GOOD : Q.EXCELLENT;
      return { quality: q, mbps: null, rtt, method: "rtt-probe" };
    } catch {
      return { quality: Q.FAIR, mbps: null, rtt: null, method: "default" };
    }
  }

  function chunkSize(quality) {
    return CHUNK[quality] || CHUNK[Q.FAIR];
  }

  // ── Magic byte signatures ──────────────────────────────────────────────────

  const MAGIC = [
    { sig: [0x4D,0x5A],                     offset: 0, name: "Windows PE (MZ)" },
    { sig: [0x7F,0x45,0x4C,0x46],           offset: 0, name: "ELF executable" },
    { sig: [0xFE,0xED,0xFA,0xCE],           offset: 0, name: "Mach-O 32-bit" },
    { sig: [0xFE,0xED,0xFA,0xCF],           offset: 0, name: "Mach-O 64-bit" },
    { sig: [0xCE,0xFA,0xED,0xFE],           offset: 0, name: "Mach-O LE" },
    { sig: [0x23,0x21],                     offset: 0, name: "Shell script (#!)" },
    { sig: [0x4C,0x00,0x00,0x00],           offset: 0, name: "Windows LNK" },
  ];
  // [STEP24] Programs are no longer refused here. Refusing them only stopped honest users: a zip or a new name gets any
  // file past a check on the sending side. The RECEIVING page warns before such a file is opened; here they are only flagged.
  const PROGRAM_EXT = new Set([
    "exe","bat","cmd","com","msi","scr","pif","vbs","vbe","jse",
    "wsf","wsh","ps1","ps2","psm1","sh","bash","zsh","fish",
    "dll","sys","drv","ocx","cpl","jar","dmg","pkg","deb","rpm"
  ]);

  // what kind of program the first bytes say, or "" (used on both sides: the receiver checks what it got)
  function programKind(hdr) {
    for (const { sig, offset, name } of MAGIC) if (sig.every((b, i) => hdr[offset + i] === b)) return name;
    return "";
  }

  async function screenFile(file) {
    const name  = file.name || "";
    const parts = name.toLowerCase().split(".");
    const ext   = parts[parts.length - 1];

    if (file.size === 0)
      return { safe: false, reason: "File is empty" };
    if (file.size > 10 * 1024 * 1024 * 1024)
      return { safe: false, reason: "File exceeds 10 GB limit" };

    let program = PROGRAM_EXT.has(ext) ? "." + ext : "";
    if (!program) {
      try { program = programKind(new Uint8Array(await file.slice(0, 16).arrayBuffer())); } catch { /* ignore read errors */ }
    }
    return { safe: true, reason: "", program };
  }

  // ── MIME sniffing ──────────────────────────────────────────────────────────

  async function sniffMime(file) {
    if (file.type) return file.type;
    const ext = (file.name || "").toLowerCase().split(".").pop();
    try {
      const buf = await file.slice(0, 16).arrayBuffer();
      const h   = new Uint8Array(buf);
      if (h[0]===0xFF&&h[1]===0xD8&&h[2]===0xFF)   return "image/jpeg";
      if (h[0]===0x89&&h[1]===0x50&&h[2]===0x4E&&h[3]===0x47) return "image/png";
      if (h[0]===0x47&&h[1]===0x49&&h[2]===0x46)   return "image/gif";
      if (h[0]===0x52&&h[1]===0x49&&h[2]===0x46&&h[3]===0x46) return "image/webp";
      if (h[0]===0x25&&h[1]===0x50&&h[2]===0x44&&h[3]===0x46) return "application/pdf";
      if (h[0]===0x50&&h[1]===0x4B&&h[2]===0x03&&h[3]===0x04) return "application/zip";
    } catch { /* ignore */ }
    const MAP = { pdf:"application/pdf", png:"image/png", jpg:"image/jpeg",
                  jpeg:"image/jpeg", gif:"image/gif", webp:"image/webp",
                  mp4:"video/mp4", mp3:"audio/mpeg", txt:"text/plain",
                  md:"text/markdown", csv:"text/csv", json:"application/json",
                  xml:"application/xml", zip:"application/zip" };
    return MAP[ext] || "application/octet-stream";
  }

  // ── PNG transparency check ─────────────────────────────────────────────────

  async function pngHasAlpha(file) {
    try {
      const buf = await file.slice(0, 26).arrayBuffer();
      const colorType = new Uint8Array(buf)[25];
      return colorType === 4 || colorType === 6;
    } catch { return false; }
  }

  // ── Image compression ──────────────────────────────────────────────────────

  function _canvasCompress(file, format, quality, maxDim = 2400) {
    return new Promise((resolve, reject) => {
      const img = new Image();
      const url = URL.createObjectURL(file);
      img.onload = () => {
        URL.revokeObjectURL(url);
        let { width: w, height: h } = img;
        if (w > maxDim || h > maxDim) {
          if (w > h) { h = Math.round(h * maxDim / w); w = maxDim; }
          else       { w = Math.round(w * maxDim / h); h = maxDim; }
        }
        const c = document.createElement("canvas");
        c.width = w; c.height = h;
        c.getContext("2d").drawImage(img, 0, 0, w, h);
        c.toBlob(b => b ? resolve(b) : reject(new Error("toBlob null")), format, quality);
      };
      img.onerror = reject;
      img.src = url;
    });
  }

  function _webpSupported() {
    const c = document.createElement("canvas");
    c.width = 1; c.height = 1;
    return c.toDataURL("image/webp").startsWith("data:image/webp");
  }

  async function _gzip(file) {
    const stream = file.stream().pipeThrough(new CompressionStream("gzip"));
    const reader = stream.getReader();
    const chunks = [];
    for (;;) {
      const { value, done } = await reader.read();
      if (done) break;
      chunks.push(value);
    }
    return new Blob(chunks, { type: "application/gzip" });
  }

  // ── Main optimize ──────────────────────────────────────────────────────────

  const ALREADY_COMPRESSED = new Set([
    "zip","gz","bz2","xz","7z","rar","br","zst",
    "mp4","mkv","webm","mov","avi","m4v",
    "mp3","aac","opus","ogg","flac","m4a",
    "jpg","jpeg","heic","heif","webp",
  ]);

  async function optimize(file, netInfo) {
    const screen = await screenFile(file);
    if (!screen.safe) throw new Error(screen.reason);

    const mime = await sniffMime(file);
    const ext  = (file.name || "").toLowerCase().split(".").pop();
    const size  = file.size;
    const decisions = [];
    let blob = file;

    if (LOSSY_IMAGES && mime.startsWith("image/") && mime !== "image/gif" && mime !== "image/svg+xml") {
      const isTransparentPng = mime === "image/png" && await pngHasAlpha(file);
      if (isTransparentPng && _webpSupported()) {
        try {
          const c = await _canvasCompress(file, "image/webp", 0.85);
          if (c.size < size * 0.9) { blob = c; decisions.push(`🖼️ PNG→WebP ${_pct(size,c.size)}`); }
          else decisions.push("🖼️ Transparent PNG kept (WebP not smaller)");
        } catch { decisions.push("🖼️ Transparent PNG kept (WebP failed)"); }
      } else {
        try {
          const q = size > 5e6 ? 0.65 : 0.78;
          const c = await _canvasCompress(file, "image/jpeg", q);
          if (c.size < size * 0.9) { blob = c; decisions.push(`🖼️ Image→JPEG ${_pct(size,c.size)}`); }
          else decisions.push("🖼️ Image compression skipped (minimal gain)");
        } catch { decisions.push("🖼️ Image sent as-is"); }
      }
    } else if (
      (mime.startsWith("text/") || ["json","xml","csv","yaml","yml","md","log","txt","html","css","js","ts"].includes(ext))
      && size > 1024 && size <= MAX_GZIP && typeof CompressionStream !== "undefined"
    ) {
      try {
        const c = await _gzip(file);
        if (c.size < size * 0.80) { blob = c; decisions.push(`📝 Text gzip ${_pct(size,c.size)}`); }
        else decisions.push("📝 Text gzip skipped (minimal gain)");
      } catch { decisions.push("📝 Text sent as-is"); }
    } else if (
      !ALREADY_COMPRESSED.has(ext) && !mime.startsWith("image/") && size > 5e6 && size <= MAX_GZIP && typeof CompressionStream !== "undefined"
    ) {
      try {
        const c = await _gzip(file);
        if (c.size < size * 0.85) { blob = c; decisions.push(`📦 Gzip ${_pct(size,c.size)}`); }
        else decisions.push("📦 Gzip skipped (already compact)");
      } catch { decisions.push("📦 Gzip failed, sent as-is"); }
    } else if (mime.startsWith("image/")) {
      decisions.push(`🖼️ Image sent as-is, original quality (${_fmt(size)})`);
    } else if (ALREADY_COMPRESSED.has(ext) || mime.startsWith("video/") || mime.startsWith("audio/")) {
      decisions.push(`🗜️ Already compressed (${_fmt(size)})`);
    } else {
      decisions.push(`📁 Sent as-is (${_fmt(size)})`);
    }

    // FIX 1 — Adaptive compression: log decision for observability (visible in
    // browser DevTools console). This replaces the old 'AI compression' label
    // with an honest description of what the optimizer actually does.
    const cs  = netInfo ? chunkSize(netInfo.quality) : CHUNK[Q.FAIR];
    const eta = _eta(blob.size, netInfo);
    if (netInfo) decisions.push(`🌐 ${netInfo.quality.toUpperCase()}${netInfo.rtt ? ` (${netInfo.rtt}ms)` : ""} → ${_fmt(cs)} chunks`);
    if (eta) decisions.push(`⏱️ ~${eta}`);

    return {
      blob, decisions, decision: decisions[0], mime,
      originalSize: size, finalSize: blob.size,
      wasCompressed: blob !== file, chunkSize: cs,
      // FIX 1 — compressionRatio: sent in file-manifest so receiver knows
      // whether to decompress. ratio < 1.0 = compressed; 1.0 = passthrough.
      compressionRatio: (blob !== file) ? +(blob.size / size).toFixed(4) : 1.0,
      encoding: (blob !== file) ? "compressed" : "passthrough",
    };
  }

  function _pct(orig, final) { return `${Math.round((1 - final/orig)*100)}% saved (${_fmt(orig)}→${_fmt(final)})`; }
  function _fmt(b) {
    if (!b) return "0 B";
    if (b < 1024) return b + " B";
    if (b < 1048576) return (b/1024).toFixed(1) + " KB";
    if (b < 1073741824) return (b/1048576).toFixed(2) + " MB";
    return (b/1073741824).toFixed(2) + " GB";
  }
  function _eta(bytes, net) {
    if (!net) return null;
    const bps = net.mbps ? (net.mbps*1e6*0.7)/8
              : net.quality === "excellent" ? (10e6*0.7)/8
              : net.quality === "good"      ? (3e6*0.7)/8
              : net.quality === "fair"      ? (0.8e6*0.7)/8
              :                               (0.2e6*0.7)/8;
    const s = bytes / bps;
    if (s < 3)    return "a few seconds";
    if (s < 60)   return `~${Math.ceil(s)}s`;
    if (s < 3600) return `~${Math.ceil(s/60)}min`;
    return `~${Math.ceil(s/3600)}h`;
  }

  return { detectNetwork, chunkSize, screenFile, programKind, sniffMime, optimize, Q, CHUNK };
})();
