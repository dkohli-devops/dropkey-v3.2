/**
 * sink.js — where the receiver puts incoming bytes (Step 7b; 7b-2: the room for the whole file is reserved when it starts)
 *
 *   memory : chunks stay in RAM and become a Blob at the end. Used for small files (and as the last resort).
 *   opfs   : each chunk is written at its own offset into a file in the browser's private storage (OPFS) by a worker
 *            (createSyncAccessHandle), so RAM use stays flat whatever the file size. At the end the file is handed
 *            over as a disk-backed File: the page never holds the whole file in memory.
 *
 * Sink.create({fileIndex, name, size, mime, total}) -> sink { kind, write(ci, pos, u8), finish(), abort(), discard() }
 * Errors carry .code: "NO_SPACE" | "TOO_BIG" (the receiver reports them to the sender as a clear reason).
 */
const Sink = (() => {
  const MIB       = 1048576;
  const MEM_LIMIT = 64 * MIB;    // up to here a file is kept in RAM
  const MEM_HARD  = 512 * MIB;   // no private storage available: the most we are willing to hold in RAM
  const PREFIX    = "dk-";
  const STALE_MS  = 6 * 3600 * 1000;
  const BASE = (() => {
    try { const s = document.currentScript && document.currentScript.src; return s ? new URL(".", s).href : "static/"; }
    catch { return "static/"; }
  })();

  const _live = new Set();       // OPFS entries created by this page and not yet discarded
  let _probe = null;

  function _err(code, message) { const e = new Error(message); e.code = code; return e; }
  function _fmt(b) {
    return b < MIB ? (b / 1024).toFixed(0) + " KB" : b < 1024 * MIB ? (b / MIB).toFixed(0) + " MB" : (b / (1024 * MIB)).toFixed(1) + " GB";
  }

  function opfsAvailable() {
    if (_probe) return _probe;
    _probe = (async () => {
      try {
        if (typeof Worker === "undefined" || !navigator.storage || !navigator.storage.getDirectory) return false;
        await navigator.storage.getDirectory();
        return true;
      } catch { return false; }
    })();
    return _probe;
  }

  async function _spaceCheck(size) {
    try {
      const e = await navigator.storage.estimate();
      if (e && e.quota > 0) {
        const free = e.quota - (e.usage || 0);
        return { ok: free > size * 1.02 + 16 * MIB, free };
      }
    } catch { }
    return { ok: true, free: null };
  }

  function _memSink(mime, total) {
    let parts = new Array(total);
    return {
      kind: "memory",
      write: async (ci, pos, u8) => { parts[ci] = u8; },
      finish: async () => { const b = new Blob(parts, { type: mime || "" }); parts = null; return b; },
      abort: async () => { parts = null; },
      discard: async () => { },
    };
  }

  function _opfsSink(entry, mime, size, keep) {   // [STEP9a] keep: take over a file an earlier page left (see reopen)
    return new Promise((resolve, reject) => {
      let w;
      try { w = new Worker(BASE + "sink-worker.js?v=3"); } catch (e) { reject(e); return; }
      let n = 0, dead = null;
      const pending = new Map();
      const fail = e => { dead = dead || e; for (const p of pending.values()) p.rej(e); pending.clear(); };
      w.onmessage = ({ data }) => {
        const p = pending.get(data.id); if (!p) return;
        pending.delete(data.id);
        if (data.ok) p.res(data);
        else { const e = new Error(data.message || "storage error"); e.name = data.name || "Error"; if (data.limit != null) e.limit = data.limit; p.rej(e); }
      };
      w.onerror = ev => fail(new Error((ev && ev.message) || "storage worker failed"));
      const call = (op, extra, transfer) => new Promise((res, rej) => {
        if (dead) { rej(dead); return; }
        const id = ++n; pending.set(id, { res, rej });
        try { w.postMessage(Object.assign({ id, op }, extra || {}), transfer || []); } catch (e) { pending.delete(id); rej(e); }
      });
      const kill = () => { try { w.terminate(); } catch { } };

      const sink = {
        kind: "opfs", entry,
        write: (ci, pos, u8) => {
          const buf = (u8.byteOffset === 0 && u8.byteLength === u8.buffer.byteLength) ? u8.buffer : u8.slice().buffer;
          return call("write", { pos, buf }, [buf]);
        },
        finish: async () => {
          await call("close");
          kill();
          const root = await navigator.storage.getDirectory();
          const file = await (await root.getFileHandle(entry)).getFile();
          return mime ? file.slice(0, file.size, mime) : file;       // still disk-backed
        },
        abort: async () => { try { await call("abort"); } catch { } kill(); _live.delete(entry); },
        discard: async () => { await _remove(entry); },
        read:  async (pos, len) => (await call("read", { pos, len })).buf,   // [STEP9a]
        flush: () => call("flush"),                                          // [STEP9a]
        park:  async () => { await call("close"); kill(); },                 // [STEP9a] let go of the file but keep it in storage
      };
      const t = setTimeout(() => { fail(new Error("storage worker did not start")); kill(); reject(dead); }, 10000);
      call("open", { entry, size, keep: !!keep }).then(() => { clearTimeout(t); _live.add(entry); resolve(sink); },
                                   e => { clearTimeout(t); kill(); reject(e); });
    });
  }

  async function _remove(entry) {
    _live.delete(entry);
    try { const root = await navigator.storage.getDirectory(); await root.removeEntry(entry); } catch { }
  }

  async function create({ fileIndex, name, size, mime, total }) {
    if (size > MEM_LIMIT) {
      if (await opfsAvailable()) {
        const sp = await _spaceCheck(size);
        if (!sp.ok) throw _err("NO_SPACE", `Not enough free storage on this device for ${_fmt(size)}` +
          (sp.free != null ? ` (about ${_fmt(Math.max(0, sp.free))} available to the browser).` : "."));
        try {
          const entry = `${PREFIX}${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 8)}-${fileIndex}`;
          return await _opfsSink(entry, mime, size);
        } catch (e) {
          if (e && e.limit != null && size > MEM_HARD)          // [7b-2] the browser would not reserve room for the whole file
            throw _err("NO_SPACE", `This browser window has room for only about ${_fmt(e.limit)} of private storage, but this file is ${_fmt(size)}. ` +
              "Private / Incognito windows allow far less than a normal window — open DropKey in a normal (non-private) tab and try again, " +
              "or free up space on this device.");
          if (size > MEM_HARD) throw _err("TOO_BIG", "This browser could not open private file storage, so it cannot receive a file this large. " +
            "Try Chrome, Edge or Firefox (not a private window).");
          console.warn("[Sink] private storage failed, using memory:", e && e.message);
        }
      } else if (size > MEM_HARD) {
        throw _err("TOO_BIG", `This browser has no private file storage here, so it cannot receive a file of ${_fmt(size)}. ` +
          "Try Chrome, Edge or Firefox (not a private window).");
      }
    }
    return _memSink(mime, total);
  }

  // [STEP9a] Take over the file an earlier page of this tab was writing (the page was reloaded part-way through a big file).
  // null if it is gone, has another size, or cannot be opened.
  const _ENTRY_RE = /^dk-[0-9a-z]{1,12}-[0-9a-z]{1,12}-\d{1,7}$/;
  async function reopen({ entry, size, mime }) {
    if (typeof entry !== "string" || !_ENTRY_RE.test(entry) || !Number.isInteger(size) || size < 1) return null;
    if (!(await opfsAvailable())) return null;
    for (let i = 0; i < 30; i++) {            // the old page's worker may still hold the file for a moment
      try { return await _opfsSink(entry, mime, size, true); }
      catch (e) {
        const n = (e && e.name) || "";
        if (n !== "NoModificationAllowedError" && n !== "InvalidStateError") return null;   // not there / other size / no storage
        await new Promise(r => setTimeout(r, 100));
      }
    }
    return null;
  }
  async function remove(entry) { if (typeof entry === "string" && _ENTRY_RE.test(entry)) await _remove(entry); }   // [STEP9a]

  // Forget everything this page stored (used when a new transfer starts / the session is reset).
  async function discardAll() { for (const e of Array.from(_live)) await _remove(e); }

  // [STEP8a] names of the files this page holds in private storage (the app notes them for its tab: see removeOrphans)
  function liveNames() { return Array.from(_live); }
  // [STEP8a] After a reload, what the PREVIOUS page of this tab left behind can never be used again, but it still counts against
  // the quota. The app hands over the names it noted for this tab. Only names that look exactly like ours; never one in use here.
  async function removeOrphans(names) {
    try {
      const root = await navigator.storage.getDirectory();
      for (const n of Array.isArray(names) ? names.slice(0, 200) : []) {
        if (typeof n !== "string" || !/^dk-[0-9a-z]{1,12}-[0-9a-z]{1,12}-\d{1,7}$/.test(n) || _live.has(n)) continue;
        try { await root.removeEntry(n); } catch { }
      }
    } catch { }
  }

  // Remove files an earlier page left behind (closed tab mid-transfer). Anything younger than STALE_MS is kept,
  // so a transfer running in another tab is never touched (and a file in use cannot be removed anyway).
  async function sweep() {
    try {
      if (!(await opfsAvailable())) return;
      const root = await navigator.storage.getDirectory();
      const old = [];
      for await (const [name] of root.entries()) {
        if (!name.startsWith(PREFIX)) continue;
        const ts = parseInt(name.slice(PREFIX.length).split("-")[0], 36);
        if (!ts || Date.now() - ts > STALE_MS) if (!_live.has(name)) old.push(name);
      }
      for (const n of old) { try { await root.removeEntry(n); } catch { } }
    } catch { }
  }

  return { create, discardAll, sweep, opfsAvailable, MEM_LIMIT, MEM_HARD, liveNames, removeOrphans, reopen, remove };   // [STEP8a] [STEP9a]
})();
