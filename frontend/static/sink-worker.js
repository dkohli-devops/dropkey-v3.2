// sink-worker.js (Step 7b, 7b-2) — writes received chunks into a file in the browser's private storage (OPFS).
// One worker per received file. createSyncAccessHandle is only available inside a worker; writes are synchronous
// and positional, so chunks can arrive in any order and the page's memory never holds the file.
"use strict";
let ah = null, root = null, entry = null;

self.onmessage = async ({ data: m }) => {
  const ok   = extra => self.postMessage(Object.assign({ id: m.id, ok: true }, extra || {}));
  const fail = e => self.postMessage({ id: m.id, ok: false, name: e && e.name, message: String((e && e.message) || e), limit: e && e.limit });
  try {
    switch (m.op) {
      case "open": {
        root  = await navigator.storage.getDirectory();
        entry = m.entry;
        const fh = await root.getFileHandle(entry, { create: !m.keep });   // [STEP9a] keep: the file an earlier page of this tab left; it must exist
        ah = await fh.createSyncAccessHandle();
        if (m.keep) {   // [STEP9a] taken over as it is: what the earlier page wrote is what resuming is about
          let sz = -1; try { sz = ah.getSize(); } catch (e) { }
          if (sz !== m.size) { try { ah.close(); } catch (e) { } ah = null; const e = new Error("the stored part has a different size"); e.name = "StaleError"; throw e; }
          return ok();
        }
        ah.truncate(0);
        if (m.size > 0) {
          // [7b-2] Reserve room for the WHOLE file now. Chrome (and a private/Incognito window above all) refuses a write only when
          // the quota is used up — at 30-40 % of a big file, minutes in. The reservation is refused up front instead: either truncate()
          // throws, or (Chrome) it silently leaves the file at its old size, so the size is checked afterwards.
          let got = 0;
          try { ah.truncate(m.size); } catch (e) { }
          try { got = ah.getSize(); } catch (e) { }
          if (got !== m.size) {
            let lo = 0, hi = m.size;                       // how much WOULD this browser hold? (for the message)
            for (let i = 0; i < 16 && hi - lo > (4 << 20); i++) {
              const mid = Math.floor((lo + hi) / 2); let good = false;
              try { ah.truncate(mid); good = ah.getSize() === mid; } catch (e) { }
              if (good) lo = mid; else hi = mid;
            }
            try { ah.close(); } catch (e) { }
            ah = null;
            try { await root.removeEntry(entry); } catch (e) { }
            const e = new Error("no room to reserve " + m.size + " bytes (about " + lo + " available)");
            e.name = "QuotaExceededError"; e.limit = lo;
            throw e;
          }
        }
        return ok();
      }
      case "write": {
        const u8 = new Uint8Array(m.buf);
        const n  = ah.write(u8, { at: m.pos });
        if (n !== u8.byteLength) { const e = new Error("short write (" + n + " of " + u8.byteLength + " bytes)"); e.name = "QuotaExceededError"; throw e; }
        return ok();
      }
      case "read": {   // [STEP9a] bytes back out of the file: what an earlier page stored is checked before it is trusted
        const out = new Uint8Array(m.len);
        const n   = ah.read(out, { at: m.pos });
        if (n !== m.len) { const e = new Error("short read (" + n + " of " + m.len + " bytes)"); e.name = "ReadError"; throw e; }
        return ok({ buf: out.buffer });
      }
      case "flush": {   // [STEP9a]
        ah.flush();
        return ok();
      }
      case "close": {
        ah.flush(); ah.close(); ah = null;
        return ok();
      }
      case "abort": {
        try { if (ah) ah.close(); } catch { }
        ah = null;
        try { if (root && entry) await root.removeEntry(entry); } catch { }
        return ok();
      }
    }
    fail(new Error("unknown op " + m.op));
  } catch (e) { fail(e); }
};
