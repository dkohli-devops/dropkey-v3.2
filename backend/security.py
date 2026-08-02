"""
security.py — DropKey v3 Security Layer (Enterprise Hardened)

CHANGES (Enterprise Hardening):
  [C8] screen_file() sanitizes file names against path traversal:
       - Rejects names containing null bytes (\x00) immediately.
       - Extracts only os.path.basename(name).
       - Logs WARNING + audit event if basename differs from raw name.
  [E5] SecurityLogger.file_blocked() and message_blocked() now also write
       to the audit log via audit_log.log().
"""
import json
import logging
import os
import re
from typing import Any, Dict, List, Tuple

from config import Settings
from logger import audit_log

log = logging.getLogger("dropkey.security")

_KEY_RE = re.compile(r'^[A-HJ-NP-Z2-9]+$')

ALLOWED_MSG_TYPES = frozenset({
    "offer", "answer", "ice-candidate",
    "ecdh-pubkey",
    "file-manifest",
    "transfer-ack",
    "transfer-pause",
    "transfer-resume",
    "chunk-retry",
    "integrity-ok",
    "integrity-fail",
    "ready", "bye", "error",
    "ping", "pong",    # keepalive — prevents ALB 60s idle timeout
})

_EXEC_MIME_PREFIXES = (
    "application/x-msdownload",
    "application/x-msdos-program",
    "application/x-executable",
    "application/x-elf",
    "application/x-mach-binary",
    "application/x-sh",
    "application/x-shellscript",
    "application/x-bat",
    "application/java-archive",
    "application/vnd.microsoft.portable-executable",
)


class SecurityLayer:
    def __init__(self, settings: Settings):
        self._s = settings

    # ── Key validation ─────────────────────────────────────────────────────────

    def validate_key(self, key: str) -> bool:
        return len(key) == self._s.KEY_LENGTH and bool(_KEY_RE.match(key))

    # ── Message validation ─────────────────────────────────────────────────────

    def validate_message(self, msg: dict) -> Tuple[bool, str]:
        if not isinstance(msg, dict):
            return False, "Message must be a JSON object"
        t = msg.get("type", "")
        if t not in ALLOWED_MSG_TYPES:
            return False, f"Blocked message type: '{t}'"
        if len(json.dumps(msg)) > 65536:
            return False, "Message too large (max 64 KB)"
        return True, ""

    # ── File screening ─────────────────────────────────────────────────────────

    def screen_file(self, meta: dict, key: str = "") -> Tuple[bool, str]:
        """
        [C8] Screen a file metadata dict. Returns (safe, reason).

        Path traversal defenses:
          1. Reject names containing null bytes immediately.
          2. Extract os.path.basename() — strips any leading ../../../ etc.
          3. If basename != raw name, log WARNING and audit event.
        """
        raw_name = str(meta.get("name", "")).strip()

        # [C8] Reject null bytes immediately
        if "\x00" in raw_name:
            log.warning(
                "[C8] File name contains null byte — rejected",
                extra={"raw_name": repr(raw_name[:100]), "event": "file_name_null_byte"},
            )
            audit_log.log(
                event_type="file_name_null_byte",
                ip="",
                key_prefix=key,
                reason=f"Null byte in filename: {repr(raw_name[:100])}",
            )
            return False, "File name contains null byte"

        if not raw_name:
            return False, "File has no name"

        # [C8] Sanitize: extract basename to defeat path traversal
        safe_name = os.path.basename(raw_name)
        if safe_name != raw_name:
            log.warning(
                "[C8] Path traversal attempt detected in filename",
                extra={
                    "raw_name":  raw_name[:200],
                    "safe_name": safe_name,
                    "event":     "path_traversal_attempt",
                },
            )
            audit_log.log(
                event_type="path_traversal_attempt",
                ip="",
                key_prefix=key,
                reason=f"raw_name={raw_name[:200]!r} -> basename={safe_name!r}",
            )
            # Use the sanitized name going forward
        name = safe_name

        if not name:
            return False, "File name resolves to empty after sanitization"

        lower = name.lower()
        parts = lower.split(".")

        # Extension blocklist
        for blocked in self._s.BLOCKED_EXTENSIONS:
            if lower.endswith(blocked):
                log.warning(f"🚫 blocked ext {blocked} in '{name}'")
                return False, f"File type '{blocked}' is not permitted"

        # Double-extension attack (invoice.pdf.exe)
        if len(parts) >= 3 and ("." + parts[-2]) in self._s.BLOCKED_EXTENSIONS:
            log.warning(f"🚫 double-ext attack: '{name}'")
            return False, "Suspicious double extension"

        # MIME cross-validation
        mime = str(meta.get("mimeType", "")).lower().strip()
        if mime:
            ok, reason = self._check_mime(mime, parts[-1] if parts else "")
            if not ok:
                log.warning(f"🚫 MIME blocked: {mime} for '{name}'")
                return False, reason

        # Size limits
        size = meta.get("size", 0)
        if size <= 0:
            return False, "Invalid file size"
        if size > self._s.MAX_FILE_SIZE_BYTES:
            return False, f"File too large (max {self._s.MAX_FILE_SIZE_BYTES // (1024**3)} GB)"

        return True, ""

    def screen_manifest(self, files: list, key: str = "") -> Tuple[bool, str]:
        """Screen a multi-file manifest."""
        if not isinstance(files, list) or not files:
            return False, "Empty or invalid file manifest"
        if len(files) > self._s.MAX_FILES_PER_SESSION:
            return False, f"Too many files (max {self._s.MAX_FILES_PER_SESSION})"
        for i, f in enumerate(files):
            ok, reason = self.screen_file(f, key=key)
            if not ok:
                return False, f"File {i+1} ({f.get('name','?')}): {reason}"
        return True, ""

    def _check_mime(self, mime: str, ext: str) -> Tuple[bool, str]:
        for prefix in _EXEC_MIME_PREFIXES:
            if mime.startswith(prefix):
                return False, f"Executable MIME type '{mime}' not permitted"
        if ext in {"exe","dll","bat","sh","ps1","cmd","msi","scr"} and \
           (mime.startswith("image/") or mime.startswith("video/") or mime.startswith("audio/")):
            return False, f"Executable extension '{ext}' with media MIME type is suspicious"
        return True, ""

    # ── ICE servers ───────────────────────────────────────────────────────────

    def get_ice_servers(self) -> List[Dict[str, Any]]:
        servers = [{"urls": u} for u in self._s.STUN_URLS]
        if self._s.TURN_URLS:
            entry: Dict[str, Any] = {"urls": self._s.TURN_URLS}
            if self._s.TURN_USERNAME:
                entry["username"]       = self._s.TURN_USERNAME
                entry["credential"]     = self._s.TURN_CREDENTIAL
                entry["credentialType"] = "password"
            servers.append(entry)
        return servers


class SecurityLogger:
    """Structured logging for security events. [E5] Also writes to audit log."""
    _log = logging.getLogger("dropkey.security")

    @classmethod
    def file_blocked(cls, key: str, filename: str, reason: str, ip: str = "") -> None:
        cls._log.warning(
            f"file blocked: {filename}",
            extra={"key": key[:4]+"****", "blocked_file": filename,
                   "reason": reason, "event": "file_blocked"},
        )
        audit_log.log(
            event_type="file_blocked",
            ip=ip,
            key_prefix=key,
            reason=reason,
            extra={"filename": filename},
        )

    @classmethod
    def message_blocked(cls, rid: str, msg_type: str, reason: str, ip: str = "") -> None:
        cls._log.warning(
            f"message blocked: {msg_type}",
            extra={"rid": rid, "msg_type": msg_type,
                   "reason": reason, "event": "message_blocked"},
        )
        audit_log.log(
            event_type="message_blocked",
            ip=ip,
            reason=reason,
            extra={"msg_type": msg_type, "rid": rid},
        )

    @classmethod
    def rate_limited(cls, ip: str, endpoint: str) -> None:
        audit_log.log(
            event_type="rate_limited",
            ip=ip,
            reason=f"endpoint={endpoint}",
        )

    @classmethod
    def invalid_key_format(cls, key_fragment: str, ip: str = "") -> None:
        cls._log.warning(
            "invalid key format",
            extra={"key_fragment": key_fragment[:8], "ip": ip, "event": "invalid_key"},
        )
        audit_log.log(
            event_type="invalid_key_format",
            ip=ip,
            reason=f"key_fragment={key_fragment[:8]}",
        )
