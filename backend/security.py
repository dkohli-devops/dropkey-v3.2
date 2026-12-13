"""
security.py — DropKey v3 Security Layer (Enterprise Hardened)

CHANGES (Enterprise Hardening):
  [STEP23] screen_file(), screen_manifest(), _check_mime() and SecurityLogger.file_blocked() were removed: nothing called
       them. Since Step 12a the server never receives file names, sizes or types (they go device to device), so it cannot
       screen files; the receiving page warns about programs and scripts instead.
  [E5] SecurityLogger.message_blocked() also writes to the audit log via audit_log.log().
"""
import json
import logging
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
    "peer-hello", "peer-approved", "peer-denied",   # [STEP7e-2] sender-side Allow / Deny
    "ping", "pong",    # keepalive — prevents ALB 60s idle timeout
})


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
