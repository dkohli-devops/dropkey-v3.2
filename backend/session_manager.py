"""
session_manager.py — DropKey v3.1 (Redis-backed distributed sessions, Enterprise Hardened)

CHANGES (Enterprise Hardening):
  [C6]  create_session() key collision loop: adds 0.05s sleep between retries;
        logs WARNING on >3 collisions; logs CRITICAL if KEY_LENGTH < 8.
  [W8]  _MemoryStore: MAX_MEMORY_SESSIONS cap (10,000).
        save() raises SessionStoreFullError if at/above cap.
        SessionManager.create_session() catches it and raises HTTP 503.
  [E3]  _MemoryStore exposes size/capacity for the /ready probe.

NEW (v3.2 Enterprise):
  [OTK] One-Time Key enforcement ("burn after reading").
        SessionData gains a `key_consumed` bool field (default False).
        When the FIRST receiver successfully connects, key_consumed is set True
        and persisted. Any subsequent receiver connection attempt is rejected
        with KEY_ALREADY_USED (WS close code 4003).
        Controlled by ONE_TIME_KEY env var (default: true).
        Set ONE_TIME_KEY=false to allow legacy multi-use behaviour (testing only).
"""
import asyncio
import hashlib
import hmac
import json
import logging
import secrets
import string
import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Tuple

import redis.asyncio as aioredis
from fastapi import HTTPException, WebSocket

from config import Settings
from logger import ConnectionLogger

log = logging.getLogger("dropkey.sessions")

# [W8] Hard cap for in-process memory store
MAX_MEMORY_SESSIONS: int = int(__import__("os").environ.get("MAX_MEMORY_SESSIONS", "10000"))


# ── Exceptions ────────────────────────────────────────────────────────────────

class SessionStoreFullError(Exception):
    """[W8] Raised when _MemoryStore is at or above MAX_MEMORY_SESSIONS."""
    pass


class KeyAlreadyUsedError(Exception):
    """[OTK] Raised when a receiver tries to join a one-time key session
    that already has (or had) a receiver connected."""
    pass


# ── Domain types ──────────────────────────────────────────────────────────────

class TransferState(str, Enum):
    PENDING   = "pending"
    WAITING   = "waiting"
    ACTIVE    = "active"
    TRANSFER  = "transfer"
    COMPLETED = "completed"
    FAILED    = "failed"


@dataclass
class SessionData:
    """JSON-serialisable session state.  No WebSocket handles."""
    key:         str
    created_at:  float
    expires_at:  float
    creator_ip:  str  = ""
    state:       str  = TransferState.PENDING.value

    files:        List[dict] = field(default_factory=list)
    current_file: int        = 0

    transfer_started_at:   Optional[float] = None
    transfer_completed_at: Optional[float] = None

    sender_reconnects:   int = 0
    receiver_reconnects: int = 0

    # [OTK] One-time key: True after first receiver connects
    key_consumed: bool = False

    # [STEP7c-1] SHA-256 of the per-device secret each side presented when it first connected. A device that comes back
    # (screen off, network switch, frozen tab) proves it is the same one by presenting the same secret: nobody else can
    # take its place, and the real one is no longer locked out by the one-time-key rule. Empty = nobody claimed it yet
    # (clients that do not send a secret keep the previous behaviour).
    sender_sk_hash:   str = ""
    receiver_sk_hash: str = ""

    def is_expired(self) -> bool:
        return time.time() > self.expires_at

    def time_remaining(self) -> int:
        return max(0, int(self.expires_at - time.time()))

    def resume_point(self) -> dict:
        idx = self.current_file
        if idx < len(self.files):
            return {"file_index": idx, "chunk_index": self.files[idx].get("last_ack", 0)}
        return {"file_index": idx, "chunk_index": 0}

    def complete_file(self, file_index: int) -> None:
        # [STEP12a] The server no longer knows the files (names, sizes), only which file number was delivered last.
        self.current_file = file_index + 1

    def all_files_done(self) -> bool:
        return bool(self.files) and all(f.get("completed", False) for f in self.files)

    def to_json(self) -> str:
        return json.dumps({
            "key": self.key, "created_at": self.created_at,
            "expires_at": self.expires_at, "creator_ip": self.creator_ip,
            "state": self.state, "files": self.files,
            "current_file": self.current_file,
            "transfer_started_at": self.transfer_started_at,
            "transfer_completed_at": self.transfer_completed_at,
            "sender_reconnects": self.sender_reconnects,
            "receiver_reconnects": self.receiver_reconnects,
            "key_consumed": self.key_consumed,   # [OTK]
            "sender_sk_hash": self.sender_sk_hash,       # [STEP7c-1]
            "receiver_sk_hash": self.receiver_sk_hash,   # [STEP7c-1]
        })

    @classmethod
    def from_json(cls, raw: str) -> "SessionData":
        d = json.loads(raw)
        return cls(
            key=d["key"], created_at=d["created_at"], expires_at=d["expires_at"],
            creator_ip=d.get("creator_ip", ""),
            state=d.get("state", TransferState.PENDING.value),
            files=[], current_file=d.get("current_file", 0),   # [STEP12a] a file list stored by an older version is dropped here
            transfer_started_at=d.get("transfer_started_at"),
            transfer_completed_at=d.get("transfer_completed_at"),
            sender_reconnects=d.get("sender_reconnects", 0),
            receiver_reconnects=d.get("receiver_reconnects", 0),
            key_consumed=d.get("key_consumed", False),   # [OTK] safe default for old sessions
            sender_sk_hash=d.get("sender_sk_hash", ""),        # [STEP7c-1]
            receiver_sk_hash=d.get("receiver_sk_hash", ""),    # [STEP7c-1]
        )


def _same_secret(owner_hash: str, presented_hash: str) -> bool:
    """[STEP7c-1] Constant-time comparison of two SHA-256 hex digests; empty never matches."""
    return bool(owner_hash) and bool(presented_hash) and hmac.compare_digest(owner_hash, presented_hash)


# ── Key generation ─────────────────────────────────────────────────────────────

_ALPHABET = (string.ascii_uppercase + string.digits) \
    .replace("O","").replace("I","").replace("L","") \
    .replace("0","").replace("1","")


def _make_key(length: int) -> str:
    return "".join(secrets.choice(_ALPHABET) for _ in range(length))


# ── Storage backends ───────────────────────────────────────────────────────────

class _RedisStore:
    def __init__(self, r: aioredis.Redis, prefix: str, ttl: int):
        self._r   = r
        self._pfx = prefix
        self._ttl = ttl

    def _k(self, key: str) -> str:
        return f"{self._pfx}session:{key}"

    async def get(self, key: str) -> Optional[SessionData]:
        raw = await self._r.get(self._k(key))
        if raw is None:
            return None
        try:
            return SessionData.from_json(raw)
        except Exception as e:
            log.error(f"Redis deserialise error key={key[:4]}****: {e}")
            return None

    async def save(self, s: SessionData) -> None:
        ttl = max(1, int(s.expires_at - time.time()))
        await self._r.setex(self._k(s.key), ttl, s.to_json())

    async def delete(self, key: str) -> None:
        await self._r.delete(self._k(key))

    async def exists(self, key: str) -> bool:
        return bool(await self._r.exists(self._k(key)))

    async def count(self) -> int:
        count = 0
        async for _ in self._r.scan_iter(f"{self._pfx}session:*", count=100):
            count += 1
        return count

    async def cleanup(self) -> int:
        return 0  # Redis TTL handles expiry natively


class _MemoryStore:
    """
    [W8] In-process fallback with MAX_MEMORY_SESSIONS hard cap.
    save() raises SessionStoreFullError if cap is reached.
    """

    def __init__(self):
        self._d: Dict[str, SessionData] = {}

    async def get(self, key: str) -> Optional[SessionData]:
        s = self._d.get(key)
        if s and s.is_expired():
            del self._d[key]
            return None
        return s

    async def save(self, s: SessionData) -> None:
        # [W8] Enforce hard cap (allow updating existing keys freely)
        if s.key not in self._d and len(self._d) >= MAX_MEMORY_SESSIONS:
            log.error(
                "[W8] Memory store full — rejecting new session",
                extra={"count": len(self._d), "max": MAX_MEMORY_SESSIONS,
                       "event": "memory_store_full"},
            )
            raise SessionStoreFullError(
                f"Memory session store is full ({MAX_MEMORY_SESSIONS} sessions). "
                "Try again later or enable Redis."
            )
        self._d[s.key] = s

    async def delete(self, key: str) -> None:
        self._d.pop(key, None)

    async def exists(self, key: str) -> bool:
        return key in self._d

    async def count(self) -> int:
        return len(self._d)

    async def cleanup(self) -> int:
        expired = [k for k, s in list(self._d.items()) if s.is_expired()]
        for k in expired:
            del self._d[k]
        return len(expired)

    def capacity_pct(self) -> float:
        """[E3] Return current fill percentage for the /ready probe."""
        if MAX_MEMORY_SESSIONS <= 0:
            return 0.0
        return len(self._d) / MAX_MEMORY_SESSIONS * 100


class _WsRegistry:
    def __init__(self):
        self._r: Dict[str, Dict[str, Optional[WebSocket]]] = {}

    def get(self, key: str, role: str) -> Optional[WebSocket]:
        return self._r.get(key, {}).get(role)

    def set(self, key: str, role: str, ws: WebSocket) -> None:
        self._r.setdefault(key, {"sender": None, "receiver": None})[role] = ws

    def clear(self, key: str, role: str, ws: Optional[WebSocket] = None) -> bool:
        """[STEP4] Clear a slot. If ws is given, clear only when it is still the registered
        socket, so a stale socket closing late cannot wipe out its replacement.
        Returns True when the slot was cleared."""
        slot = self._r.get(key)
        if ws is not None and (slot is None or slot.get(role) is not ws):
            return False
        if slot is not None:
            slot[role] = None
            if all(v is None for v in slot.values()):
                del self._r[key]
        return True

    def both_present(self, key: str) -> bool:
        d = self._r.get(key, {})
        return d.get("sender") is not None and d.get("receiver") is not None

    def any_present(self, key: str) -> bool:
        d = self._r.get(key, {})
        return d.get("sender") is not None or d.get("receiver") is not None


# ── Session Manager ────────────────────────────────────────────────────────────

Store = _RedisStore | _MemoryStore


class SessionManager:
    def __init__(self, settings: Settings):
        self._s    = settings
        self._store: Optional[Store] = None
        self._ws   = _WsRegistry()
        self._redis: Optional[aioredis.Redis] = None

        self._total_created   = 0
        self._total_expired   = 0
        self._total_completed = 0
        self._started_at      = time.time()

    # ── Lifecycle ──────────────────────────────────────────────────────────────

    async def startup(self) -> None:
        if self._s.redis_enabled:
            try:
                self._redis = aioredis.from_url(
                    self._s.REDIS_URL,
                    encoding="utf-8",
                    decode_responses=True,
                    socket_connect_timeout=5,
                    socket_timeout=5,
                    retry_on_timeout=True,
                )
                await self._redis.ping()
                self._store = _RedisStore(self._redis, self._s.REDIS_PREFIX,
                                          self._s.SESSION_TTL_SECONDS)
                log.info("Redis store connected",
                         extra={"backend": "redis",
                                "host": self._s.REDIS_URL.split("@")[-1][:40]})
            except Exception as e:
                log.warning(f"Redis unavailable ({e}) — falling back to memory store")
                self._store = _MemoryStore()
        else:
            self._store = _MemoryStore()
            log.info("Memory store active (set REDIS_URL for distributed mode)",
                     extra={"backend": "memory"})

    async def shutdown(self) -> None:
        if self._redis:
            await self._redis.aclose()
            log.info("Redis connection closed")

    # ── Session CRUD ───────────────────────────────────────────────────────────

    async def create_session(self, client_ip: str = "") -> str:
        """
        [C6] Key collision loop with:
          - 0.05s async sleep between retries (prevents enumeration timing attacks)
          - WARNING if >3 collisions (key space pressure)
          - CRITICAL if KEY_LENGTH < 8 AND collisions occur
        [W8] Raises HTTP 503 if memory store is full.
        """
        assert self._store, "Call startup() first"
        now = time.time()
        key = _make_key(self._s.KEY_LENGTH)
        collisions = 0

        for _ in range(10):
            if not await self._store.exists(key):
                break
            collisions += 1
            await asyncio.sleep(0.05)  # [C6] rate-limit collision loop
            key = _make_key(self._s.KEY_LENGTH)

        if collisions > 3:
            log.warning(
                "[C6] High key collision count — possible key space exhaustion",
                extra={"collisions": collisions, "key_length": self._s.KEY_LENGTH,
                       "event": "key_collision_high"},
            )
            if self._s.KEY_LENGTH < 8:
                log.critical(
                    "[C6] KEY_LENGTH < 8 and collisions detected — key space exhaustion risk. "
                    "Increase KEY_LENGTH immediately.",
                    extra={"key_length": self._s.KEY_LENGTH, "collisions": collisions,
                           "event": "key_space_exhaustion"},
                )

        s = SessionData(key=key, created_at=now,
                        expires_at=now + self._s.SESSION_TTL_SECONDS,
                        creator_ip=client_ip)
        try:
            await self._store.save(s)
        except SessionStoreFullError as exc:
            # [W8] Memory store full → HTTP 503
            raise HTTPException(status_code=503, detail=str(exc)) from exc

        self._total_created += 1
        ConnectionLogger.session_created(key, client_ip)
        return key

    async def get_session(self, key: str) -> Optional[SessionData]:
        assert self._store
        s = await self._store.get(key)
        if s is None:
            return None
        if s.is_expired():
            ConnectionLogger.session_expired(key)
            await self._store.delete(key)
            self._total_expired += 1
            return None
        return s

    async def add_peer(self, key: str, role: str, ws: WebSocket, sk: str = "") -> Tuple[bool, str]:
        """
        Register a peer WebSocket for a session.

        [OTK] One-time key enforcement:
          - When ONE_TIME_KEY=true (default), the first receiver to connect
            sets key_consumed=True on the session.
          - Any subsequent NEW receiver connection (not a reconnect of the
            same receiver) raises KeyAlreadyUsedError.
          - Reconnects by the same receiver are always allowed (receiver_reconnects > 0).
          - Senders are never blocked by OTK logic.
        """
        s = await self.get_session(key)
        if not s:
            return False, "Invalid or expired key"

        # [STEP7c-1] the secret this device presented (only its hash is ever stored or compared)
        sk_hash = hashlib.sha256(sk.encode("utf-8")).hexdigest() if sk else ""

        if role == "sender":
            if s.sender_sk_hash and not _same_secret(s.sender_sk_hash, sk_hash):
                # Somebody who knows the key but is not the device that started this session.
                log.warning(
                    "[STEP7c-1] Blocked a second device from taking over the sender slot",
                    extra={"key_prefix": key[:4] + "****", "event": "sender_takeover_blocked"},
                )
                return False, "This session already has a sender on another device."
            if sk_hash and not s.sender_sk_hash:
                s.sender_sk_hash = sk_hash
            if self._ws.get(key, "sender") is not None:
                s.sender_reconnects += 1
                log.info(f"sender reconnect key={key[:4]}**** #{s.sender_reconnects}")
            s.state = TransferState.WAITING.value

        else:
            # role == "receiver"
            existing_receiver_ws = self._ws.get(key, "receiver")

            # [STEP7c-1] Is this the receiver that consumed the key? Once a receiver has presented a secret, only the same
            # secret counts (before: any socket arriving while the old one was still registered replaced it, and the
            # real receiver was locked out as soon as its old socket had been cleaned up).
            if s.receiver_sk_hash:
                same_device = _same_secret(s.receiver_sk_hash, sk_hash)
            else:
                same_device = existing_receiver_ws is not None      # clients without a secret: the previous rule

            # [OTK] Check one-time key enforcement
            if self._s.ONE_TIME_KEY:
                is_reconnect = same_device
                if s.key_consumed and not is_reconnect:
                    # Key already consumed by a different receiver — block
                    log.warning(
                        "[OTK] Blocked duplicate receiver — key already consumed",
                        extra={
                            "key_prefix": key[:4] + "****",
                            "event":      "key_already_used",
                        },
                    )
                    from logger import audit_log
                    audit_log.log(
                        event_type="key_already_used",
                        key_prefix=key,
                        reason="Second receiver attempted to use a one-time key",
                    )
                    raise KeyAlreadyUsedError(
                        "This key has already been used. Ask the sender to generate a new key."
                    )

            if existing_receiver_ws is not None or (s.receiver_sk_hash and same_device):
                # Legitimate reconnect
                s.receiver_reconnects += 1
                log.info(f"receiver reconnect key={key[:4]}**** #{s.receiver_reconnects}")
            else:
                # First-time receiver connection — consume the key
                if self._s.ONE_TIME_KEY and not s.key_consumed:
                    s.key_consumed = True
                    log.info(
                        "[OTK] Key consumed by receiver",
                        extra={"key_prefix": key[:4] + "****", "event": "key_consumed"},
                    )
                if sk_hash and not s.receiver_sk_hash:
                    s.receiver_sk_hash = sk_hash      # [STEP7c-1] this device is now "the receiver"

        old_ws = self._ws.get(key, role)
        self._ws.set(key, role, ws)
        if old_ws is not None and old_ws is not ws:
            # [STEP7c-1] the same device is back on a new socket: the old one is dead or about to be — close it quietly
            # (its handler sees it is no longer the registered socket and stays silent, see [STEP4])
            asyncio.ensure_future(self._close_quiet(old_ws))

        if self._ws.both_present(key):
            s.state = TransferState.ACTIVE.value
            ConnectionLogger.both_connected(key)

        await self._store.save(s)
        return True, ""

    @staticmethod
    async def _close_quiet(ws: WebSocket) -> None:
        try:
            await ws.close(code=4005)     # 4005 = replaced by a newer connection of the same device
        except Exception:
            pass

    async def remove_peer(self, key: str, role: str, ws: Optional[WebSocket] = None) -> None:
        s = await self._store.get(key) if self._store else None
        if not self._ws.clear(key, role, ws):
            # [STEP4] A newer socket already replaced this one. A late close of the stale
            # socket must not touch the live registration or the session state.
            log.info(f"stale {role} socket closed, ignored key={key[:4]}****")
            return

        if s is None:
            return

        if self._ws.any_present(key):
            if s.state == TransferState.ACTIVE.value:
                s.state = TransferState.WAITING.value
                await self._store.save(s)
            return

        if s.state == TransferState.TRANSFER.value:
            log.info(f"transfer interrupted, keeping session key={key[:4]}****")
            return

        if s.state == TransferState.COMPLETED.value:
            # [STEP9b] complete_transfer() already counted this session; counting it again here doubled the number
            await self._store.delete(key)
            log.info(f"session closed key={key[:4]}**** state={s.state}")
            return

        # [STEP4] Nobody is connected but the transfer never finished (typically a phone
        # that switched apps or lost network while the key was still waiting). Keep the
        # session until its TTL so the client can reconnect; the store expires it by itself.
        if s.state != TransferState.WAITING.value:
            s.state = TransferState.WAITING.value
            await self._store.save(s)
        log.info(f"no peers connected, keeping session until TTL key={key[:4]}**** state={s.state}")

    def get_peer(self, key: str, role: str) -> Optional[WebSocket]:
        return self._ws.get(key, role)

    async def end_session(self, key: str, other_role: str) -> None:
        """[STEP13] One device ended the session on purpose ("End session", Back, idle or time limit in its page): the key stops
        working now. The record is deleted (a reconnect or a second device gets "key not found"), and the other device's socket is
        released and closed with code 4010 (its page was already sent "session-ended"). The caller's own socket is closed by the
        caller: its remove_peer() finds no session and has nothing left to do."""
        ow = self._ws.get(key, other_role)
        if self._store:
            await self._store.delete(key)
        if ow is not None:
            self._ws.clear(key, other_role, ow)
            try:
                await ow.close(code=4010)     # 4010 = the other device ended the session
            except Exception:
                pass
        log.info(f"session ended on purpose, key forgotten key={key[:4]}****")

    # ── Transfer state mutations ───────────────────────────────────────────────

    async def start_transfer(self, key: str) -> None:
        s = await self.get_session(key)
        if s and s.state not in (TransferState.TRANSFER.value, TransferState.COMPLETED.value):
            s.state = TransferState.TRANSFER.value
            if not s.transfer_started_at:
                s.transfer_started_at = time.time()
            if s.expires_at - time.time() < 7200:
                s.expires_at = time.time() + 7200
            await self._store.save(s)

    async def complete_transfer(self, key: str) -> None:
        s = await self.get_session(key)
        if s:
            s.state = TransferState.COMPLETED.value
            s.transfer_completed_at = time.time()
            self._total_completed += 1
            await self._store.save(s)

    async def complete_file(self, key: str, file_index: int) -> bool:
        """[STEP12a] Records that file number `file_index` was delivered. Returns True when this is the first delivery in
        this session: the server does not know how many files there are, so that one closes the session's transfer (the
        caller counts it once). Later deliveries in a session that is already COMPLETED return False."""
        s = await self.get_session(key)
        if not s:
            return False
        first = s.state != TransferState.COMPLETED.value
        s.complete_file(file_index)
        await self._store.save(s)
        return first

    # ── Stats ──────────────────────────────────────────────────────────────────

    async def count(self) -> int:
        return await self._store.count() if self._store else 0

    def stats(self) -> dict:
        return {
            "total_created":   self._total_created,
            "total_expired":   self._total_expired,
            "total_completed": self._total_completed,
            "uptime_seconds":  int(time.time() - self._started_at),
            "backend":         "redis" if isinstance(self._store, _RedisStore) else "memory",
        }

    # ── Cleanup ────────────────────────────────────────────────────────────────

    async def cleanup_loop(self) -> None:
        while True:
            await asyncio.sleep(30)
            if isinstance(self._store, _MemoryStore):
                n = await self._store.cleanup()
                self._total_expired += n
                if n:
                    log.info(f"cleaned {n} expired sessions (memory store)")
