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

    def is_expired(self) -> bool:
        return time.time() > self.expires_at

    def time_remaining(self) -> int:
        return max(0, int(self.expires_at - time.time()))

    def resume_point(self) -> dict:
        idx = self.current_file
        if idx < len(self.files):
            return {"file_index": idx, "chunk_index": self.files[idx].get("last_ack", 0)}
        return {"file_index": idx, "chunk_index": 0}

    def register_file(self, i: int, name: str, size: int,
                      total_chunks: int, sha256: str = "") -> None:
        while len(self.files) <= i:
            self.files.append({"file_index": len(self.files), "name": "", "size": 0,
                                "total_chunks": 0, "last_ack": 0,
                                "completed": False, "sha256": ""})
        self.files[i].update({"file_index": i, "name": name, "size": size,
                               "total_chunks": total_chunks, "sha256": sha256})

    def ack_chunk(self, file_index: int, chunk_index: int) -> None:
        if file_index < len(self.files):
            self.files[file_index]["last_ack"] = chunk_index

    def complete_file(self, file_index: int) -> None:
        if file_index < len(self.files):
            self.files[file_index]["completed"] = True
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
        })

    @classmethod
    def from_json(cls, raw: str) -> "SessionData":
        d = json.loads(raw)
        return cls(
            key=d["key"], created_at=d["created_at"], expires_at=d["expires_at"],
            creator_ip=d.get("creator_ip", ""),
            state=d.get("state", TransferState.PENDING.value),
            files=d.get("files", []), current_file=d.get("current_file", 0),
            transfer_started_at=d.get("transfer_started_at"),
            transfer_completed_at=d.get("transfer_completed_at"),
            sender_reconnects=d.get("sender_reconnects", 0),
            receiver_reconnects=d.get("receiver_reconnects", 0),
            key_consumed=d.get("key_consumed", False),   # [OTK] safe default for old sessions
        )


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

    def clear(self, key: str, role: str) -> None:
        if key in self._r:
            self._r[key][role] = None
            if all(v is None for v in self._r[key].values()):
                del self._r[key]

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

    async def add_peer(self, key: str, role: str, ws: WebSocket) -> Tuple[bool, str]:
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

        if role == "sender":
            if self._ws.get(key, "sender") is not None:
                s.sender_reconnects += 1
                log.info(f"sender reconnect key={key[:4]}**** #{s.sender_reconnects}")
            s.state = TransferState.WAITING.value

        else:
            # role == "receiver"
            existing_receiver_ws = self._ws.get(key, "receiver")

            # [OTK] Check one-time key enforcement
            if self._s.ONE_TIME_KEY:
                is_reconnect = existing_receiver_ws is not None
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

            if existing_receiver_ws is not None:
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

        self._ws.set(key, role, ws)

        if self._ws.both_present(key):
            s.state = TransferState.ACTIVE.value
            ConnectionLogger.both_connected(key)

        await self._store.save(s)
        return True, ""

    async def remove_peer(self, key: str, role: str) -> None:
        s = await self._store.get(key) if self._store else None
        self._ws.clear(key, role)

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
            self._total_completed += 1

        await self._store.delete(key)
        log.info(f"session closed key={key[:4]}**** state={s.state}")

    def get_peer(self, key: str, role: str) -> Optional[WebSocket]:
        return self._ws.get(key, role)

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

    async def register_files(self, key: str, files: list) -> None:
        s = await self.get_session(key)
        if not s:
            return
        for i, f in enumerate(files):
            s.register_file(i, f.get("name",""), f.get("size",0),
                             f.get("totalChunks",0), f.get("sha256",""))
        await self._store.save(s)

    async def ack_chunk(self, key: str, file_index: int, chunk_index: int) -> None:
        s = await self.get_session(key)
        if s:
            s.ack_chunk(file_index, chunk_index)
            await self._store.save(s)

    async def complete_file(self, key: str, file_index: int) -> bool:
        s = await self.get_session(key)
        if not s:
            return False
        s.complete_file(file_index)
        done = s.all_files_done()
        await self._store.save(s)
        return done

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
