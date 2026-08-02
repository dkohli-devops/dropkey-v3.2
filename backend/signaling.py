"""
signaling.py — DropKey v3.1 Signaling Handler (Enterprise Hardened)

CHANGES (Enterprise Hardening):
  [C7]  Per-session message rate limiting inside handle():
        - Tracks message count in a rolling 1-second window.
        - WARNING at >100 messages/second.
        - Close WebSocket with code 4008 at >300 messages/second.
  [W1]  WS idle timeout via asyncio.wait_for(ws.receive_text(), timeout=...).
        On asyncio.TimeoutError, sends IDLE_TIMEOUT error and closes with code 4000.
  [W9]  _send(): logs WARNING for non-disconnect exceptions (not just DEBUG).
        Logs DEBUG only for WebSocketDisconnect and ConnectionResetError.
  [P1]  WS ping/pong keepalive — prevents ALB/proxy 60s idle timeout from
        silently dropping long-running transfers. Server sends {"type":"ping"}
        every 30s; client must respond with {"type":"pong"}.

NEW (v3.2 Enterprise):
  [OTK] One-time key enforcement. After add_peer() raises KeyAlreadyUsedError,
        signaling sends KEY_ALREADY_USED error with error_id and closes WS 4003.
  [EFP] Error fingerprinting — every error message sent to clients now includes
        an "error_id" field (DK-XXXX) from make_error_id(). Users can report
        this code to ops, who can search it in the admin log viewer instantly.
"""
import asyncio
import json
import logging
import time
from collections import deque
from typing import Optional, Deque

from fastapi import WebSocket
from starlette.websockets import WebSocketDisconnect

from config import Settings
from logger import ConnectionLogger, TransferLogger, SecurityLogger, RequestAdapter, make_error_id
from monitoring import get_metrics
from session_manager import SessionManager, TransferState, KeyAlreadyUsedError
from security import SecurityLayer

log = logging.getLogger("dropkey.signaling")

# [C7] Per-session rate limit thresholds
_MSG_RATE_WARN_THRESHOLD  = 100   # messages/second → WARNING
_MSG_RATE_CLOSE_THRESHOLD = 300   # messages/second → close WS 4008

# [P1] Ping/pong keepalive interval (seconds)
_WS_PING_INTERVAL = 30


class SignalingHandler:
    def __init__(self, sm: SessionManager, sec: SecurityLayer, settings: Settings):
        self._sm       = sm
        self._sec      = sec
        self._settings = settings

    async def handle(self, ws: WebSocket, key: str, role: str, rid: str):
        rlog = RequestAdapter(log, rid=rid, key=key)

        # ── 1. Validate session ────────────────────────────────────────────────
        session = await self._sm.get_session(key)
        if not session:
            eid = make_error_id("KEY_INVALID", key[:4])
            await self._send(ws, {
                "type":     "error",
                "code":     "KEY_INVALID",
                "message":  "Key not found or expired. Generate a new one.",
                "error_id": eid,   # [EFP]
            })
            await ws.close(code=4001)
            return

        connect_at = time.time()

        # ── 2. Register peer ───────────────────────────────────────────────────
        try:
            ok, err = await self._sm.add_peer(key, role, ws)
        except KeyAlreadyUsedError as e:
            # [OTK] One-time key already consumed by another receiver
            eid = make_error_id("KEY_ALREADY_USED", key[:4])
            SecurityLogger.key_already_used(
                key,
                ip=ws.client.host if ws.client else "unknown",
            )
            from logger import audit_log
            audit_log.log(
                event_type="key_already_used",
                ip=ws.client.host if ws.client else "unknown",
                key_prefix=key,
                reason="Receiver blocked — one-time key already consumed",
            )
            await self._send(ws, {
                "type":     "error",
                "code":     "KEY_ALREADY_USED",
                "message":  str(e),
                "error_id": eid,   # [EFP]
            })
            await ws.close(code=4003)
            return

        if not ok:
            eid = make_error_id("SESSION_FULL", err)
            await self._send(ws, {
                "type":     "error",
                "code":     "SESSION_FULL",
                "message":  err,
                "error_id": eid,   # [EFP]
            })
            await ws.close(code=4002)
            return

        session = await self._sm.get_session(key)

        # ── 3. Send session info ───────────────────────────────────────────────
        resume = session.resume_point()
        await self._send(ws, {
            "type":              "connected",
            "role":              role,
            "key_prefix":        key[:4],
            "time_remaining":    session.time_remaining(),
            "expires_at_utc":    session.expires_at,
            "server_time_utc":   time.time(),
            "session_state":     session.state,
            "resume_file_index": resume["file_index"],
            "resume_chunk":      resume["chunk_index"],
        })
        ConnectionLogger.peer_connected(rid, role, key, ws.client.host if ws.client else "unknown")

        # ── 4. Notify both peers if full ───────────────────────────────────────
        if self._sm._ws.both_present(key):
            latency_ms = (time.time() - connect_at) * 1000
            get_metrics().record_connect_latency(latency_ms)
            await self._notify_both(key, {
                "type":              "ready",
                "message":           "Both peers connected.",
                "resume_file_index": resume["file_index"],
                "resume_chunk":      resume["chunk_index"],
            })

        # ── 5. Transfer logger ─────────────────────────────────────────────────
        tlog = TransferLogger(key=key, rid=rid)

        # ── 5a. [P1] Ping/pong keepalive task ─────────────────────────────────
        async def _ping_task():
            while True:
                await asyncio.sleep(_WS_PING_INTERVAL)
                try:
                    await ws.send_json({"type": "ping"})
                except Exception:
                    break

        ping_task = asyncio.create_task(_ping_task())

        # ── 6. [C7] Per-session message rate-limit state ───────────────────────
        msg_timestamps: Deque[float] = deque()

        # ── 7. Relay loop ──────────────────────────────────────────────────────
        transfer_start: Optional[float] = None
        transfer_bytes: int             = 0
        transfer_files: int             = 0

        idle_timeout = self._settings.WS_IDLE_TIMEOUT_SECONDS or None  # [W1]

        try:
            while True:
                # [W1] Idle timeout
                try:
                    if idle_timeout:
                        raw = await asyncio.wait_for(
                            ws.receive_text(), timeout=idle_timeout
                        )
                    else:
                        raw = await ws.receive_text()
                except asyncio.TimeoutError:
                    eid = make_error_id("IDLE_TIMEOUT", role)
                    rlog.warning(
                        "[W1] WebSocket idle timeout — closing connection",
                        extra={"role": role, "idle_timeout_s": idle_timeout,
                               "event": "ws_idle_timeout", "error_id": eid},
                    )
                    await self._send(ws, {
                        "type":     "error",
                        "code":     "IDLE_TIMEOUT",
                        "message":  "Connection idle too long",
                        "error_id": eid,
                    })
                    await ws.close(code=4000)
                    break

                # [C7] Message rate-limit
                now = time.time()
                msg_timestamps.append(now)
                while msg_timestamps and msg_timestamps[0] < now - 1.0:
                    msg_timestamps.popleft()
                msg_rate = len(msg_timestamps)

                if msg_rate > _MSG_RATE_CLOSE_THRESHOLD:
                    eid = make_error_id("RATE_LIMIT", role)
                    rlog.warning(
                        "[C7] Peer message rate exceeded hard limit — closing WebSocket",
                        extra={"role": role, "msg_rate": msg_rate,
                               "limit": _MSG_RATE_CLOSE_THRESHOLD,
                               "event": "ws_rate_limit_close", "error_id": eid},
                    )
                    await self._send(ws, {
                        "type":     "error",
                        "code":     "RATE_LIMIT",
                        "message":  f"Message rate too high ({msg_rate}/s). Connection closed.",
                        "error_id": eid,
                    })
                    await ws.close(code=4008)
                    break
                elif msg_rate > _MSG_RATE_WARN_THRESHOLD:
                    rlog.warning(
                        "[C7] High per-session message rate",
                        extra={"role": role, "msg_rate": msg_rate, "event": "ws_rate_high"},
                    )

                data = self._parse(raw)
                if data is None:
                    eid = make_error_id("PARSE_ERROR", "invalid json")
                    await self._send(ws, {
                        "type": "error", "code": "PARSE_ERROR",
                        "message": "Invalid JSON", "error_id": eid,
                    })
                    continue

                ok, err = self._sec.validate_message(data)
                if not ok:
                    eid = make_error_id("MSG_INVALID", err)
                    SecurityLogger.message_blocked(rid, data.get("type","?"), err)
                    await self._send(ws, {
                        "type": "error", "code": "MSG_INVALID",
                        "message": err, "error_id": eid,
                    })
                    continue

                mtype = data.get("type", "")

                # ── Server-side processing ─────────────────────────────────────

                if mtype == "file-manifest":
                    files = data.get("files", [])
                    ok, reason = self._sec.screen_manifest(files, key=key)
                    if not ok:
                        eid = make_error_id("FILE_BLOCKED", reason)
                        SecurityLogger.file_blocked(key, str([f.get("name") for f in files]), reason)
                        await self._send(ws, {
                            "type": "error", "code": "FILE_BLOCKED",
                            "message": reason, "error_id": eid,
                        })
                        tw = self._sm.get_peer(key, "receiver" if role=="sender" else "sender")
                        if tw:
                            await self._send(tw, {
                                "type": "error", "code": "FILE_BLOCKED",
                                "message": reason, "error_id": eid,
                            })
                        continue
                    await self._sm.register_files(key, files)
                    transfer_files = len(files)
                    transfer_bytes = sum(f.get("size",0) for f in files)
                    tlog.transfer_start(file_count=transfer_files, total_bytes=transfer_bytes)

                elif mtype == "transfer-ack":
                    fi, ci = data.get("file_index", 0), data.get("chunk_index", 0)
                    await self._sm.ack_chunk(key, fi, ci)
                    await self._sm.start_transfer(key)
                    tlog.chunk_ack(fi, ci)
                    if transfer_start is None:
                        transfer_start = time.time()

                elif mtype == "chunk-retry":
                    fi = data.get("file_index", 0)
                    ci = data.get("chunk_index", 0)
                    get_metrics().record_chunk_retry()
                    tlog.chunk_retry(fi, ci, reason=data.get("reason", "hash mismatch"))
                    rlog.warning(f"chunk retry requested fi={fi} ci={ci}")
                    sender_ws = self._sm.get_peer(key, "sender")
                    if sender_ws:
                        try:
                            await sender_ws.send_text(raw)
                        except Exception as e:
                            rlog.warning(f"chunk-retry relay failed: {e}")
                    continue

                elif mtype == "integrity-ok":
                    fi   = data.get("file_index", 0)
                    name = data.get("name", "")
                    sha  = data.get("sha256", "")
                    tlog.file_integrity_ok(fi, name, sha)
                    all_done = await self._sm.complete_file(key, fi)
                    if all_done:
                        await self._sm.complete_transfer(key)
                        duration_ms = (time.time() - (transfer_start or time.time())) * 1000
                        get_metrics().record_transfer_complete(
                            bytes_sent=transfer_bytes, duration_ms=duration_ms
                        )
                        tlog.transfer_complete(
                            duration_s=duration_ms / 1000,
                            bytes_transferred=transfer_bytes,
                            file_count=transfer_files,
                        )
                        rlog.info("all files verified and delivered")

                elif mtype == "integrity-fail":
                    fi     = data.get("file_index", 0)
                    name   = data.get("name", "")
                    exp    = data.get("sha256_expected", "?")
                    got    = data.get("sha256_got", "?")
                    tlog.file_integrity_fail(fi, name, exp, got)
                    get_metrics().record_transfer_failed()

                elif mtype == "bye":
                    target = "receiver" if role == "sender" else "sender"
                    tw = self._sm.get_peer(key, target)
                    if tw:
                        await self._send(tw, {"type": "peer-disconnected", "role": role,
                                              "message": f"{role} disconnected"})
                    break

                elif mtype == "ping":
                    await self._send(ws, {"type": "pong"})
                    continue

                elif mtype == "pong":
                    continue

                # ── Generic relay ──────────────────────────────────────────────
                target_role = "receiver" if role == "sender" else "sender"
                target_ws   = self._sm.get_peer(key, target_role)

                if target_ws:
                    try:
                        await target_ws.send_text(raw)
                    except Exception as e:
                        eid = make_error_id("RELAY_FAILED", target_role)
                        rlog.warning(f"relay failed to {target_role}: {e}")
                        await self._send(ws, {
                            "type": "error", "code": "RELAY_FAILED",
                            "message": f"{target_role} may have disconnected",
                            "error_id": eid,
                        })
                else:
                    if mtype in ("offer", "ice-candidate", "file-manifest"):
                        await self._send(ws, {"type": "waiting",
                                              "message": f"Waiting for {target_role}..."})

        except Exception as e:
            rlog.info(f"ws loop ended for {role}: {type(e).__name__}: {e}")
        finally:
            ping_task.cancel()
            ConnectionLogger.peer_disconnected(rid, role, key)
            other_role = "receiver" if role == "sender" else "sender"
            other_ws   = self._sm.get_peer(key, other_role)
            if other_ws:
                try:
                    await self._send(other_ws, {
                        "type":    "peer-disconnected",
                        "role":    role,
                        "message": f"{role.capitalize()} disconnected. Reconnect to resume.",
                    })
                except Exception:
                    pass
            await self._sm.remove_peer(key, role)

    async def _notify_both(self, key: str, msg: dict) -> None:
        for role in ("sender", "receiver"):
            ws = self._sm.get_peer(key, role)
            if ws:
                try:
                    await self._send(ws, msg)
                except Exception:
                    pass

    @staticmethod
    def _parse(raw: str) -> dict | None:
        try:
            return json.loads(raw)
        except Exception:
            return None

    @staticmethod
    async def _send(ws: WebSocket, obj: dict) -> None:
        """
        [W9] Send a message to a WebSocket.
        Log at WARNING for unexpected exceptions.
        Log at DEBUG only for normal disconnect cases.
        """
        try:
            await ws.send_json(obj)
        except (WebSocketDisconnect, ConnectionResetError) as e:
            log.debug(f"send skipped (peer disconnected): {type(e).__name__}: {e}")
        except Exception as e:
            log.warning(
                f"send failed (unexpected): {type(e).__name__}: {e}",
                extra={"event": "send_failed"},
            )
