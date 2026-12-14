"""
main.py — DropKey v3.2 FastAPI Signaling Server (Enterprise Hardened)

SECURITY FIXES (v3.2):
  [C-3]  Global exception handler — logs full traceback internally, returns
         sanitised JSON only (never exposes internals to client).
  [C-4]  /admin/logs no longer accepts ?token= query param; Bearer-only auth.
  [H-2]  /admin/logs SSE rate-limited to 5 requests/IP/min.
"""
import asyncio
import hashlib   # [STEP21]
import hmac      # [STEP21]
import ipaddress
import logging
import platform
import time
import traceback
import uuid
from collections import defaultdict
from contextlib import asynccontextmanager
from typing import Dict, Tuple

import fastapi
from fastapi import FastAPI, Request, Response, WebSocket, WebSocketDisconnect, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from alerting import AlertManager
from config import Settings
from logger import configure_logging, get_logger, ConnectionLogger, audit_log, set_request_id, attach_cloudwatch_handler
from monitoring import init_metrics, get_metrics, push_cloudwatch_metric
from security import SecurityLayer
from session_manager import SessionManager, _MemoryStore, MAX_MEMORY_SESSIONS
from signaling import SignalingHandler

settings = Settings()
Settings.validate()

configure_logging(
    level=settings.LOG_LEVEL,
    fmt=settings.LOG_FORMAT,
    log_file=settings.LOG_FILE,
)
audit_log.configure(settings.AUDIT_LOG_DIR)

_cw_log_group = settings.CW_LOG_GROUP
if _cw_log_group:
    import socket
    _cw_log_stream = settings.CW_LOG_STREAM or socket.gethostname()
    attach_cloudwatch_handler(
        log_group=_cw_log_group,
        log_stream=_cw_log_stream,
        region=settings.CW_REGION,
        level=settings.LOG_LEVEL,
        fmt=settings.LOG_FORMAT,
    )

log = get_logger("dropkey.main")

security      = SecurityLayer(settings)
sessions      = SessionManager(settings)
signaling     = SignalingHandler(sessions, security, settings)
alert_manager = AlertManager(settings)

if not settings.CORS_ORIGINS_RAW:
    log.warning(
        "[C2] CORS_ORIGINS env var is not set — defaulting to ['null'] "
        "(blocks all cross-origin requests). Set CORS_ORIGINS explicitly in production."
    )

if not settings.METRICS_TOKEN:
    log.warning(
        "[STEP21] METRICS_TOKEN is not set — /metrics, /metrics/prometheus, /admin/ping and "
        "/admin/logs answer 403 to everyone until it is set (fail-closed)."
    )

_QUANTILE_MAP = {"p50": "0.5", "p95": "0.95", "p99": "0.99"}

_RATE_LIMIT_LUA = """
local key    = KEYS[1]
local limit  = tonumber(ARGV[1])
local window = tonumber(ARGV[2])
local count  = redis.call('INCR', key)
if count == 1 then
    redis.call('EXPIRE', key, window)
end
if count > limit then
    return 0
end
return 1
"""

_lua_rate_script = None


async def _load_lua_script() -> None:
    global _lua_rate_script
    if sessions._redis is not None:
        try:
            _lua_rate_script = sessions._redis.register_script(_RATE_LIMIT_LUA)
            log.info("Lua rate-limit script registered",
                     extra={"event": "lua_script_loaded"})
        except Exception as e:
            log.warning(f"Lua script registration failed: {e} — using INCR fallback")


_buckets: Dict[str, list] = defaultdict(list)


async def _rate_ok(ip: str, endpoint: str, max_calls: int, window_sec: int) -> bool:
    if settings.redis_enabled and sessions._redis is not None:
        try:
            rl_key = f"rl:{ip}:{endpoint}"
            if _lua_rate_script is not None:
                result = await _lua_rate_script(
                    keys=[rl_key],
                    args=[str(max_calls), str(window_sec)]
                )
                allowed = bool(result)
            else:
                count = await sessions._redis.incr(rl_key)
                if count == 1:
                    await sessions._redis.expire(rl_key, window_sec)
                allowed = count <= max_calls
            if not allowed:
                ConnectionLogger.rate_limited(ip, endpoint)
                return False
            return True
        except Exception as e:
            log.warning(f"Redis rate-limit error, using in-process fallback: {e}")

    now = time.time()
    _buckets[ip] = [t for t in _buckets[ip] if now - t[0] < window_sec]
    calls = sum(1 for t in _buckets[ip] if t[1] == endpoint)
    if calls >= max_calls:
        ConnectionLogger.rate_limited(ip, endpoint)
        return False
    _buckets[ip].append((now, endpoint))
    return True


_redis_down_since: float = 0.0
_redis_was_down: bool    = False


def get_redis_down_state() -> Tuple[bool, float]:
    return _redis_was_down, _redis_down_since


_turn_status: Dict[str, bool] = {}


def _parse_turn_host_port(url: str) -> Tuple[str, int]:
    scheme_stripped = url
    for prefix in ("turns:", "turn:"):
        if url.lower().startswith(prefix):
            scheme_stripped = url[len(prefix):]
            break
    if scheme_stripped.startswith("["):
        bracket_end = scheme_stripped.find("]")
        if bracket_end != -1:
            host = scheme_stripped[1:bracket_end]
            rest = scheme_stripped[bracket_end + 1:]
            port = int(rest.lstrip(":")) if rest.lstrip(":") else 3478
            return host, port
    parts = scheme_stripped.rsplit(":", 1)
    host  = parts[0]
    try:
        port = int(parts[1]) if len(parts) == 2 else 3478
    except ValueError:
        port = 3478
    return host, port


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_metrics(window_seconds=settings.METRICS_WINDOW_SECONDS)

    await sessions.startup()
    await _load_lua_script()

    cleanup    = asyncio.create_task(sessions.cleanup_loop())
    gc         = asyncio.create_task(_bucket_gc())
    redis_hc   = asyncio.create_task(_redis_health_check())
    cw_task    = asyncio.create_task(_cloudwatch_loop())
    alert_task = asyncio.create_task(_alert_loop())
    turn_task  = asyncio.create_task(_turn_health_check())

    import sys
    redis_status = "connected" if (
        settings.redis_enabled and sessions._redis is not None
    ) else ("memory" if not settings.redis_enabled else "failed-fallback-memory")

    log.info("DropKey startup diagnostics", extra={
        "python_version":           sys.version.split()[0],
        "fastapi_version":          fastapi.__version__,
        "redis_status":             redis_status,
        "cors_origins":             settings.CORS_ORIGINS,
        "trusted_proxies":          list(settings.TRUSTED_PROXIES),
        "rate_limit_key_gen":       settings.RATE_LIMIT_KEY_GEN,
        "rate_limit_ws":            settings.RATE_LIMIT_WS,
        "session_ttl_s":            settings.SESSION_TTL_SECONDS,
        "key_length":               settings.KEY_LENGTH,
        "one_time_key":             settings.ONE_TIME_KEY,
        "turn_configured":          bool(settings.TURN_URLS),
        "log_format":               settings.LOG_FORMAT,
        "log_level":                settings.LOG_LEVEL,
        "metrics_token_set":        bool(settings.METRICS_TOKEN),
        "ws_idle_timeout_s":        settings.WS_IDLE_TIMEOUT_SECONDS,
        "metrics_detailed":         settings.METRICS_DETAILED,
        "audit_log_dir":            settings.AUDIT_LOG_DIR or "(disabled)",
        "cloudwatch_push":          True,
        "alert_webhook_configured": bool(settings.ALERT_WEBHOOK_URL),
        "alert_email_configured":   bool(settings.ALERT_EMAIL_TO and settings.ALERT_SMTP_HOST),
        "event":                    "startup_diagnostics",
    })

    yield

    cleanup.cancel()
    gc.cancel()
    redis_hc.cancel()
    cw_task.cancel()
    alert_task.cancel()
    turn_task.cancel()
    await sessions.shutdown()
    log.info("DropKey v3.2 shut down")


async def _bucket_gc():
    max_ips = settings.MAX_BUCKET_IPS
    while True:
        await asyncio.sleep(120)
        if len(_buckets) >= max_ips:
            log.critical(
                "[C5] Rate-limit bucket dict hit MAX_BUCKET_IPS cap — "
                "evicting oldest 10%% to prevent memory exhaustion",
                extra={"bucket_count": len(_buckets), "max": max_ips, "event": "bucket_cap_hit"},
            )
            audit_log.log(
                event_type="bucket_cap_eviction",
                reason=f"bucket_count={len(_buckets)} >= max={max_ips}",
            )
            evict_n = max(1, len(_buckets) // 10)
            oldest_ips = sorted(_buckets.keys(), key=lambda ip: min((t[0] for t in _buckets[ip]), default=0))
            for ip in oldest_ips[:evict_n]:
                del _buckets[ip]
            log.warning(
                "[C5] Evicted oldest bucket IPs",
                extra={"evicted": evict_n, "remaining": len(_buckets)},
            )
        cutoff = time.time() - 300
        for ip in list(_buckets):
            _buckets[ip] = [t for t in _buckets[ip] if t[0] > cutoff]
            if not _buckets[ip]:
                del _buckets[ip]


async def _redis_health_check():
    global _redis_down_since, _redis_was_down
    while True:
        await asyncio.sleep(30)
        if not settings.redis_enabled or sessions._redis is None:
            continue
        try:
            await sessions._redis.ping()
            if _redis_was_down:
                log.critical(
                    "[E6] Redis has RECONNECTED after a failure. "
                    "System is still in memory-fallback mode — MANUAL RESTART REQUIRED "
                    "to restore Redis-backed sessions (data consistency risk).",
                    extra={"event": "redis_reconnected", "was_down_since": _redis_down_since},
                )
                audit_log.log(
                    event_type="redis_reconnected",
                    reason="Redis came back after failure — manual restart required",
                )
                _redis_was_down = False
                _redis_down_since = 0.0
        except Exception as e:
            now = time.time()
            if not _redis_was_down:
                _redis_down_since = now
                _redis_was_down = True
                log.critical(
                    "[E6] Redis health check FAILED — falling back to memory mode",
                    extra={"event": "redis_down", "error": str(e)},
                )
            else:
                down_for = now - _redis_down_since
                if down_for > 300:
                    log.critical(
                        "[E6] Redis has been DOWN for over 5 minutes — "
                        "memory store is active, sessions may be lost on restart",
                        extra={"event": "redis_down_extended",
                               "down_seconds": int(down_for), "error": str(e)},
                    )


async def _cloudwatch_loop() -> None:
    while True:
        await asyncio.sleep(60)
        try:
            count = await sessions.count()
            await push_cloudwatch_metric(count)
        except Exception:
            pass


async def _alert_loop() -> None:
    while True:
        await asyncio.sleep(60)
        try:
            snap = get_metrics().snapshot(
                active_sessions=await sessions.count(),
                detailed=True,
            )
            snap.update(sessions.stats())
            await alert_manager.check_and_alert(snap)
        except Exception as e:
            log.warning(
                "Alert loop error (non-fatal)",
                extra={"event": "alert_loop_error", "error": str(e)},
            )


async def _turn_health_check() -> None:
    global _turn_status
    if not settings.TURN_URLS:
        return
    while True:
        await asyncio.sleep(120)
        for url in settings.TURN_URLS:
            try:
                host, port = _parse_turn_host_port(url)
                hp_key = f"{host}:{port}"
                try:
                    _, writer = await asyncio.wait_for(
                        asyncio.open_connection(host, port),
                        timeout=5.0,
                    )
                    writer.close()
                    try:
                        await writer.wait_closed()
                    except Exception:
                        pass
                    was_down = _turn_status.get(hp_key) is False
                    _turn_status[hp_key] = True
                    if was_down:
                        log.info(
                            "[WARNING FIX 4] TURN server recovered",
                            extra={"event": "turn_recovered", "turn_endpoint": hp_key},
                        )
                        audit_log.log(event_type="turn_recovered", reason=f"TURN {hp_key} reachable again")
                except (asyncio.TimeoutError, OSError, ConnectionRefusedError) as conn_err:
                    was_reachable = _turn_status.get(hp_key) is not False
                    _turn_status[hp_key] = False
                    if was_reachable:
                        log.critical(
                            "[WARNING FIX 4] TURN server became UNREACHABLE",
                            extra={"event": "turn_down", "turn_endpoint": hp_key, "error": str(conn_err)},
                        )
                        audit_log.log(event_type="turn_down", reason=f"TURN {hp_key} unreachable: {conn_err}")
                    else:
                        log.warning(
                            "[WARNING FIX 4] TURN server still unreachable",
                            extra={"event": "turn_unreachable", "turn_endpoint": hp_key},
                        )
            except Exception as e:
                log.warning(
                    "[WARNING FIX 4] TURN health check error",
                    extra={"event": "turn_check_error", "turn_url": url[:40], "error": str(e)},
                )


# ── App ────────────────────────────────────────────────────────────────────────
app = FastAPI(
    title="DropKey Signaling",
    version="3.2.0",
    lifespan=lifespan,
    docs_url="/docs" if settings.DEBUG else None,
    redoc_url=None,
    # FastAPI >= 0.16x ships OpenTelemetry hooks (spans carry the URL, and session keys are in URLs). Only the API
    # package is installed, so nothing is exported; switched off here as well, so an environment variable can never
    # turn on export of request data.
    telemetry={"tracing": False, "metrics": False, "logs": False, "auto_configure": False},
)
# ── Static frontend files ─────────────────────────────────────────────
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse
import os as _os

_frontend_dir = _os.path.join(_os.path.dirname(__file__), "frontend")
if _os.path.isdir(_frontend_dir):
    app.mount("/static", StaticFiles(directory=_os.path.join(_frontend_dir, "static")), name="static")

@app.get("/")
async def serve_index():
    return FileResponse(_os.path.join(_frontend_dir, "index.html"))


# ── [C-3] Global exception handler ────────────────────────────────────────────
@app.exception_handler(Exception)
async def global_exception_handler(request: Request, exc: Exception) -> JSONResponse:
    """
    [C-3] Catch all unhandled exceptions.
    - Logs the full traceback internally (with request ID for correlation).
    - Returns a sanitised JSON response: no stack trace, no file paths,
      no library internals are ever exposed to the client.
    """
    rid = request.headers.get("X-Request-ID", "unknown")
    log.error(
        "[C-3] Unhandled exception",
        extra={
            "event":  "unhandled_exception",
            "rid":    rid,
            "path":   str(request.url.path),
            "method": request.method,
            "error":  str(exc),
            "tb":     traceback.format_exc(),
        },
    )
    return JSONResponse(
        status_code=500,
        content={"detail": "An internal error occurred. Please try again later."},
    )


# [E1] X-Request-ID middleware
@app.middleware("http")
async def request_id_middleware(request: Request, call_next):
    rid = request.headers.get("X-Request-ID") or str(uuid.uuid4())[:8]
    set_request_id(rid)
    response = await call_next(request)
    response.headers["X-Request-ID"] = rid
    return response


app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.CORS_ORIGINS,
    allow_credentials=True,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=settings.CORS_ALLOW_HEADERS,
)


def _ip(req) -> str:
    client_host = req.client.host if req.client else "unknown"
    trusted = settings.TRUSTED_PROXIES
    if client_host in trusted:
        fwd = req.headers.get("X-Forwarded-For")
        if fwd:
            candidate = fwd.split(",")[0].strip()
            try:
                ipaddress.ip_address(candidate)
                return candidate
            except ValueError:
                log.warning(
                    "[C3] Invalid IP in X-Forwarded-For header — using client_host fallback",
                    extra={"raw_fwd": fwd[:100], "client_host": client_host, "event": "invalid_forwarded_ip"},
                )
                audit_log.log(
                    event_type="invalid_forwarded_ip",
                    ip=client_host,
                    reason=f"X-Forwarded-For value '{fwd[:100]}' is not a valid IP address",
                )
    return client_host


def _bearer_ok(auth_header: str) -> bool:
    """[STEP21] True only for "Bearer <METRICS_TOKEN>".
    - fail-closed: an empty METRICS_TOKEN matches nothing (it used to let everyone in);
    - constant-time: both sides are hashed to the same length and compared with
      hmac.compare_digest, so the answer time says nothing about how much of a guess was right."""
    expected = settings.METRICS_TOKEN or ""
    if not expected or not auth_header.startswith("Bearer "):
        return False
    given = auth_header[len("Bearer "):]
    return hmac.compare_digest(hashlib.sha256(given.encode("utf-8", "surrogatepass")).digest(),
                               hashlib.sha256(expected.encode("utf-8", "surrogatepass")).digest())


def _check_metrics_auth(request: Request) -> None:
    auth = request.headers.get("Authorization", "")
    if not settings.METRICS_TOKEN:   # [STEP21] fail-closed (same answer as a wrong token)
        log.warning("[STEP21] /metrics or /admin access denied — METRICS_TOKEN is not set on the server",
                    extra={"event": "metrics_auth_denied"})
        raise HTTPException(status_code=403, detail="Metrics access requires Bearer token")
    if not auth.startswith("Bearer "):
        log.warning("[C4] /metrics access denied — missing Bearer token",
                    extra={"event": "metrics_auth_denied"})
        raise HTTPException(status_code=403, detail="Metrics access requires Bearer token")
    if not _bearer_ok(auth):
        log.warning("[C4] /metrics access denied — wrong Bearer token",
                    extra={"event": "metrics_auth_denied"})
        raise HTTPException(status_code=403, detail="Invalid metrics token")


_session_status_lookups: Dict[str, list] = defaultdict(list)


# ── Routes ─────────────────────────────────────────────────────────────────────

@app.get("/health")
async def health():
    sess_stats = sessions.stats()
    resp: dict = {
        "status":          "ok",
        "version":         "3.2.0",
        "active_sessions": await sessions.count(),
        "backend":         sess_stats["backend"],
        "ts":              int(time.time()),
    }
    if settings.TURN_URLS:
        resp["turn_status"] = dict(_turn_status)
        if any(v is False for v in _turn_status.values()):
            resp["turn_degraded"] = True
    return resp


@app.get("/ready")
async def ready():
    if sessions._store is None:
        return Response(
            content='{"ready":false,"reason":"session store not initialised"}',
            status_code=503,
            media_type="application/json",
        )
    if isinstance(sessions._store, _MemoryStore):
        count = await sessions._store.count()
        capacity_pct = count / MAX_MEMORY_SESSIONS * 100 if MAX_MEMORY_SESSIONS > 0 else 0
        if capacity_pct >= 80:
            log.warning(
                "[E3] /ready returning 503 — memory store over 80%% capacity",
                extra={"count": count, "max": MAX_MEMORY_SESSIONS, "pct": round(capacity_pct, 1)},
            )
            return Response(
                content=f'{{"ready":false,"reason":"memory store at {capacity_pct:.0f}% capacity"}}',
                status_code=503,
                media_type="application/json",
            )
    return {"ready": True, "backend": sessions.stats()["backend"]}


@app.get("/config.js")
async def config_js():
    backend_host = settings.CORS_FIRST_DOMAIN
    js_body = (
        f'window.__DROPKEY_CONFIG__ = {{'
        f' "backendHost": "{backend_host}",'
        f' "version": "3.2.0"'
        f' }};\n'
    )
    return Response(
        content=js_body,
        media_type="application/javascript",
        headers={
            "Cache-Control": "no-cache, must-revalidate",
            "Pragma": "no-cache",
        },
    )


@app.get("/metrics")
async def metrics(request: Request):
    _check_metrics_auth(request)
    m    = get_metrics()
    snap = m.snapshot(
        active_sessions=await sessions.count(),
        detailed=settings.METRICS_DETAILED,
    )
    snap.update(sessions.stats())
    return snap


@app.get("/metrics/prometheus")
async def metrics_prometheus(request: Request):
    _check_metrics_auth(request)
    m    = get_metrics()
    snap = m.snapshot(
        active_sessions=await sessions.count(),
        detailed=True,
    )
    snap.update(sessions.stats())

    lines = []

    def _add(name: str, help_text: str, type_: str, value, labels: dict = None):
        lines.append(f"# HELP {name} {help_text}")
        lines.append(f"# TYPE {name} {type_}")
        label_str = ""
        if labels:
            label_str = "{" + ",".join(f'{k}="{v}"' for k, v in labels.items()) + "}"
        lines.append(f"{name}{label_str} {value}")

    _add("dropkey_transfer_success_total",  "Total successful transfers", "counter", snap.get("transfer_success_total", 0))
    _add("dropkey_transfer_failure_total",  "Total failed transfers",     "counter", snap.get("transfer_failure_total", 0))
    _add("dropkey_chunk_retry_total",       "Total chunk retries",        "counter", snap.get("chunk_retry_total", 0))
    _add("dropkey_bytes_transferred_total", "Always 0: files go device to device, the server never sees their size", "counter", snap.get("bytes_transferred_total", 0))   # [STEP23]
    _add("dropkey_session_created_total",   "Total sessions created",     "counter", snap.get("session_created_total", 0))
    _add("dropkey_session_expired_total",   "Total sessions expired",     "counter", snap.get("session_expired_total", 0))
    _add("dropkey_active_sessions",         "Active sessions",            "gauge",   snap.get("active_sessions", 0))
    _add("dropkey_uptime_seconds",          "Server uptime in seconds",   "gauge",   snap.get("uptime_seconds", 0))

    lat = snap.get("latency_transfer_ms", {})
    for pct in ("p50", "p95", "p99"):
        val = lat.get(pct)
        if val is not None:
            _add("dropkey_transfer_latency_ms", "Rough ms from the first session-in-use signal to the first verified file", "gauge",   # [STEP23]
                 val, labels={"quantile": _QUANTILE_MAP.get(pct, pct)})

    return Response(
        content="\n".join(lines) + "\n",
        media_type="text/plain; version=0.0.4; charset=utf-8",
    )


@app.get("/admin/ping")
async def admin_ping(request: Request):
    ip = _ip(request)
    if not await _rate_ok(ip, "admin_ping", 30, 60):
        raise HTTPException(status_code=429, detail="Too many requests.")
    _check_metrics_auth(request)
    return {"authenticated": True, "ts": int(time.time())}


@app.post("/generate-key")
async def generate_key(request: Request):
    ip = _ip(request)
    if not await _rate_ok(ip, "gen", settings.RATE_LIMIT_KEY_GEN, 60):
        raise HTTPException(status_code=429, detail="Too many requests. Wait 60 seconds.")
    key     = await sessions.create_session(client_ip=ip)
    session = await sessions.get_session(key)
    get_metrics().record_session_created()
    now     = time.time()
    return {
        "key":             key,
        "expires_in":      settings.SESSION_TTL_SECONDS,
        "expires_at_utc":  session.expires_at,
        "server_time_utc": now,
        "key_length":      len(key),
        "ice_servers":     security.get_ice_servers(),
    }




@app.get("/ice-servers")
async def ice_servers_endpoint(request: Request):
    """Public endpoint — returns ICE server list for receivers."""
    return {"ice_servers": security.get_ice_servers()}

@app.get("/session-status/{key}")
async def session_status(key: str, request: Request):
    ip = _ip(request)
    if not await _rate_ok(ip, "session_status", 10, 60):
        raise HTTPException(status_code=429, detail="Too many requests.")
    if not security.validate_key(key):
        log.debug("[FIX 2a] session-status: invalid key format",
                  extra={"event": "session_status_invalid_key", "key_prefix": key[:4]})
        raise HTTPException(status_code=400, detail="Invalid key format")

    key_prefix = key[:4] + "****"
    now = time.time()
    _session_status_lookups[ip] = [t for t in _session_status_lookups[ip] if now - t < 60]
    _session_status_lookups[ip].append(now)
    lookup_count = len(_session_status_lookups[ip])

    if lookup_count > 5:
        audit_log.log(
            event_type="session_status_enumeration_attempt",
            ip=ip,
            reason=f"{lookup_count} /session-status lookups from same IP in 60s",
            extra={"key_prefix": key_prefix, "lookup_count": lookup_count},
        )
        log.warning("[FIX 2a] Possible session-key enumeration attempt",
                    extra={"event": "session_status_enumeration", "ip": ip,
                           "lookup_count": lookup_count, "key_prefix": key_prefix})
        # [FIX-P2] Active 429 blocking after enumeration threshold — previously
        # only logged, now returns 429 to prevent brute-force key scanning.
        if lookup_count > 10:
            raise HTTPException(status_code=429, detail="Too many session lookups. Wait 60 seconds.")

    session = await sessions.get_session(key)
    if session is None:
        return {"found": False}

    peers_connected = 0
    if sessions._ws.get(key, "sender") is not None:
        peers_connected += 1
    if sessions._ws.get(key, "receiver") is not None:
        peers_connected += 1

    result: dict = {
        "found":              True,
        "key_prefix":         key_prefix,
        "expires_in_seconds": max(0, int(session.expires_at - time.time())),
        "peers_connected":    peers_connected,
    }
    if hasattr(session, "created_at") and session.created_at:
        result["created_at"] = session.created_at
    return result


@app.websocket("/ws/{key}/{role}")
async def ws_endpoint(websocket: WebSocket, key: str, role: str):
    if role not in ("sender", "receiver"):
        await websocket.close(code=4000, reason="Invalid role")
        return
    if not security.validate_key(key):
        await websocket.close(code=4001, reason="Invalid key format")
        return
    ip = _ip(websocket)
    if not await _rate_ok(ip, "ws", settings.RATE_LIMIT_WS, 60):
        await websocket.close(code=4029, reason="Too many connections")
        return
    rid = str(uuid.uuid4())[:8]
    set_request_id(rid)
    # [STEP22a] The page sends its per-device secret as a WebSocket subprotocol ("dk.sk.<secret>", next to "dk.v1")
    # instead of ?sk= in the URL: URLs end up in access logs and browser tools, this header does not. The server
    # picks "dk.v1" (a browser drops the socket if the server picks none of the offered names, and the secret must
    # never be echoed back). Pages that offer nothing (older tabs, the status probe) are accepted as before.
    offered  = [p for p in (websocket.scope.get("subprotocols") or []) if isinstance(p, str)]
    sk_proto = next((p[len("dk.sk."):] for p in offered if p.startswith("dk.sk.")), None)
    await websocket.accept(subprotocol="dk.v1" if "dk.v1" in offered else None)
    log.info("WebSocket accepted", extra={"rid": rid, "role": role,
                                          "key": key[:4]+"****", "ip": ip})
    try:
        await signaling.handle(websocket, key, role, rid, sk=sk_proto)   # [STEP22a]
    except WebSocketDisconnect as e:
        log.info("WebSocket disconnected", extra={"rid": rid, "code": e.code})
    except Exception as e:
        log.error("WebSocket unexpected error", extra={"rid": rid, "error": str(e)},
                  exc_info=True)
    finally:
        log.info("WebSocket handler done", extra={"rid": rid})


# ── [SSE] Live Log Viewer — /admin/logs ───────────────────────────────────────
_log_subscribers: list = []


class _SSELogHandler(logging.Handler):
    def emit(self, record: logging.LogRecord) -> None:
        import json as _json
        skip = {"name","msg","args","levelname","levelno","pathname","filename",
                "module","exc_info","exc_text","stack_info","lineno","funcName",
                "created","msecs","relativeCreated","thread","threadName",
                "processName","process","message","taskName"}
        extra = {k: v for k, v in record.__dict__.items()
                 if k not in skip and not k.startswith("_")
                 and isinstance(v, (str, int, float, bool, type(None)))}
        payload = _json.dumps({
            "ts": record.created, "level": record.levelname,
            "logger": record.name, "msg": record.getMessage(), "extra": extra,
        }, ensure_ascii=False)
        for q in list(_log_subscribers):
            try:
                q.put_nowait(payload)
            except Exception:
                pass


_sse_handler = _SSELogHandler()
_sse_handler.setLevel(logging.DEBUG)
_sse_handler._sse_marker = True
_dk_logger = logging.getLogger("dropkey")
if not any(getattr(h, "_sse_marker", False) for h in _dk_logger.handlers):
    _dk_logger.addHandler(_sse_handler)


@app.get("/admin/logs")
async def admin_logs(request: Request):
    """
    [SSE] Real-time log stream.
    [C-4] Auth: Authorization: Bearer <METRICS_TOKEN> header ONLY.
          The ?token= query param is removed — tokens in URLs appear in server
          logs, proxy access logs, and browser history.
    [H-2] Rate limited to 5 SSE connections per IP per minute.
    """
    ip = _ip(request)

    # [H-2] Rate limit: 5 SSE connections per IP per minute
    if not await _rate_ok(ip, "admin_logs", 5, 60):
        raise HTTPException(status_code=429, detail="Too many requests.")

    # [C-4] Bearer-only auth — ?token= query param is no longer accepted
    # [STEP21] always checked (no token set = closed), constant-time compare
    if not _bearer_ok(request.headers.get("Authorization", "")):
        log.warning(
            "[C-4] /admin/logs access denied — missing or invalid Bearer token",
            extra={"event": "sse_auth_denied", "ip": ip},
        )
        raise HTTPException(status_code=403, detail="Invalid or missing Bearer token")

    from fastapi.responses import StreamingResponse
    q: asyncio.Queue = asyncio.Queue(maxsize=200)
    _log_subscribers.append(q)
    log.info("/admin/logs SSE client connected",
             extra={"event": "sse_client_connected", "total_clients": len(_log_subscribers)})

    async def _event_stream():
        try:
            while True:
                if await request.is_disconnected():
                    break
                try:
                    data = await asyncio.wait_for(q.get(), timeout=15.0)
                    yield f"data: {data}\n\n"
                except asyncio.TimeoutError:
                    yield ": heartbeat\n\n"
        finally:
            try:
                _log_subscribers.remove(q)
            except ValueError:
                pass

    return StreamingResponse(_event_stream(), media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no",
                 "Connection": "keep-alive"})
