"""
tests/test_api.py — DropKey v3.1 FastAPI Endpoint Tests (WARNING FIX 5)

WARNING FIX 5: No tests existed. This suite covers all critical API paths:
  - Health / readiness probes
  - Key generation + rate limiting
  - Metrics auth
  - WebSocket role / key validation
  - Session status endpoint (FIX 2a)
  - Config.js endpoint (FIX 3)
  - Admin ping auth (WARNING FIX 1)

Run with:
  cd backend
  pip install httpx pytest pytest-asyncio
  pytest ../tests/test_api.py -v

The tests use httpx.AsyncClient with the FastAPI app directly (no network).
All tests are async and use pytest-asyncio.
"""
import os
import sys
import time

import pytest
import pytest_asyncio
from httpx import AsyncClient, ASGITransport

# ── Make sure backend/ is on the path when running from project root ─────────
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "backend"))

# Set minimal env before importing the app so Settings.validate() passes
os.environ.setdefault("NODE_ENV", "development")   # skip production-only checks
os.environ.setdefault("REDIS_URL",  "")             # run in memory mode
os.environ.setdefault("CORS_ORIGINS", "http://localhost")

from main import app   # noqa: E402 — must come after env setup


# ── Pytest-asyncio configuration ──────────────────────────────────────────────
pytestmark = pytest.mark.asyncio


@pytest.fixture(autouse=True)
def _fresh_rate_limits():
    """[STEP25] The in-process rate limiters are module-level state: without this, earlier tests use up the
    allowance of later ones, and the result depends on the order the tests run in."""
    import main as _m
    _m._buckets.clear(); _m._session_status_lookups.clear()
    yield
    _m._buckets.clear(); _m._session_status_lookups.clear()


@pytest_asyncio.fixture
async def client():
    """Async HTTP client wired directly to the FastAPI app (no real server).
    [STEP25] ASGITransport does not run the app's lifespan (startup: session store, metrics), so it is run here:
    every test gets a freshly started app."""
    async with app.router.lifespan_context(app):
        async with AsyncClient(
            transport=ASGITransport(app=app),
            base_url="http://testserver",
        ) as c:
            yield c


# ─────────────────────────────────────────────────────────────────────────────
# Health / Readiness
# ─────────────────────────────────────────────────────────────────────────────

async def test_health_returns_ok(client):
    """GET /health → HTTP 200 with status=ok."""
    resp = await client.get("/health")
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "ok"
    assert "version" in body
    assert "active_sessions" in body
    assert "ts" in body


async def test_health_returns_x_request_id(client):
    """[E1] Every response must include X-Request-ID header."""
    resp = await client.get("/health")
    assert "x-request-id" in resp.headers


async def test_ready_returns_ok(client):
    """GET /ready → HTTP 200 with ready=true in memory mode."""
    resp = await client.get("/ready")
    assert resp.status_code == 200
    body = resp.json()
    assert body["ready"] is True


# ─────────────────────────────────────────────────────────────────────────────
# Key generation
# ─────────────────────────────────────────────────────────────────────────────

async def test_generate_key_returns_valid_key(client):
    """POST /generate-key → returns a valid key with expected fields."""
    resp = await client.post("/generate-key")
    assert resp.status_code == 200
    body = resp.json()
    assert "key" in body
    assert "expires_in" in body
    assert "ice_servers" in body
    # Key must match character set: A-H J-N P-Z 2-9 (Crockford Base32-ish)
    import re
    key = body["key"]
    assert re.match(r"^[A-HJ-NP-Z2-9]+$", key), f"Key has unexpected characters: {key}"
    assert len(key) == int(os.environ.get("KEY_LENGTH", "12"))


async def test_generate_key_rate_limit(client):
    """POST /generate-key → 6th request from same IP within 1 minute → 429."""
    # Default RATE_LIMIT_KEY_GEN is 5
    limit = int(os.environ.get("RATE_LIMIT_KEY_GEN", "5"))
    for _ in range(limit):
        r = await client.post("/generate-key")
        # All within the limit should succeed
        assert r.status_code == 200, f"Expected 200, got {r.status_code}"
    # One more should be rate-limited
    r = await client.post("/generate-key")
    assert r.status_code == 429, f"Expected 429 after {limit} requests, got {r.status_code}"


# ─────────────────────────────────────────────────────────────────────────────
# Metrics auth [C4]
# ─────────────────────────────────────────────────────────────────────────────

async def test_metrics_no_token_configured_is_closed(client):
    """
    [STEP21] /metrics with no METRICS_TOKEN configured → HTTP 403 (fail-closed),
    with or without an Authorization header.
    """
    from main import settings as s
    original = s.METRICS_TOKEN
    try:
        s.METRICS_TOKEN = ""
        assert (await client.get("/metrics")).status_code == 403
        assert (await client.get("/metrics", headers={"Authorization": "Bearer "})).status_code == 403
    finally:
        s.METRICS_TOKEN = original


async def test_metrics_requires_token_if_configured(client):
    """
    [C4] When METRICS_TOKEN is set, /metrics must reject requests without Bearer token.
    Because Settings is a class (not a singleton), we patch the attribute directly.
    """
    from main import settings as s
    original = s.METRICS_TOKEN
    try:
        s.METRICS_TOKEN = "test-secret-token-abc123"
        # No auth header → 403
        resp = await client.get("/metrics")
        assert resp.status_code == 403, f"Expected 403, got {resp.status_code}"
        # Wrong token → 403
        resp2 = await client.get("/metrics", headers={"Authorization": "Bearer wrongtoken"})
        assert resp2.status_code == 403
        # Correct token → 200
        resp3 = await client.get("/metrics", headers={"Authorization": "Bearer test-secret-token-abc123"})
        assert resp3.status_code == 200
    finally:
        s.METRICS_TOKEN = original


async def test_metrics_prometheus_format(client):
    """[E4] /metrics/prometheus returns Prometheus text-format content."""
    from main import settings as s
    original = s.METRICS_TOKEN
    s.METRICS_TOKEN = "test-prom-token-abc123"   # [STEP21] no token set = closed, so the test signs in
    try:
        resp = await client.get("/metrics/prometheus", headers={"Authorization": "Bearer test-prom-token-abc123"})
    finally:
        s.METRICS_TOKEN = original
    assert resp.status_code == 200
    assert "text/plain" in resp.headers["content-type"]
    body = resp.text
    assert "# HELP dropkey_active_sessions" in body
    assert "# TYPE dropkey_active_sessions gauge" in body


# ─────────────────────────────────────────────────────────────────────────────
# WebSocket validation
# ─────────────────────────────────────────────────────────────────────────────

async def test_invalid_ws_role_rejected(client):
    """
    WebSocket /ws/{key}/{role} with an invalid role must be rejected immediately.
    We expect the server to close the connection (status code != 101 or close code 4000).
    """
    # Generate a valid key first
    key_resp = await client.post("/generate-key")
    key = key_resp.json()["key"]

    # httpx doesn't speak WebSocket — use a raw upgrade request to confirm rejection
    resp = await client.get(
        f"/ws/{key}/hacker",
        headers={
            "Connection": "Upgrade",
            "Upgrade": "websocket",
            "Sec-WebSocket-Key": "dGhlIHNhbXBsZSBub25jZQ==",
            "Sec-WebSocket-Version": "13",
        },
    )
    # FastAPI rejects invalid roles before the upgrade, returning 403 or closing immediately
    # A 403 or any non-101 status is correct behaviour here
    assert resp.status_code != 101, "Server should not accept WebSocket with invalid role"


async def test_invalid_key_format_rejected(client):
    """
    WebSocket /ws/{key}/{role} with a malformed key (wrong chars/length) → rejected.
    """
    bad_key = "000000000000"  # Contains '0' which is not in the key charset
    resp = await client.get(
        f"/ws/{bad_key}/sender",
        headers={
            "Connection": "Upgrade",
            "Upgrade": "websocket",
            "Sec-WebSocket-Key": "dGhlIHNhbXBsZSBub25jZQ==",
            "Sec-WebSocket-Version": "13",
        },
    )
    assert resp.status_code != 101, "Server should not accept WebSocket with invalid key format"


# ─────────────────────────────────────────────────────────────────────────────
# Session status endpoint [FIX 2a]
# ─────────────────────────────────────────────────────────────────────────────

async def test_session_status_not_found(client):
    """GET /session-status/{key} with a valid-format but nonexistent key → found=false."""
    # Generate a key that matches format but doesn't exist in store
    # Use a key with correct length and charset but not created
    key = "A" * int(os.environ.get("KEY_LENGTH", "12"))
    resp = await client.get(f"/session-status/{key}")
    assert resp.status_code == 200
    assert resp.json()["found"] is False


async def test_session_status_invalid_key_format(client):
    """GET /session-status/{key} with invalid format → HTTP 400."""
    resp = await client.get("/session-status/tooshort")
    assert resp.status_code == 400


async def test_session_status_found(client):
    """GET /session-status/{key} for a freshly created session → found=true with metadata."""
    # Create a real session
    key_resp = await client.post("/generate-key")
    assert key_resp.status_code == 200
    key = key_resp.json()["key"]

    resp = await client.get(f"/session-status/{key}")
    assert resp.status_code == 200
    body = resp.json()
    assert body["found"] is True
    assert body["key_prefix"].endswith("****")
    assert body["key_prefix"][:4] == key[:4]
    assert "expires_in_seconds" in body
    assert body["expires_in_seconds"] > 0
    assert "peers_connected" in body
    assert isinstance(body["peers_connected"], int)
    # Verify full key is NOT returned
    assert key not in str(body)


async def test_session_status_rate_limit(client):
    """GET /session-status/{key} → rate-limited at 10 per IP per minute."""
    key = "A" * int(os.environ.get("KEY_LENGTH", "12"))
    limit = 10
    for i in range(limit):
        r = await client.get(f"/session-status/{key}")
        assert r.status_code in (200, 400), f"Unexpected status {r.status_code} on call {i+1}"
    # The 11th call should be rate-limited
    r = await client.get(f"/session-status/{key}")
    assert r.status_code == 429, f"Expected 429 after {limit} requests, got {r.status_code}"


# ─────────────────────────────────────────────────────────────────────────────
# Config.js endpoint [FIX 3]
# ─────────────────────────────────────────────────────────────────────────────

async def test_config_js_returns_javascript(client):
    """GET /config.js → JavaScript snippet with window.__DROPKEY_CONFIG__."""
    resp = await client.get("/config.js")
    assert resp.status_code == 200
    assert "application/javascript" in resp.headers["content-type"]
    body = resp.text
    assert "window.__DROPKEY_CONFIG__" in body
    assert "backendHost" in body


async def test_config_js_no_cache(client):
    """GET /config.js → must have no-cache headers."""
    resp = await client.get("/config.js")
    cc = resp.headers.get("cache-control", "").lower()
    assert "no-cache" in cc, f"Expected no-cache in Cache-Control, got: {cc}"


async def test_config_js_domain_from_cors(client):
    """GET /config.js backendHost is derived from CORS_ORIGINS (strips protocol)."""
    from main import settings as s
    original = s.CORS_ORIGINS_RAW
    try:
        s.CORS_ORIGINS_RAW = "https://dropkey.example.com"
        resp = await client.get("/config.js")
        body = resp.text
        # backendHost should be the domain without protocol
        assert "dropkey.example.com" in body
        assert "https://" not in body.split("backendHost")[1].split(",")[0]
    finally:
        s.CORS_ORIGINS_RAW = original


# ─────────────────────────────────────────────────────────────────────────────
# Admin ping [WARNING FIX 1]
# ─────────────────────────────────────────────────────────────────────────────

async def test_admin_ping_no_token_configured(client):
    """[STEP21] GET /admin/ping with no METRICS_TOKEN set → HTTP 403 (fail-closed)."""
    from main import settings as s
    original = s.METRICS_TOKEN
    try:
        s.METRICS_TOKEN = ""
        resp = await client.get("/admin/ping")
        assert resp.status_code == 403
    finally:
        s.METRICS_TOKEN = original


async def test_admin_ping_requires_token_when_configured(client):
    """[WARNING FIX 1] GET /admin/ping with token configured → 403 without auth."""
    from main import settings as s
    original = s.METRICS_TOKEN
    try:
        s.METRICS_TOKEN = "secure-ping-token-xyz"
        # No auth → 403
        resp = await client.get("/admin/ping")
        assert resp.status_code == 403
        # Correct token → 200
        resp2 = await client.get(
            "/admin/ping",
            headers={"Authorization": "Bearer secure-ping-token-xyz"},
        )
        assert resp2.status_code == 200
        assert resp2.json()["authenticated"] is True
        assert "ts" in resp2.json()
    finally:
        s.METRICS_TOKEN = original


async def test_admin_ping_rate_limit(client):
    """[WARNING FIX 1] GET /admin/ping → rate-limited at 30 per IP per minute."""
    limit = 30
    for i in range(limit):
        r = await client.get("/admin/ping")
        assert r.status_code in (200, 403), f"Unexpected status {r.status_code} on call {i+1}"
    r = await client.get("/admin/ping")
    assert r.status_code == 429, f"Expected 429 after {limit} requests, got {r.status_code}"


# ─────────────────────────────────────────────────────────────────────────────
# Miscellaneous security / header checks
# ─────────────────────────────────────────────────────────────────────────────

async def test_generate_key_returns_ice_servers(client):
    """POST /generate-key → ice_servers list is present and non-empty."""
    resp = await client.post("/generate-key")
    body = resp.json()
    assert isinstance(body.get("ice_servers"), list)
    assert len(body["ice_servers"]) > 0


async def test_health_does_not_expose_secrets(client):
    """GET /health → must not leak METRICS_TOKEN or any secret value."""
    from main import settings as s
    s.METRICS_TOKEN = "super-secret-health-test"
    try:
        resp = await client.get("/health")
        body = resp.text
        assert "super-secret-health-test" not in body
    finally:
        s.METRICS_TOKEN = ""


async def test_session_status_does_not_return_full_key(client):
    """
    [FIX 2a] session-status must NEVER return the full session key — only key_prefix.
    This is the critical privacy requirement of the endpoint.
    """
    key_resp = await client.post("/generate-key")
    key = key_resp.json()["key"]

    resp = await client.get(f"/session-status/{key}")
    body = resp.json()

    # The full key must not appear anywhere in the response
    assert key not in str(body), "Full key was leaked in session-status response!"
    # key_prefix must be truncated
    prefix = body.get("key_prefix", "")
    assert prefix.endswith("****")
    assert len(prefix) < len(key)
