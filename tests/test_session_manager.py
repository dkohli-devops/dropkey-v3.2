"""
tests/test_session_manager.py — DropKey v3.1 Session Manager Tests (WARNING FIX 5)

Tests the in-memory session store without Redis. Covers creation, expiry,
collision handling, capacity limits, and resume-point logic.
"""
import asyncio
import os
import sys
import time

import pytest
import pytest_asyncio

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "backend"))
os.environ.setdefault("NODE_ENV", "development")
os.environ.setdefault("REDIS_URL", "")
os.environ.setdefault("MAX_MEMORY_SESSIONS", "100")

from config import Settings
from session_manager import SessionManager, SessionStoreFullError, MAX_MEMORY_SESSIONS

pytestmark = pytest.mark.asyncio


@pytest_asyncio.fixture
async def mgr():
    """Fresh in-memory SessionManager for each test."""
    s = Settings()
    m = SessionManager(s)
    await m.startup()
    yield m
    await m.shutdown()


# ─────────────────────────────────────────────────────────────────────────────
# Session creation
# ─────────────────────────────────────────────────────────────────────────────

async def test_create_session_returns_key(mgr):
    key = await mgr.create_session(client_ip="127.0.0.1")
    assert key is not None
    assert len(key) == int(os.environ.get("KEY_LENGTH", "12"))


async def test_created_session_is_retrievable(mgr):
    key = await mgr.create_session(client_ip="127.0.0.1")
    session = await mgr.get_session(key)
    assert session is not None
    assert session.key == key


async def test_session_has_expiry(mgr):
    key = await mgr.create_session(client_ip="127.0.0.1")
    session = await mgr.get_session(key)
    assert session.expires_at > time.time()


async def test_session_count_increments(mgr):
    initial = await mgr.count()
    await mgr.create_session(client_ip="127.0.0.1")
    after = await mgr.count()
    assert after == initial + 1


async def test_multiple_sessions_independent(mgr):
    key1 = await mgr.create_session(client_ip="10.0.0.1")
    key2 = await mgr.create_session(client_ip="10.0.0.2")
    assert key1 != key2
    s1 = await mgr.get_session(key1)
    s2 = await mgr.get_session(key2)
    assert s1.key != s2.key


# ─────────────────────────────────────────────────────────────────────────────
# Expiry
# ─────────────────────────────────────────────────────────────────────────────

async def test_expired_session_returns_none(mgr):
    """A session whose expires_at is in the past must return None."""
    key = await mgr.create_session(client_ip="127.0.0.1")
    session = await mgr.get_session(key)
    # Force expiry by backdating
    session.expires_at = time.time() - 1
    await mgr._store.save(session)

    result = await mgr.get_session(key)
    assert result is None


# ─────────────────────────────────────────────────────────────────────────────
# Non-existent keys
# ─────────────────────────────────────────────────────────────────────────────

async def test_get_nonexistent_session_returns_none(mgr):
    result = await mgr.get_session("AAAAAAAAAAAA")
    assert result is None


# ─────────────────────────────────────────────────────────────────────────────
# Stats
# ─────────────────────────────────────────────────────────────────────────────

async def test_stats_returns_backend_field(mgr):
    stats = mgr.stats()
    assert "backend" in stats
    assert stats["backend"] == "memory"


# ─────────────────────────────────────────────────────────────────────────────
# Resume point
# ─────────────────────────────────────────────────────────────────────────────

async def test_resume_point_default(mgr):
    key = await mgr.create_session(client_ip="127.0.0.1")
    session = await mgr.get_session(key)
    rp = session.resume_point()
    assert rp["file_index"] == 0
    assert rp["chunk_index"] == 0


# ─────────────────────────────────────────────────────────────────────────────
# [W8] Memory store capacity cap
# ─────────────────────────────────────────────────────────────────────────────

async def test_memory_store_full_raises_503(mgr):
    """
    [W8] When the memory store hits MAX_MEMORY_SESSIONS, further creates
    must raise HTTP 503 (SessionStoreFullError caught in create_session).
    """
    from fastapi import HTTPException

    # Fill the store up to the cap
    cap = MAX_MEMORY_SESSIONS
    created = 0
    for _ in range(cap):
        try:
            await mgr.create_session(client_ip="127.0.0.1")
            created += 1
        except HTTPException as e:
            if e.status_code == 503:
                break  # Hit the cap — that's fine

    # If we filled it completely, the next one must fail with 503
    if created == cap:
        with pytest.raises(HTTPException) as exc_info:
            await mgr.create_session(client_ip="127.0.0.1")
        assert exc_info.value.status_code == 503


# ─────────────────────────────────────────────────────────────────────────────
# [OTK] One-Time Key tests
# ─────────────────────────────────────────────────────────────────────────────

async def test_first_receiver_consumes_key(mgr):
    """First receiver sets key_consumed=True on the session."""
    from unittest.mock import MagicMock
    key = await mgr.create_session(client_ip="10.0.0.1")
    ws_sender   = MagicMock()
    ws_receiver = MagicMock()
    await mgr.add_peer(key, "sender",   ws_sender)
    await mgr.add_peer(key, "receiver", ws_receiver)
    session = await mgr.get_session(key)
    assert session.key_consumed is True


async def test_second_receiver_blocked_when_one_time_key_enabled(mgr):
    """Second new receiver must raise KeyAlreadyUsedError when ONE_TIME_KEY=True."""
    import os
    os.environ["ONE_TIME_KEY"] = "true"
    from unittest.mock import MagicMock
    from session_manager import KeyAlreadyUsedError
    from config import Settings
    s = Settings()
    # Force ONE_TIME_KEY on this manager
    mgr._s = s
    mgr._s.__class__.ONE_TIME_KEY = property(lambda self: True)

    key = await mgr.create_session(client_ip="10.0.0.2")
    ws_s  = MagicMock()
    ws_r1 = MagicMock()
    ws_r2 = MagicMock()
    await mgr.add_peer(key, "sender",   ws_s)
    await mgr.add_peer(key, "receiver", ws_r1)   # first receiver OK

    # Clear the ws registry to simulate r1 disconnected, r2 is a NEW receiver
    mgr._ws.clear(key, "receiver")
    import pytest
    with pytest.raises(KeyAlreadyUsedError):
        await mgr.add_peer(key, "receiver", ws_r2)  # should be blocked


async def test_sender_never_blocked_by_one_time_key(mgr):
    """Sender reconnects must never be blocked by OTK logic."""
    from unittest.mock import MagicMock
    key = await mgr.create_session(client_ip="10.0.0.3")
    ws_s1 = MagicMock()
    ws_s2 = MagicMock()
    ws_r  = MagicMock()
    await mgr.add_peer(key, "sender",   ws_s1)
    await mgr.add_peer(key, "receiver", ws_r)
    # Sender reconnects — should never raise
    ok, err = await mgr.add_peer(key, "sender", ws_s2)
    assert ok is True


async def test_receiver_reconnect_allowed_after_key_consumed(mgr):
    """
    [FIX-P0] OTK reconnect edge case: if the SAME receiver's WS handle is
    still registered (e.g. brief disconnect/reconnect while ws handle exists),
    add_peer must treat it as a reconnect and NOT raise KeyAlreadyUsedError,
    even though key_consumed=True.

    This covers the scenario where sender disconnects + reconnects after
    receiver already set key_consumed, which previously could cause a false
    block on the legitimate receiver reconnect.
    """
    from unittest.mock import MagicMock
    from session_manager import KeyAlreadyUsedError

    key  = await mgr.create_session(client_ip="10.0.0.4")
    ws_s = MagicMock()
    ws_r = MagicMock()
    await mgr.add_peer(key, "sender",   ws_s)
    await mgr.add_peer(key, "receiver", ws_r)   # key_consumed → True

    session = await mgr.get_session(key)
    assert session.key_consumed is True

    # Receiver WS handle still registered — this is a reconnect, NOT a new receiver
    # Must NOT raise KeyAlreadyUsedError
    ws_r2 = MagicMock()
    try:
        ok, err = await mgr.add_peer(key, "receiver", ws_r2)
        # If receiver ws was still registered, reconnect increments counter
        session2 = await mgr.get_session(key)
        assert session2.receiver_reconnects >= 1, (
            "Expected receiver_reconnects >= 1 for a legitimate reconnect"
        )
    except KeyAlreadyUsedError:
        pytest.fail(
            "KeyAlreadyUsedError raised for a legitimate receiver reconnect "
            "while the ws handle was still registered — this is the OTK reconnect bug."
        )


async def test_receiver_blocked_after_ws_cleared_key_consumed(mgr):
    """
    [FIX-P0] After receiver ws handle is cleared (real disconnect) and
    key_consumed=True, a completely new receiver must be blocked.
    """
    from unittest.mock import MagicMock
    from session_manager import KeyAlreadyUsedError

    key  = await mgr.create_session(client_ip="10.0.0.5")
    ws_s = MagicMock()
    ws_r = MagicMock()
    await mgr.add_peer(key, "sender",   ws_s)
    await mgr.add_peer(key, "receiver", ws_r)   # key_consumed → True

    # Simulate receiver fully disconnected — ws handle cleared
    mgr._ws.clear(key, "receiver")

    ws_r_new = MagicMock()
    with pytest.raises(KeyAlreadyUsedError):
        await mgr.add_peer(key, "receiver", ws_r_new)   # must be blocked
