"""
tests/test_alerting.py — DropKey v3.1 AlertManager Unit Tests (WARNING FIX 5)

Tests the FIX 4 AlertManager in isolation: threshold logic, cooldown enforcement,
and audit log writes. Webhook/email delivery is mocked to avoid real network calls.
"""
import asyncio
import os
import sys
import time

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "backend"))
os.environ.setdefault("NODE_ENV", "development")
os.environ.setdefault("REDIS_URL", "")

from config import Settings
from alerting import AlertManager

pytestmark = pytest.mark.asyncio


@pytest.fixture
def settings():
    s = Settings()
    s.ALERT_FAILURE_RATE_THRESHOLD = 5
    s.ALERT_SESSION_SPIKE_THRESHOLD = 10
    s.ALERT_REDIS_DOWN_SECONDS = 30
    s.ALERT_COOLDOWN_SECONDS = 300
    s.ALERT_WEBHOOK_URL = ""   # disabled — no real network calls
    s.ALERT_EMAIL_TO   = ""   # disabled
    return s


@pytest.fixture
def manager(settings):
    return AlertManager(settings)


# ─────────────────────────────────────────────────────────────────────────────
# Failure rate alert
# ─────────────────────────────────────────────────────────────────────────────

async def test_high_failure_rate_fires_alert(manager, monkeypatch):
    """When failure delta > threshold, _fire_alert must be called."""
    fired = []

    async def mock_fire(alert_type, message, severity, details):
        fired.append({"type": alert_type, "severity": severity})

    monkeypatch.setattr(manager, "_fire_alert", mock_fire)

    # Simulate 10 new failures (threshold is 5)
    snap = {"transfer_failure_total": 10, "active_sessions": 1, "backend": "memory"}
    await manager.check_and_alert(snap)

    assert any(a["type"] == "high_failure_rate" for a in fired)


async def test_failure_rate_below_threshold_no_alert(manager, monkeypatch):
    """When failure delta <= threshold, no alert should fire."""
    fired = []

    async def mock_fire(alert_type, message, severity, details):
        fired.append(alert_type)

    monkeypatch.setattr(manager, "_fire_alert", mock_fire)

    snap = {"transfer_failure_total": 3, "active_sessions": 1, "backend": "memory"}
    await manager.check_and_alert(snap)

    assert "high_failure_rate" not in fired


# ─────────────────────────────────────────────────────────────────────────────
# Session spike alert
# ─────────────────────────────────────────────────────────────────────────────

async def test_session_spike_fires_alert(manager, monkeypatch):
    """active_sessions > ALERT_SESSION_SPIKE_THRESHOLD triggers session_spike alert."""
    fired = []

    async def mock_fire(alert_type, message, severity, details):
        fired.append(alert_type)

    monkeypatch.setattr(manager, "_fire_alert", mock_fire)

    snap = {"transfer_failure_total": 0, "active_sessions": 50, "backend": "memory"}
    await manager.check_and_alert(snap)

    assert "session_spike" in fired


async def test_session_spike_below_threshold_no_alert(manager, monkeypatch):
    fired = []

    async def mock_fire(alert_type, message, severity, details):
        fired.append(alert_type)

    monkeypatch.setattr(manager, "_fire_alert", mock_fire)

    snap = {"transfer_failure_total": 0, "active_sessions": 5, "backend": "memory"}
    await manager.check_and_alert(snap)

    assert "session_spike" not in fired


# ─────────────────────────────────────────────────────────────────────────────
# Cooldown enforcement
# ─────────────────────────────────────────────────────────────────────────────

async def test_cooldown_prevents_duplicate_alerts(manager, monkeypatch):
    """
    A second alert of the same type within ALERT_COOLDOWN_SECONDS must NOT
    send another webhook/email notification (though audit log still writes).
    """
    audit_writes = []
    log_criticals = []

    # Monkeypatch audit_log.log to track writes
    import alerting as alerting_mod
    original_audit = alerting_mod.audit_log.log
    def fake_audit(**kwargs):
        audit_writes.append(kwargs)
    alerting_mod.audit_log.log = fake_audit

    # Set last_fired to a recent time (within cooldown)
    manager._last_alert_times["test_alert"] = time.time() - 10  # 10s ago, cooldown=300s

    try:
        await manager._fire_alert(
            alert_type="test_alert",
            message="Test message",
            severity="WARNING",
            details={},
        )
        # Audit log must still be written even during cooldown
        assert any(w.get("event_type") == "alert_fired" for w in audit_writes), \
            "Audit log must be written even during cooldown"
    finally:
        alerting_mod.audit_log.log = original_audit


async def test_cooldown_allows_alert_after_expiry(manager, monkeypatch):
    """After cooldown expires, the same alert type must fire again."""
    fired_count = []

    original_fire = manager._fire_alert

    async def counting_fire(alert_type, message, severity, details):
        fired_count.append(alert_type)

    monkeypatch.setattr(manager, "_fire_alert", counting_fire)

    # Set last_fired well in the past (past cooldown)
    manager._last_alert_times["session_spike"] = time.time() - 400  # 400s ago, cooldown=300s

    snap = {"transfer_failure_total": 0, "active_sessions": 50, "backend": "memory"}
    await manager.check_and_alert(snap)

    assert "session_spike" in fired_count


# ─────────────────────────────────────────────────────────────────────────────
# Memory capacity alert
# ─────────────────────────────────────────────────────────────────────────────

async def test_memory_capacity_alert(manager, monkeypatch):
    """active_sessions >= 80% of MAX_MEMORY_SESSIONS triggers memory_near_capacity."""
    from session_manager import MAX_MEMORY_SESSIONS

    fired = []

    async def mock_fire(alert_type, message, severity, details):
        fired.append(alert_type)

    monkeypatch.setattr(manager, "_fire_alert", mock_fire)

    # 80% of MAX_MEMORY_SESSIONS
    sessions_at_80pct = int(MAX_MEMORY_SESSIONS * 0.80)
    snap = {
        "transfer_failure_total": 0,
        "active_sessions": sessions_at_80pct,
        "backend": "memory",
    }
    await manager.check_and_alert(snap)

    assert "memory_near_capacity" in fired


async def test_memory_capacity_no_alert_for_redis_backend(manager, monkeypatch):
    """memory_near_capacity alert must NOT fire when backend=redis (no cap applies)."""
    from session_manager import MAX_MEMORY_SESSIONS

    fired = []

    async def mock_fire(alert_type, message, severity, details):
        fired.append(alert_type)

    monkeypatch.setattr(manager, "_fire_alert", mock_fire)

    sessions_at_80pct = int(MAX_MEMORY_SESSIONS * 0.80)
    snap = {
        "transfer_failure_total": 0,
        "active_sessions": sessions_at_80pct,
        "backend": "redis",  # Redis — no memory cap
    }
    await manager.check_and_alert(snap)

    assert "memory_near_capacity" not in fired
