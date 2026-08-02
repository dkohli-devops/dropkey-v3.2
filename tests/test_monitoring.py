"""
tests/test_monitoring.py — DropKey v3.2 Metrics Unit Tests

Tests the Metrics class, _Reservoir sampler, and snapshot() output
in full isolation — no FastAPI app, no Redis, no network.

Coverage:
  - Counter increments (session_created, transfer_complete, transfer_failed,
    chunk_retry, connect_latency, session_expired)
  - snapshot() with detailed=False  — business fields must be absent
  - snapshot() with detailed=True   — business fields must be present
  - Rolling window eviction          — old events pruned from window
  - _Reservoir percentile computation
  - _Reservoir empty state           — all percentiles return None
  - init_metrics() / get_metrics()   singleton lifecycle
"""
import os
import sys
import time

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "backend"))
os.environ.setdefault("NODE_ENV",     "development")
os.environ.setdefault("REDIS_URL",    "")
os.environ.setdefault("CORS_ORIGINS", "http://localhost")


from monitoring import Metrics, _Reservoir, init_metrics, get_metrics


# ─────────────────────────────────────────────────────────────────────────────
# _Reservoir
# ─────────────────────────────────────────────────────────────────────────────

class TestReservoir:

    def test_empty_reservoir_returns_none_percentiles(self):
        r = _Reservoir(capacity=100)
        p = r.percentiles()
        assert p["p50"]   is None
        assert p["p95"]   is None
        assert p["p99"]   is None
        assert p["count"] == 0

    def test_single_value_all_percentiles_same(self):
        r = _Reservoir(capacity=100)
        r.add(42.0)
        p = r.percentiles()
        assert p["p50"] == 42.0
        assert p["p95"] == 42.0
        assert p["p99"] == 42.0
        assert p["count"] == 1

    def test_percentiles_ordered_correctly(self):
        r = _Reservoir(capacity=1000)
        for v in range(1, 101):       # 1..100
            r.add(float(v))
        p = r.percentiles()
        # p50 should be around 50, p95 around 95, p99 around 99
        assert p["p50"] is not None
        assert p["p95"] is not None
        assert p["p99"] is not None
        assert p["p50"] <= p["p95"] <= p["p99"]
        assert p["count"] == 100

    def test_reservoir_respects_capacity(self):
        """After capacity is exceeded, count still increments but buffer stays capped."""
        cap = 10
        r = _Reservoir(capacity=cap)
        for i in range(50):
            r.add(float(i))
        p = r.percentiles()
        assert len(r._buf) == cap
        assert p["count"] == 50   # total seen, not buffer size

    def test_reset_clears_buffer_and_count(self):
        r = _Reservoir(capacity=100)
        r.add(1.0); r.add(2.0)
        r.reset()
        p = r.percentiles()
        assert p["count"] == 0
        assert p["p50"]   is None

    def test_percentiles_are_rounded_to_two_decimals(self):
        r = _Reservoir(capacity=100)
        r.add(1.123456)
        p = r.percentiles()
        # Values should be rounded to 2 decimal places
        assert p["p50"] == round(p["p50"], 2)


# ─────────────────────────────────────────────────────────────────────────────
# Metrics counters
# ─────────────────────────────────────────────────────────────────────────────

class TestMetricsCounters:

    def _fresh(self) -> Metrics:
        return Metrics(window_seconds=3600)

    def test_initial_counters_all_zero(self):
        m = self._fresh()
        assert m.transfer_success_total  == 0
        assert m.transfer_failure_total  == 0
        assert m.chunk_retry_total       == 0
        assert m.bytes_transferred_total == 0
        assert m.session_created_total   == 0
        assert m.session_expired_total   == 0

    def test_record_session_created_increments(self):
        m = self._fresh()
        m.record_session_created()
        m.record_session_created()
        assert m.session_created_total == 2

    def test_record_session_expired_increments(self):
        m = self._fresh()
        m.record_session_expired()
        assert m.session_expired_total == 1

    def test_record_transfer_complete_increments_success_and_bytes(self):
        m = self._fresh()
        m.record_transfer_complete(bytes_sent=1024, duration_ms=500.0)
        m.record_transfer_complete(bytes_sent=2048, duration_ms=800.0)
        assert m.transfer_success_total  == 2
        assert m.bytes_transferred_total == 3072

    def test_record_transfer_failed_increments(self):
        m = self._fresh()
        m.record_transfer_failed()
        m.record_transfer_failed()
        assert m.transfer_failure_total == 2

    def test_record_chunk_retry_increments(self):
        m = self._fresh()
        m.record_chunk_retry()
        assert m.chunk_retry_total == 1

    def test_record_connect_latency_feeds_reservoir(self):
        m = self._fresh()
        m.record_connect_latency(100.0)
        m.record_connect_latency(200.0)
        p = m._connect_lat.percentiles()
        assert p["count"] == 2

    def test_transfer_complete_feeds_latency_reservoir(self):
        m = self._fresh()
        m.record_transfer_complete(bytes_sent=512, duration_ms=300.0)
        p = m._transfer_lat.percentiles()
        assert p["count"] == 1
        assert p["p50"] == 300.0


# ─────────────────────────────────────────────────────────────────────────────
# snapshot() — field presence
# ─────────────────────────────────────────────────────────────────────────────

class TestMetricsSnapshot:

    def _fresh(self) -> Metrics:
        return Metrics(window_seconds=3600)

    def test_snapshot_always_has_required_keys(self):
        m = self._fresh()
        snap = m.snapshot(active_sessions=5)
        required = {
            "transfer_success_total", "transfer_failure_total",
            "chunk_retry_total", "session_created_total", "session_expired_total",
            "window_seconds", "transfers_in_window", "success_in_window",
            "failure_in_window", "transfer_success_rate",
            "latency_transfer_ms", "latency_connect_ms",
            "active_sessions", "uptime_seconds",
        }
        for key in required:
            assert key in snap, f"Missing key in snapshot: {key}"

    def test_snapshot_active_sessions_matches_argument(self):
        m = self._fresh()
        snap = m.snapshot(active_sessions=42)
        assert snap["active_sessions"] == 42

    def test_snapshot_detailed_false_omits_business_fields(self):
        """[C10] bytes_transferred_total and transfers_per_minute must NOT appear."""
        m = self._fresh()
        m.record_transfer_complete(bytes_sent=9999, duration_ms=100.0)
        snap = m.snapshot(active_sessions=1, detailed=False)
        assert "bytes_transferred_total" not in snap, \
            "bytes_transferred_total must be hidden when detailed=False"
        assert "transfers_per_minute" not in snap, \
            "transfers_per_minute must be hidden when detailed=False"

    def test_snapshot_detailed_true_includes_business_fields(self):
        """[C10] With detailed=True, business fields must be present."""
        m = self._fresh()
        m.record_transfer_complete(bytes_sent=5000, duration_ms=200.0)
        snap = m.snapshot(active_sessions=1, detailed=True)
        assert "bytes_transferred_total" in snap
        assert snap["bytes_transferred_total"] == 5000
        assert "transfers_per_minute" in snap

    def test_snapshot_success_rate_none_when_no_transfers(self):
        m = self._fresh()
        snap = m.snapshot()
        assert snap["transfer_success_rate"] is None

    def test_snapshot_success_rate_correct(self):
        m = self._fresh()
        m.record_transfer_complete(bytes_sent=100, duration_ms=50.0)
        m.record_transfer_complete(bytes_sent=100, duration_ms=50.0)
        m.record_transfer_failed()
        snap = m.snapshot()
        # 2 success, 1 failure → rate = 2/3
        assert snap["transfer_success_rate"] == pytest.approx(2 / 3, rel=1e-3)

    def test_snapshot_transfers_in_window_counts_correctly(self):
        m = self._fresh()
        m.record_transfer_complete(bytes_sent=100, duration_ms=10.0)
        m.record_transfer_failed()
        snap = m.snapshot()
        assert snap["transfers_in_window"] == 2
        assert snap["success_in_window"]   == 1
        assert snap["failure_in_window"]   == 1

    def test_snapshot_latency_percentiles_populated(self):
        m = self._fresh()
        for i in range(10):
            m.record_transfer_complete(bytes_sent=100, duration_ms=float(i * 10))
        snap = m.snapshot()
        lat = snap["latency_transfer_ms"]
        assert lat["count"] == 10
        assert lat["p50"]  is not None
        assert lat["p95"]  is not None
        assert lat["p99"]  is not None

    def test_snapshot_uptime_is_positive(self):
        m = self._fresh()
        import time as _time
        _time.sleep(0.01)
        snap = m.snapshot()
        assert snap["uptime_seconds"] >= 0

    def test_snapshot_window_eviction(self):
        """Events outside the window must not be counted."""
        m = Metrics(window_seconds=1)   # 1-second window
        m.record_transfer_complete(bytes_sent=100, duration_ms=10.0)
        snap_before = m.snapshot()
        assert snap_before["transfers_in_window"] == 1

        # Wait for window to expire
        time.sleep(1.1)
        snap_after = m.snapshot()
        assert snap_after["transfers_in_window"] == 0, \
            "Transfer event should have been evicted from the rolling window"


# ─────────────────────────────────────────────────────────────────────────────
# init_metrics / get_metrics singleton
# ─────────────────────────────────────────────────────────────────────────────

class TestMetricsSingleton:

    def test_get_metrics_raises_before_init(self):
        """get_metrics() must raise RuntimeError if init_metrics() was never called."""
        import monitoring
        original = monitoring._metrics
        monitoring._metrics = None
        try:
            with pytest.raises(RuntimeError, match="not initialised"):
                get_metrics()
        finally:
            monitoring._metrics = original

    def test_init_metrics_returns_metrics_instance(self):
        m = init_metrics(window_seconds=600)
        assert isinstance(m, Metrics)

    def test_get_metrics_returns_same_instance(self):
        m1 = init_metrics(window_seconds=600)
        m2 = get_metrics()
        assert m1 is m2

    def test_init_metrics_resets_counters(self):
        m1 = init_metrics(window_seconds=3600)
        m1.record_session_created()
        assert m1.session_created_total == 1

        m2 = init_metrics(window_seconds=3600)   # re-init
        assert m2.session_created_total == 0
