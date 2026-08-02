"""
monitoring.py — DropKey v3.1 Lightweight Monitoring (Enterprise Hardened)

CHANGES (Enterprise Hardening):
  [C10] snapshot() accepts a `detailed` parameter.
        If detailed=False (default), omits bytes_transferred_total and
        transfers_per_minute from the response to prevent business intelligence leaks.
        Both fields are always included in the internal log (written at DEBUG).
"""

import asyncio
import logging
import random
import time
from collections import deque
from dataclasses import dataclass, field
from typing import Deque, Dict, List, Optional

log = logging.getLogger("dropkey.monitoring")


class _Reservoir:
    """Vitter's Algorithm R reservoir sampler."""
    __slots__ = ("_buf", "_count", "_cap")

    def __init__(self, capacity: int = 1000):
        self._buf:   List[float] = []
        self._count: int         = 0
        self._cap:   int         = capacity

    def add(self, value: float) -> None:
        self._count += 1
        if len(self._buf) < self._cap:
            self._buf.append(value)
        else:
            j = random.randint(0, self._count - 1)
            if j < self._cap:
                self._buf[j] = value

    def percentiles(self) -> Dict[str, Optional[float]]:
        if not self._buf:
            return {"p50": None, "p95": None, "p99": None, "count": 0}
        s = sorted(self._buf)
        n = len(s)
        def _p(pct: float) -> float:
            i = min(int(pct / 100 * n), n - 1)
            return round(s[i], 2)
        return {"p50": _p(50), "p95": _p(95), "p99": _p(99), "count": self._count}

    def reset(self) -> None:
        self._buf.clear()
        self._count = 0


@dataclass
class _TimestampedEvent:
    ts:      float
    success: bool
    bytes_:  int = 0


class Metrics:
    def __init__(self, window_seconds: int = 3600):
        self._window  = window_seconds
        self._started = time.time()

        self.transfer_success_total:   int = 0
        self.transfer_failure_total:   int = 0
        self.chunk_retry_total:        int = 0
        self.bytes_transferred_total:  int = 0
        self.session_created_total:    int = 0
        self.session_expired_total:    int = 0

        self._transfer_events: Deque[_TimestampedEvent] = deque()
        self._connect_lat  = _Reservoir()
        self._transfer_lat = _Reservoir()

    def record_session_created(self) -> None:
        self.session_created_total += 1

    def record_session_expired(self) -> None:
        self.session_expired_total += 1

    def record_transfer_complete(self, bytes_sent: int, duration_ms: float) -> None:
        self.transfer_success_total += 1
        self.bytes_transferred_total += bytes_sent
        self._transfer_lat.add(duration_ms)
        self._transfer_events.append(
            _TimestampedEvent(ts=time.time(), success=True, bytes_=bytes_sent)
        )

    def record_transfer_failed(self) -> None:
        self.transfer_failure_total += 1
        self._transfer_events.append(
            _TimestampedEvent(ts=time.time(), success=False)
        )

    def record_chunk_retry(self) -> None:
        self.chunk_retry_total += 1

    def record_connect_latency(self, latency_ms: float) -> None:
        self._connect_lat.add(latency_ms)

    def snapshot(self, active_sessions: int = 0, detailed: bool = False) -> dict:
        """
        Return a metrics snapshot.

        [C10] If detailed=False, business-sensitive fields (bytes_transferred_total,
        transfers_per_minute) are OMITTED from the returned dict.
        They are always logged at DEBUG level regardless of this flag.
        """
        self._evict()
        window_events = list(self._transfer_events)

        total_in_window   = len(window_events)
        success_in_window = sum(1 for e in window_events if e.success)
        failure_in_window = total_in_window - success_in_window

        success_rate = (
            round(success_in_window / total_in_window, 4)
            if total_in_window > 0 else None
        )

        window_minutes = self._window / 60
        tpm = round(total_in_window / window_minutes, 3) if window_minutes > 0 else 0

        uptime = int(time.time() - self._started)

        # [C10] Always log detailed data internally at DEBUG
        log.debug(
            "metrics snapshot (internal)",
            extra={
                "bytes_transferred_total": self.bytes_transferred_total,
                "transfers_per_minute":    tpm,
            }
        )

        snap = {
            # Cumulative
            "transfer_success_total":  self.transfer_success_total,
            "transfer_failure_total":  self.transfer_failure_total,
            "chunk_retry_total":       self.chunk_retry_total,
            "session_created_total":   self.session_created_total,
            "session_expired_total":   self.session_expired_total,

            # Rolling window
            "window_seconds":          self._window,
            "transfers_in_window":     total_in_window,
            "success_in_window":       success_in_window,
            "failure_in_window":       failure_in_window,
            "transfer_success_rate":   success_rate,

            # Latency
            "latency_transfer_ms":     self._transfer_lat.percentiles(),
            "latency_connect_ms":      self._connect_lat.percentiles(),

            # Point-in-time
            "active_sessions":         active_sessions,
            "uptime_seconds":          uptime,
        }

        if detailed:
            # [C10] Only include sensitive business fields when explicitly requested
            snap["bytes_transferred_total"] = self.bytes_transferred_total
            snap["transfers_per_minute"]    = tpm

        return snap

    def _evict(self) -> None:
        cutoff = time.time() - self._window
        while self._transfer_events and self._transfer_events[0].ts < cutoff:
            self._transfer_events.popleft()


_metrics: Optional[Metrics] = None


def init_metrics(window_seconds: int = 3600) -> Metrics:
    global _metrics
    _metrics = Metrics(window_seconds=window_seconds)
    log.info("Monitoring initialised", extra={"window_seconds": window_seconds})
    return _metrics


def get_metrics() -> Metrics:
    if _metrics is None:
        raise RuntimeError("Metrics not initialised — call init_metrics() in lifespan")
    return _metrics


async def push_cloudwatch_metric(sessions_count: int) -> None:
    """
    Push ActiveSessions count to CloudWatch every 60 seconds.
    Used by Auto Scaling policy. Silently skips if boto3 not available
    or not running on AWS.

    WARNING FIX 3: Wrapped in asyncio.run_in_executor() so the synchronous
    boto3 HTTP call never blocks the asyncio event loop. Hard timeout of 10s
    prevents a slow/hung CloudWatch endpoint from stalling the loop.
    """
    loop = asyncio.get_event_loop()
    try:
        await asyncio.wait_for(
            loop.run_in_executor(None, _push_cloudwatch_metric_sync, sessions_count),
            timeout=10.0,
        )
    except asyncio.TimeoutError:
        log.warning(
            "CloudWatch metric push timed out (>10s) — skipping",
            extra={"event": "cloudwatch_timeout"},
        )
    except Exception:
        pass  # Non-AWS environments — skip silently


def _push_cloudwatch_metric_sync(sessions_count: int) -> None:
    """
    Synchronous boto3 CloudWatch call.

    WARNING FIX 3: Always run via run_in_executor — NEVER call directly from
    async code, as boto3 uses synchronous HTTP and would block the event loop.
    """
    try:
        import boto3
        import os
        region = os.environ.get("AWS_DEFAULT_REGION", "ap-south-1")
        cw = boto3.client("cloudwatch", region_name=region)
        cw.put_metric_data(
            Namespace="DropKey",
            MetricData=[{
                "MetricName": "ActiveSessions",
                "Value": float(sessions_count),
                "Unit": "Count",
            }]
        )
    except ImportError:
        pass   # boto3 not installed — skip silently
    except Exception:
        pass   # Not on AWS or no IAM role — skip silently
