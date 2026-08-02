"""
alerting.py — DropKey v3.1 Threshold-Based Alert System

FIX 4: Lightweight alert manager for operational anomaly notification.
       Called every 60 seconds from a background task in main.py lifespan.

Supported channels (all optional, configured via env vars):
  - Webhook POST (Slack, Discord, PagerDuty Events v2, generic HTTP)
  - SMTP email

All channels default to disabled — no configuration required for
existing deployments.  Set env vars to activate.

Alert types:
  high_failure_rate    — transfer failures spiked in last check interval
  redis_down           — Redis has been unreachable for ALERT_REDIS_DOWN_SECONDS
  memory_near_capacity — memory session store over 80% of MAX_MEMORY_SESSIONS
  session_spike        — active sessions exceeded ALERT_SESSION_SPIKE_THRESHOLD

Cooldown:
  ALERT_COOLDOWN_SECONDS (default 300) prevents alert storms. Per-type cooldown
  is tracked in memory. Audit log is always written regardless of cooldown.
"""
import asyncio
import smtplib
import socket
import time
from email.mime.text import MIMEText
from typing import Dict, Optional

import httpx

from config import Settings
from logger import get_logger, audit_log

log = get_logger("dropkey.alerting")


class AlertManager:
    def __init__(self, settings: Settings) -> None:
        self._s = settings
        # Per-type cooldown tracker: alert_type -> last_fired_timestamp
        self._last_alert_times: Dict[str, float] = {}
        self._alert_lock = asyncio.Lock()
        # Track previous metric values to compute deltas
        self._prev_failure_total: int = 0

    async def check_and_alert(self, metrics_snapshot: dict) -> None:
        """
        Evaluate alert conditions against the latest metrics snapshot.
        Called every 60 seconds from _alert_loop() in main.py lifespan.
        """
        s = self._s

        # ── ALERT 1: High transfer failure rate ──────────────────────────────
        # Check if failure counter increased by more than threshold since last check
        cur_failure_total: int = metrics_snapshot.get("transfer_failure_total", 0)
        failure_delta = cur_failure_total - self._prev_failure_total
        self._prev_failure_total = cur_failure_total

        if failure_delta > s.ALERT_FAILURE_RATE_THRESHOLD:
            await self._fire_alert(
                alert_type="high_failure_rate",
                message=(
                    f"High transfer failure rate detected: "
                    f"{failure_delta} failures in the last 60 seconds "
                    f"(threshold: {s.ALERT_FAILURE_RATE_THRESHOLD})"
                ),
                severity="WARNING",
                details={
                    "failure_delta": failure_delta,
                    "threshold": s.ALERT_FAILURE_RATE_THRESHOLD,
                    "transfer_failure_total": cur_failure_total,
                },
            )

        # ── ALERT 2: Redis down ───────────────────────────────────────────────
        # Import inline to avoid circular dependency — main.py exposes the getter
        try:
            from main import get_redis_down_state
            redis_was_down, redis_down_since = get_redis_down_state()
            if redis_was_down and redis_down_since > 0:
                down_for = time.time() - redis_down_since
                if down_for > s.ALERT_REDIS_DOWN_SECONDS:
                    await self._fire_alert(
                        alert_type="redis_down",
                        message=(
                            f"Redis has been unreachable for {int(down_for)}s "
                            f"(threshold: {s.ALERT_REDIS_DOWN_SECONDS}s). "
                            "System is in memory-fallback mode."
                        ),
                        severity="CRITICAL",
                        details={
                            "down_for_seconds": int(down_for),
                            "down_since": redis_down_since,
                            "threshold_seconds": s.ALERT_REDIS_DOWN_SECONDS,
                        },
                    )
        except ImportError:
            # main.py not importable in test context — skip Redis alert check
            pass

        # ── ALERT 3: Memory store near capacity ───────────────────────────────
        # Derived from metrics snapshot fields added by session stats
        active = metrics_snapshot.get("active_sessions", 0)
        backend = metrics_snapshot.get("backend", "")
        if backend == "memory":
            from session_manager import MAX_MEMORY_SESSIONS
            if MAX_MEMORY_SESSIONS > 0:
                pct = active / MAX_MEMORY_SESSIONS
                if pct >= 0.80:
                    await self._fire_alert(
                        alert_type="memory_near_capacity",
                        message=(
                            f"Memory session store at {pct*100:.0f}% capacity "
                            f"({active}/{MAX_MEMORY_SESSIONS} sessions). "
                            "Consider scaling or switching to Redis."
                        ),
                        severity="WARNING",
                        details={
                            "active_sessions": active,
                            "max_sessions": MAX_MEMORY_SESSIONS,
                            "capacity_pct": round(pct * 100, 1),
                        },
                    )

        # ── ALERT 4: Session spike / anomaly ─────────────────────────────────
        if active > s.ALERT_SESSION_SPIKE_THRESHOLD:
            await self._fire_alert(
                alert_type="session_spike",
                message=(
                    f"Active session count anomaly: {active} sessions "
                    f"(threshold: {s.ALERT_SESSION_SPIKE_THRESHOLD}). "
                    "Possible abuse or unexpected traffic spike."
                ),
                severity="WARNING",
                details={
                    "active_sessions": active,
                    "threshold": s.ALERT_SESSION_SPIKE_THRESHOLD,
                },
            )

    async def _fire_alert(
        self,
        alert_type: str,
        message: str,
        severity: str,
        details: dict,
    ) -> None:
        """
        Fire an alert through all configured channels.

        Cooldown: ALERT_COOLDOWN_SECONDS between repeated alerts of the same type.
        Audit log is always written regardless of cooldown (for compliance).
        Webhook and email are skipped during cooldown to prevent notification storms.
        """
        now = time.time()

        async with self._alert_lock:
            # Always write to audit log — even during cooldown
            audit_log.log(
                event_type="alert_fired",
                reason=message,
                extra={
                    "alert_type": alert_type,
                    "severity": severity,
                    "details": details,
                },
            )

            # Check cooldown for external notification channels
            last_fired = self._last_alert_times.get(alert_type, 0.0)
            in_cooldown = (now - last_fired) < self._s.ALERT_COOLDOWN_SECONDS

            if in_cooldown:
                log.debug(
                    "Alert suppressed (cooldown active)",
                    extra={
                        "event": "alert_cooldown",
                        "alert_type": alert_type,
                        "cooldown_remaining_s": int(
                            self._s.ALERT_COOLDOWN_SECONDS - (now - last_fired)
                        ),
                    },
                )
                return

            # Update last-fired time before dispatching to prevent re-entrancy
            self._last_alert_times[alert_type] = now

        # Log at CRITICAL level to standard logger (always — not gated by cooldown
        # since we already returned if in cooldown above)
        log.critical(
            f"[ALERT] {severity}: {alert_type} — {message}",
            extra={
                "event": "alert_fired",
                "alert_type": alert_type,
                "severity": severity,
                "details": details,
            },
        )

        payload = {
            "alert_type": alert_type,
            "message": message,
            "severity": severity,
            "details": details,
            "timestamp": now,
            "server": socket.gethostname(),
        }

        # ── Webhook channel ───────────────────────────────────────────────────
        if self._s.ALERT_WEBHOOK_URL:
            asyncio.create_task(self._send_webhook(payload))

        # ── Email channel ─────────────────────────────────────────────────────
        if self._s.ALERT_EMAIL_TO and self._s.ALERT_SMTP_HOST:
            asyncio.create_task(self._send_email(payload))

    async def _send_webhook(self, payload: dict) -> None:
        """
        POST alert payload to ALERT_WEBHOOK_URL (non-blocking, 5s timeout).
        Compatible with: Slack incoming webhooks, Discord webhooks,
        PagerDuty Events API v2, generic HTTP POST endpoints.
        """
        try:
            async with httpx.AsyncClient(timeout=5.0) as client:
                resp = await client.post(
                    self._s.ALERT_WEBHOOK_URL,
                    json=payload,
                    headers={"Content-Type": "application/json"},
                )
                if resp.status_code >= 400:
                    log.warning(
                        "Alert webhook returned non-2xx status",
                        extra={
                            "event": "alert_webhook_error",
                            "status_code": resp.status_code,
                            "alert_type": payload.get("alert_type"),
                        },
                    )
                else:
                    log.debug(
                        "Alert webhook delivered",
                        extra={
                            "event": "alert_webhook_ok",
                            "alert_type": payload.get("alert_type"),
                        },
                    )
        except Exception as e:
            log.warning(
                "Alert webhook delivery failed",
                extra={
                    "event": "alert_webhook_failed",
                    "error": str(e),
                    "alert_type": payload.get("alert_type"),
                },
            )

    async def _send_email(self, payload: dict) -> None:
        """
        Send alert via SMTP (runs in asyncio executor to avoid blocking the loop).
        Requires: ALERT_SMTP_HOST, ALERT_EMAIL_FROM, ALERT_EMAIL_TO.
        Optional: ALERT_SMTP_PORT (default 587), ALERT_SMTP_USER, ALERT_SMTP_PASS.
        """
        loop = asyncio.get_event_loop()
        try:
            await asyncio.wait_for(
                loop.run_in_executor(None, self._send_email_sync, payload),
                timeout=15.0,
            )
        except asyncio.TimeoutError:
            log.warning(
                "Alert email timed out (>15s)",
                extra={"event": "alert_email_timeout", "alert_type": payload.get("alert_type")},
            )
        except Exception as e:
            log.warning(
                "Alert email delivery failed",
                extra={
                    "event": "alert_email_failed",
                    "error": str(e),
                    "alert_type": payload.get("alert_type"),
                },
            )

    def _send_email_sync(self, payload: dict) -> None:
        """Synchronous SMTP send — always call via run_in_executor."""
        s = self._s
        alert_type = payload.get("alert_type", "unknown")
        severity   = payload.get("severity", "UNKNOWN")
        message    = payload.get("message", "")

        body = (
            f"DropKey Alert\n"
            f"=============\n\n"
            f"Type    : {alert_type}\n"
            f"Severity: {severity}\n"
            f"Server  : {payload.get('server', 'unknown')}\n"
            f"Time    : {payload.get('timestamp', 0)}\n\n"
            f"Message:\n{message}\n\n"
            f"Details:\n{payload.get('details', {})}\n"
        )

        msg = MIMEText(body)
        msg["Subject"] = f"[DropKey ALERT] {severity}: {alert_type}"
        msg["From"]    = s.ALERT_EMAIL_FROM
        msg["To"]      = s.ALERT_EMAIL_TO

        with smtplib.SMTP(s.ALERT_SMTP_HOST, s.ALERT_SMTP_PORT) as smtp:
            smtp.starttls()
            if s.ALERT_SMTP_USER and s.ALERT_SMTP_PASS:
                smtp.login(s.ALERT_SMTP_USER, s.ALERT_SMTP_PASS)
            smtp.sendmail(s.ALERT_EMAIL_FROM, [s.ALERT_EMAIL_TO], msg.as_string())
