"""
logger.py — DropKey v3.1 Structured Logging (Enterprise Hardened)

CHANGES (Enterprise Hardening):
  [C9]  LOG_FILE env var: adds RotatingFileHandler (50MB, 14 backups).
        Writes to both stdout AND file simultaneously.
        File handler uses colorless text (or JSON in json mode).
  [E5]  Security audit log: daily rotating file security-audit-YYYY-MM-DD.log
        with sequential audit_id, event_type, ip, key_prefix, reason fields.
  [E1]  X-Request-ID context variable support for tracing.

NEW (v3.2 Enterprise):
  [EFP] Error fingerprinting — make_error_id(event_type, message) returns a
        short "DK-XXXX" code (4-char hex) derived from a SHA-256 hash of the
        event type + message. This code is included in every error/security log
        entry and in WebSocket error messages sent to clients, so ops can search
        the admin log viewer for an exact error instantly from a user report.
"""

import hashlib
import json
import logging
import logging.handlers
import os
import sys
import time
import threading
from datetime import datetime
from typing import Optional


# ── Context variable for request ID propagation ───────────────────────────────
import contextvars
_request_id_var: contextvars.ContextVar[str] = contextvars.ContextVar(
    "request_id", default=""
)


def get_request_id() -> str:
    return _request_id_var.get("")


def set_request_id(rid: str) -> None:
    _request_id_var.set(rid)


# ── [EFP] Error Fingerprinting ────────────────────────────────────────────────

def make_error_id(event_type: str, message: str = "") -> str:
    """
    [EFP] Generate a short, stable error fingerprint code.

    Format: "DK-XXXX" where XXXX is the first 4 hex characters of
    SHA-256(event_type + ":" + message).

    This code is deterministic — the same event_type+message always
    produces the same code, so ops can recognise recurring errors.

    Usage:
        eid = make_error_id("file_blocked", "Executable file rejected")
        log.warning("file blocked", extra={"error_id": eid, ...})
        await ws.send_json({"type": "error", "code": "FILE_BLOCKED",
                            "message": "...", "error_id": eid})

    Admin dashboard: search log viewer for "DK-4F2A" to find all
    occurrences of a specific error a user reported.
    """
    raw = f"{event_type}:{message}"
    digest = hashlib.sha256(raw.encode("utf-8", errors="replace")).hexdigest()
    return "DK-" + digest[:4].upper()


# ── Formatters ────────────────────────────────────────────────────────────────

class _JsonFormatter(logging.Formatter):
    """
    Emit one JSON object per log line.
    Fields: ts, level, logger, msg, rid (if set), [extra fields].
    """
    def format(self, record: logging.LogRecord) -> str:
        base = {
            "ts":     self.formatTime(record, datefmt="%Y-%m-%dT%H:%M:%S"),
            "level":  record.levelname,
            "logger": record.name,
            "msg":    record.getMessage(),
        }
        rid = _request_id_var.get("")
        if rid:
            base.setdefault("rid", rid)

        skip = {"name","msg","args","levelname","levelno","pathname","filename",
                "module","exc_info","exc_text","stack_info","lineno","funcName",
                "created","msecs","relativeCreated","thread","threadName",
                "processName","process","message","taskName"}
        for k, v in record.__dict__.items():
            if k not in skip and not k.startswith("_"):
                try:
                    json.dumps(v)
                    base[k] = v
                except (TypeError, ValueError):
                    base[k] = str(v)

        if record.exc_info:
            base["exc"] = self.formatException(record.exc_info)

        return json.dumps(base, ensure_ascii=False)


class _TextFormatter(logging.Formatter):
    """Human-readable formatter with colour-coded levels (stdout only)."""
    _COLOURS = {
        "DEBUG":    "\033[36m",
        "INFO":     "\033[32m",
        "WARNING":  "\033[33m",
        "ERROR":    "\033[31m",
        "CRITICAL": "\033[35m",
    }
    _RESET = "\033[0m"

    def __init__(self, use_colour: bool = True):
        super().__init__()
        self._use_colour = use_colour

    def format(self, record: logging.LogRecord) -> str:
        colour = self._COLOURS.get(record.levelname, "") if self._use_colour else ""
        reset  = self._RESET if self._use_colour else ""
        skip = {"name","msg","args","levelname","levelno","pathname","filename",
                "module","exc_info","exc_text","stack_info","lineno","funcName",
                "created","msecs","relativeCreated","thread","threadName",
                "processName","process","message","taskName"}
        extras = " ".join(
            f"{k}={v}" for k, v in record.__dict__.items()
            if k not in skip and not k.startswith("_")
        )
        ts   = self.formatTime(record, datefmt="%Y-%m-%dT%H:%M:%S")
        rid  = _request_id_var.get("")
        rid_part = f" rid={rid}" if rid else ""
        base = f"{ts} {colour}{record.levelname:8}{reset} [{record.name}]{rid_part} {record.getMessage()}"
        if extras:
            base += f"  {{{extras}}}"
        if record.exc_info:
            base += "\n" + self.formatException(record.exc_info)
        return base


# ── Setup ──────────────────────────────────────────────────────────────────────

def configure_logging(
    level: str = "INFO",
    fmt: str = "text",
    log_file: str = "",
) -> None:
    """
    Call once at application startup.

    Args:
        level:    "DEBUG" | "INFO" | "WARNING" | "ERROR"
        fmt:      "json" (production) | "text" (development)
        log_file: Path to log file. If set, adds a RotatingFileHandler.
                  Writes to BOTH stdout AND file simultaneously. [C9]
    """
    numeric = getattr(logging, level.upper(), logging.INFO)

    if fmt == "json":
        stdout_formatter = _JsonFormatter()
    else:
        stdout_formatter = _TextFormatter(use_colour=True)

    stdout_handler = logging.StreamHandler(sys.stdout)
    stdout_handler.setFormatter(stdout_formatter)

    root = logging.getLogger()
    root.setLevel(numeric)
    root.handlers.clear()
    root.addHandler(stdout_handler)

    # [C9] File handler (if LOG_FILE is set)
    if log_file:
        try:
            log_dir = os.path.dirname(log_file)
            if log_dir:
                os.makedirs(log_dir, exist_ok=True)

            file_handler = logging.handlers.RotatingFileHandler(
                log_file,
                maxBytes=50 * 1024 * 1024,  # 50 MB
                backupCount=14,
                encoding="utf-8",
            )
            if fmt == "json":
                file_formatter: logging.Formatter = _JsonFormatter()
            else:
                file_formatter = _TextFormatter(use_colour=False)
            file_handler.setFormatter(file_formatter)
            root.addHandler(file_handler)
            logging.getLogger("dropkey").info(
                "File logging enabled",
                extra={"log_file": log_file, "max_bytes": "50MB", "backups": 14},
            )
        except Exception as e:
            logging.getLogger("dropkey").error(
                f"Failed to open log file '{log_file}': {e} — continuing with stdout only"
            )

    logging.getLogger("uvicorn.access").setLevel(logging.WARNING)
    logging.getLogger("uvicorn.error").propagate = False

    logging.getLogger("dropkey").info(
        "Logging configured",
        extra={"level": level, "format": fmt, "file": log_file or "stdout-only"},
    )


def get_logger(name: str) -> logging.Logger:
    return logging.getLogger(name)


# ── Request-scoped adapter ────────────────────────────────────────────────────

class RequestAdapter(logging.LoggerAdapter):
    """Injects request_id and key_prefix into every log record."""
    def __init__(self, logger: logging.Logger, rid: str = "", key: str = ""):
        super().__init__(logger, {})
        self.rid        = rid
        self.key_prefix = key[:4] + "****" if len(key) >= 4 else key

    def process(self, msg, kwargs):
        extra = kwargs.setdefault("extra", {})
        if self.rid:
            extra["rid"] = self.rid
        if self.key_prefix:
            extra["key"] = self.key_prefix
        return msg, kwargs


# ── Domain-specific loggers ───────────────────────────────────────────────────

class ConnectionLogger:
    """Structured logging for WebSocket connection lifecycle events."""
    _log = logging.getLogger("dropkey.connection")

    @classmethod
    def peer_connected(cls, rid: str, role: str, key: str, ip: str) -> None:
        cls._log.info(
            "peer connected",
            extra={"rid": rid, "role": role, "key": key[:4]+"****", "ip": ip, "event": "peer_connected"},
        )

    @classmethod
    def peer_disconnected(cls, rid: str, role: str, key: str, code: Optional[int] = None) -> None:
        cls._log.info(
            "peer disconnected",
            extra={"rid": rid, "role": role, "key": key[:4]+"****",
                   "code": code, "event": "peer_disconnected"},
        )

    @classmethod
    def both_connected(cls, key: str) -> None:
        cls._log.info(
            "both peers connected",
            extra={"key": key[:4]+"****", "event": "both_connected"},
        )

    @classmethod
    def session_created(cls, key: str, ip: str) -> None:
        cls._log.info(
            "session created",
            extra={"key": key[:4]+"****", "ip": ip, "event": "session_created"},
        )

    @classmethod
    def session_expired(cls, key: str) -> None:
        cls._log.info(
            "session expired",
            extra={"key": key[:4]+"****", "event": "session_expired"},
        )

    @classmethod
    def rate_limited(cls, ip: str, endpoint: str) -> None:
        cls._log.warning(
            "rate limit hit",
            extra={"ip": ip, "endpoint": endpoint, "event": "rate_limited"},
        )


class TransferLogger:
    """Structured logging for file transfer lifecycle."""
    _log = logging.getLogger("dropkey.transfer")

    def __init__(self, key: str, rid: str = ""):
        self._extra_base = {
            "key": key[:4] + "****" if len(key) >= 4 else key,
            "rid": rid,
        }

    def _e(self, **kwargs) -> dict:
        return {**self._extra_base, **kwargs}

    def transfer_start(self, file_count: int, total_bytes: int) -> None:
        self._log.info(
            "transfer started",
            extra=self._e(event="transfer_start", file_count=file_count, total_bytes=total_bytes),
        )

    def file_start(self, file_index: int, name: str, size: int, total_chunks: int) -> None:
        self._log.info(
            f"file start: {name}",
            extra=self._e(event="file_start", file_index=file_index,
                          fname=name, size=size, total_chunks=total_chunks),
        )

    def chunk_ack(self, file_index: int, chunk_index: int) -> None:
        if chunk_index % 100 == 0:
            self._log.debug(
                "chunk ack",
                extra=self._e(event="chunk_ack", file_index=file_index, chunk_index=chunk_index),
            )

    def chunk_retry(self, file_index: int, chunk_index: int, reason: str) -> None:
        eid = make_error_id("chunk_retry", reason)
        self._log.warning(
            "chunk retry",
            extra=self._e(event="chunk_retry", file_index=file_index,
                          chunk_index=chunk_index, reason=reason, error_id=eid),
        )

    def file_integrity_ok(self, file_index: int, name: str, sha256: str) -> None:
        self._log.info(
            f"file integrity OK: {name}",
            extra=self._e(event="file_integrity_ok", file_index=file_index,
                          fname=name, file_sha256=sha256[:8]+"..."),
        )

    def file_integrity_fail(self, file_index: int, name: str,
                             expected: str, got: str) -> None:
        eid = make_error_id("file_integrity_fail", name)
        self._log.error(
            f"file integrity FAIL: {name}",
            extra=self._e(event="file_integrity_fail", file_index=file_index,
                          fname=name, sha256_expected=expected[:8]+"...",
                          sha256_got=got[:8]+"...", error_id=eid),
        )

    def transfer_complete(self, duration_s: float, bytes_transferred: int,
                          file_count: int) -> None:
        self._log.info(
            "transfer complete",
            extra=self._e(event="transfer_complete",
                          duration_s=round(duration_s, 3),
                          bytes_transferred=bytes_transferred,
                          file_count=file_count,
                          throughput_mbps=round(
                              bytes_transferred / max(duration_s, 0.001) / 1e6, 3
                          )),
        )

    def transfer_failed(self, reason: str) -> None:
        eid = make_error_id("transfer_failed", reason)
        self._log.error(
            "transfer failed",
            extra=self._e(event="transfer_failed", reason=reason, error_id=eid),
        )


class SecurityLogger:
    """Structured logging for security events."""
    _log = logging.getLogger("dropkey.security")

    @classmethod
    def file_blocked(cls, key: str, filename: str, reason: str) -> None:
        eid = make_error_id("file_blocked", reason)
        cls._log.warning(
            f"file blocked: {filename}",
            extra={"key": key[:4]+"****", "blocked_file": filename,
                   "reason": reason, "event": "file_blocked", "error_id": eid},
        )

    @classmethod
    def message_blocked(cls, rid: str, msg_type: str, reason: str) -> None:
        eid = make_error_id("message_blocked", msg_type)
        cls._log.warning(
            f"message blocked: {msg_type}",
            extra={"rid": rid, "msg_type": msg_type,
                   "reason": reason, "event": "message_blocked", "error_id": eid},
        )

    @classmethod
    def key_already_used(cls, key: str, ip: str = "") -> None:
        """[OTK] Log one-time key reuse attempt."""
        eid = make_error_id("key_already_used", key[:4])
        cls._log.warning(
            "one-time key reuse blocked",
            extra={"key": key[:4]+"****", "ip": ip,
                   "event": "key_already_used", "error_id": eid},
        )


# ── [E5] Security Audit Logger ────────────────────────────────────────────────

class _AuditLogger:
    """
    [E5] Writes security events to a daily rotating audit log file.
    Format: one JSON line per event.
    Each entry includes: timestamp, audit_id (monotonic), event_type, ip,
    key_prefix, reason, error_id (if applicable).
    Thread-safe via a simple lock.
    """

    def __init__(self):
        self._counter: int = 0
        self._lock = threading.Lock()
        self._dir: str = ""
        self._file_handle = None
        self._current_date: str = ""

    def configure(self, audit_dir: str) -> None:
        """Call at startup with the audit log directory path."""
        self._dir = audit_dir
        if audit_dir:
            try:
                os.makedirs(audit_dir, exist_ok=True)
                logging.getLogger("dropkey.audit").info(
                    "Security audit log configured",
                    extra={"audit_dir": audit_dir},
                )
            except Exception as e:
                logging.getLogger("dropkey.audit").error(
                    f"Failed to create audit log dir '{audit_dir}': {e}"
                )
                self._dir = ""

    def _get_file(self):
        """Return the current day's audit log file handle (open/rotate as needed)."""
        today = datetime.utcnow().strftime("%Y-%m-%d")
        if today != self._current_date or self._file_handle is None:
            if self._file_handle:
                try:
                    self._file_handle.close()
                except Exception:
                    pass
            path = os.path.join(self._dir, f"security-audit-{today}.log")
            self._file_handle = open(path, "a", encoding="utf-8")  # noqa: WPS515
            self._current_date = today
        return self._file_handle

    def log(
        self,
        event_type: str,
        ip: str = "",
        key_prefix: str = "",
        reason: str = "",
        extra: Optional[dict] = None,
    ) -> None:
        """Write a security audit event. No-op if audit_dir not configured."""
        if not self._dir:
            return
        # [EFP] Include error fingerprint in every audit entry
        eid = make_error_id(event_type, reason)
        with self._lock:
            self._counter += 1
            entry = {
                "audit_id":   self._counter,
                "ts":         datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ"),
                "event_type": event_type,
                "error_id":   eid,   # [EFP] searchable fingerprint
                "ip":         ip,
                "key_prefix": key_prefix[:4] + "****" if len(key_prefix) >= 4 else key_prefix,
                "reason":     reason,
            }
            if extra:
                entry.update(extra)
            try:
                fh = self._get_file()
                fh.write(json.dumps(entry, ensure_ascii=False) + "\n")
                fh.flush()
            except Exception as e:
                logging.getLogger("dropkey.audit").error(
                    f"Audit log write failed: {e}"
                )


# Module-level singleton
audit_log = _AuditLogger()


# ── [CW] CloudWatch Logs shipping ────────────────────────────────────────────

class _CloudWatchLogHandler(logging.Handler):
    """
    [CW] Async-safe CloudWatch Logs handler.
    Ships structured log records to AWS CloudWatch Logs.
    Silently skips if boto3 unavailable or IAM role not configured.
    """

    def __init__(self, log_group: str, log_stream: str, region: str):
        super().__init__()
        self._log_group  = log_group
        self._log_stream = log_stream
        self._region     = region
        self._client     = None
        self._sequence_token: Optional[str] = None
        self._buffer: list  = []
        self._lock   = threading.Lock()
        self._ready  = False
        self._init_client()

    def _init_client(self) -> None:
        try:
            import boto3
            self._client = boto3.client("logs", region_name=self._region)
            try:
                self._client.create_log_stream(
                    logGroupName=self._log_group,
                    logStreamName=self._log_stream,
                )
            except Exception:
                pass
            self._ready = True
        except ImportError:
            pass
        except Exception:
            pass

    def emit(self, record: logging.LogRecord) -> None:
        if not self._ready or self._client is None:
            return
        try:
            msg   = self.format(record)
            ts_ms = int(record.created * 1000)
            with self._lock:
                self._buffer.append({"timestamp": ts_ms, "message": msg})
                if len(self._buffer) >= 10:
                    self._flush()
        except Exception:
            pass

    def _flush(self) -> None:
        """Must be called with self._lock held."""
        if not self._buffer:
            return
        try:
            kwargs: dict = {
                "logGroupName":  self._log_group,
                "logStreamName": self._log_stream,
                "logEvents":     self._buffer[:],
            }
            if self._sequence_token:
                kwargs["sequenceToken"] = self._sequence_token
            response = self._client.put_log_events(**kwargs)
            self._sequence_token = response.get("nextSequenceToken")
            self._buffer.clear()
        except Exception:
            self._buffer.clear()
            self._sequence_token = None

    def flush(self) -> None:
        if not self._ready:
            return
        with self._lock:
            self._flush()

    def close(self) -> None:
        self.flush()
        super().close()


def attach_cloudwatch_handler(
    log_group: str,
    log_stream: str,
    region: str = "ap-south-1",
    level: str = "INFO",
    fmt: str = "json",
) -> None:
    """Attach CloudWatch Logs handler to the root logger."""
    handler = _CloudWatchLogHandler(log_group, log_stream, region)
    if not handler._ready:
        logging.getLogger("dropkey").info(
            "[CW] CloudWatch Logs handler not available "
            "(boto3 missing or no IAM role) — skipping"
        )
        return

    formatter: logging.Formatter = (
        _JsonFormatter() if fmt == "json" else _TextFormatter()
    )
    handler.setFormatter(formatter)
    handler.setLevel(getattr(logging, level.upper(), logging.INFO))
    logging.getLogger().addHandler(handler)
    logging.getLogger("dropkey").info(
        "[CW] CloudWatch Logs handler attached",
        extra={
            "log_group":  log_group,
            "log_stream": log_stream,
            "region":     region,
        },
    )
