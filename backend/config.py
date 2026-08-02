"""
config.py — DropKey v3.2 Enterprise Configuration

ALL FIXES APPLIED:
  - H-4  Redis TLS enforcement: local/container hostnames (redis, localhost,
         127.0.0.1) are exempt so docker-compose works; external hosts must
         use rediss:// in production.
  - M-1  AWS Secrets Manager get_secret() helper.
  - All original enterprise hardening preserved.
"""
import ipaddress
import logging
import os
import sys
import urllib.parse
from typing import List

log = logging.getLogger("dropkey.config")

_PLACEHOLDER = "YOUR_DOMAIN_HERE"

# Hostnames that are always local — TLS not required for these even in production
_LOCAL_REDIS_HOSTS = {"localhost", "127.0.0.1", "::1", "redis", "redis-master",
                      "redis-slave", "redis-primary", "redis-replica"}


class Settings:
    # ── Server ─────────────────────────────────────────────
    HOST: str  = os.environ.get("HOST", "0.0.0.0")
    PORT: int  = int(os.environ.get("PORT", "8000"))
    DEBUG: bool = os.environ.get("DEBUG", "false").lower() == "true"
    NODE_ENV: str = os.environ.get("NODE_ENV", "development").lower()

    # ── Session ─────────────────────────────────────────────
    KEY_LENGTH: int          = int(os.environ.get("KEY_LENGTH", "12"))
    SESSION_TTL_SECONDS: int = int(os.environ.get("SESSION_TTL_SECONDS", "300"))

    # ── Redis ───────────────────────────────────────────────
    REDIS_URL: str    = os.environ.get("REDIS_URL", "")
    REDIS_PREFIX: str = os.environ.get("REDIS_PREFIX", "dropkey:")

    @property
    def redis_enabled(self) -> bool:
        return bool(self.REDIS_URL)

    # ── Logging ─────────────────────────────────────────────
    LOG_LEVEL:  str = os.environ.get("LOG_LEVEL",  "INFO").upper()
    LOG_FORMAT: str = os.environ.get("LOG_FORMAT", "text").lower()
    LOG_FILE:   str = os.environ.get("LOG_FILE", "")

    # ── Monitoring ──────────────────────────────────────────
    METRICS_WINDOW_SECONDS: int = int(os.environ.get("METRICS_WINDOW_SECONDS", "3600"))
    METRICS_TOKEN:  str  = os.environ.get("METRICS_TOKEN", "")
    METRICS_DETAILED: bool = os.environ.get("METRICS_DETAILED", "false").lower() == "true"

    # ── CORS ────────────────────────────────────────────────
    CORS_ORIGINS_RAW: str = os.environ.get("CORS_ORIGINS", "")

    @property
    def CORS_ORIGINS(self) -> List[str]:
        if not self.CORS_ORIGINS_RAW:
            return ["null"]
        return [o.strip() for o in self.CORS_ORIGINS_RAW.split(",") if o.strip()]

    @property
    def CORS_FIRST_DOMAIN(self) -> str:
        origins = self.CORS_ORIGINS
        if not origins or origins == ["null"]:
            return ""
        first = origins[0]
        for prefix in ("https://", "http://"):
            if first.startswith(prefix):
                return first[len(prefix):]
        return first

    CORS_ALLOW_HEADERS: List[str] = [
        "Content-Type",
        "Authorization",
        "X-Request-ID",
    ]

    # ── STUN / TURN ──────────────────────────────────────────
    STUN_URLS_RAW: str = os.environ.get(
        "STUN_URLS",
        "stun:stun.l.google.com:19302,stun:stun1.l.google.com:19302,"
        "stun:stun2.l.google.com:19302,stun:stun3.l.google.com:19302"
    )

    @property
    def STUN_URLS(self) -> List[str]:
        return [u.strip() for u in self.STUN_URLS_RAW.split(",") if u.strip()]

    TURN_URLS_RAW: str   = os.environ.get("TURN_URLS", "")
    TURN_USERNAME: str   = os.environ.get("TURN_USERNAME", "")
    TURN_CREDENTIAL: str = os.environ.get("TURN_CREDENTIAL", "")

    @property
    def TURN_URLS(self) -> List[str]:
        if not self.TURN_URLS_RAW:
            return []
        return [u.strip() for u in self.TURN_URLS_RAW.split(",") if u.strip()]

    # ── Rate Limiting ────────────────────────────────────────
    RATE_LIMIT_KEY_GEN: int = int(os.environ.get("RATE_LIMIT_KEY_GEN", "5"))
    RATE_LIMIT_WS: int      = int(os.environ.get("RATE_LIMIT_WS", "20"))
    MAX_BUCKET_IPS: int     = int(os.environ.get("MAX_BUCKET_IPS", "50000"))
    WS_IDLE_TIMEOUT_SECONDS: int = int(os.environ.get("WS_IDLE_TIMEOUT_SECONDS", "300"))
    ONE_TIME_KEY: bool = os.environ.get("ONE_TIME_KEY", "true").lower() == "true"

    # ── Security ─────────────────────────────────────────────
    BLOCKED_EXTENSIONS: List[str] = [
        ".exe", ".bat", ".cmd", ".com", ".msi", ".scr", ".pif",
        ".vbs", ".vbe", ".jse", ".wsf", ".wsh", ".ps1", ".ps2",
        ".psm1", ".sh", ".bash", ".zsh", ".fish",
        ".dll", ".sys", ".drv", ".ocx", ".cpl", ".jar",
        ".dmg", ".pkg", ".deb", ".rpm",
    ]

    BLOCKED_MIMES: List[str] = [
        "application/x-msdownload",
        "application/x-msdos-program",
        "application/x-executable",
        "application/x-elf",
        "application/x-mach-binary",
        "application/x-sh",
        "application/x-shellscript",
        "application/x-bat",
        "application/java-archive",
        "application/vnd.microsoft.portable-executable",
    ]

    # ── Transfer Limits ──────────────────────────────────────
    MAX_FILE_SIZE_BYTES: int   = int(os.environ.get("MAX_FILE_SIZE", str(10 * 1024 * 1024 * 1024)))
    MAX_FILES_PER_SESSION: int = int(os.environ.get("MAX_FILES_PER_SESSION", "50"))

    # ── Enterprise / Audit ───────────────────────────────────
    AUDIT_LOG_DIR: str = os.environ.get("AUDIT_LOG_DIR", "")

    # ── Trusted Proxies ──────────────────────────────────────
    TRUSTED_PROXIES_RAW: str = os.environ.get("TRUSTED_PROXIES", "127.0.0.1")

    @property
    def TRUSTED_PROXIES(self) -> set:
        return {ip.strip() for ip in self.TRUSTED_PROXIES_RAW.split(",") if ip.strip()}

    # ── Alerting ─────────────────────────────────────────────
    ALERT_WEBHOOK_URL: str  = os.environ.get("ALERT_WEBHOOK_URL", "")
    ALERT_EMAIL_TO: str     = os.environ.get("ALERT_EMAIL_TO", "")
    ALERT_EMAIL_FROM: str   = os.environ.get("ALERT_EMAIL_FROM", "")
    ALERT_SMTP_HOST: str    = os.environ.get("ALERT_SMTP_HOST", "")
    ALERT_SMTP_PORT: int    = int(os.environ.get("ALERT_SMTP_PORT", "587"))
    ALERT_SMTP_USER: str    = os.environ.get("ALERT_SMTP_USER", "")
    ALERT_SMTP_PASS: str    = os.environ.get("ALERT_SMTP_PASS", "")
    ALERT_COOLDOWN_SECONDS: int = int(os.environ.get("ALERT_COOLDOWN_SECONDS", "300"))
    ALERT_FAILURE_RATE_THRESHOLD: int = int(os.environ.get("ALERT_FAILURE_RATE_THRESHOLD", "10"))
    ALERT_REDIS_DOWN_SECONDS: int = int(os.environ.get("ALERT_REDIS_DOWN_SECONDS", "60"))
    ALERT_SESSION_SPIKE_THRESHOLD: int = int(os.environ.get("ALERT_SESSION_SPIKE_THRESHOLD", "500"))

    # ── CloudWatch ───────────────────────────────────────────
    CW_LOG_GROUP: str  = os.environ.get("CW_LOG_GROUP", "")
    CW_LOG_STREAM: str = os.environ.get("CW_LOG_STREAM", "")
    CW_REGION: str     = os.environ.get("CW_REGION", "ap-south-1")

    # ── Startup Validation ───────────────────────────────────
    @classmethod
    def validate(cls) -> None:
        """
        Validate required env vars at startup.
        Raises SystemExit with clear message if production config is invalid.
        """
        s = cls()
        is_prod = s.NODE_ENV == "production"

        # Validate TRUSTED_PROXIES IPs regardless of environment
        for raw_ip in s.TRUSTED_PROXIES:
            try:
                ipaddress.ip_address(raw_ip)
            except ValueError:
                print(
                    f"FATAL: TRUSTED_PROXIES contains invalid IP: '{raw_ip}'. "
                    "Each entry must be a valid IPv4 or IPv6 address.",
                    file=sys.stderr,
                )
                sys.exit(1)

        if not is_prod:
            return

        errors: List[str] = []

        if not s.CORS_ORIGINS_RAW:
            errors.append(
                "CORS_ORIGINS is not set. "
                "Set it to your domain(s), e.g.: CORS_ORIGINS=https://yourdomain.com"
            )
        elif _PLACEHOLDER in s.CORS_ORIGINS_RAW:
            errors.append(
                f"CORS_ORIGINS still contains placeholder '{_PLACEHOLDER}'. "
                "Replace with your actual domain."
            )

        if s.TURN_URLS_RAW and not s.TURN_CREDENTIAL:
            errors.append(
                "TURN_URLS is set but TURN_CREDENTIAL is empty. "
                "Set TURN_CREDENTIAL to your TURN server password."
            )

        if not s.REDIS_URL:
            errors.append(
                "REDIS_URL is not set. "
                "Production deployments require Redis for distributed session state."
            )
        elif s.REDIS_URL.startswith("redis://"):
            # [H-4] In production, plain redis:// is forbidden for EXTERNAL hosts.
            # Exception: local/container hostnames (docker-compose, loopback) are
            # exempt because TLS between containers on the same host is unnecessary
            # and ElastiCache is always reached via rediss://.
            try:
                parsed = urllib.parse.urlparse(s.REDIS_URL)
                host = (parsed.hostname or "").lower().split(".")[0]
                is_local = (
                    host in _LOCAL_REDIS_HOSTS
                    or (parsed.hostname or "").startswith("172.")   # docker bridge
                    or (parsed.hostname or "").startswith("10.")    # private network
                    or (parsed.hostname or "").startswith("192.168.")
                )
                if not is_local:
                    errors.append(
                        f"REDIS_URL uses plain redis:// (no TLS) with external host '{parsed.hostname}'. "
                        "External Redis in production must use rediss:// (TLS). "
                        "Example: REDIS_URL=rediss://:TOKEN@your-cluster.cache.amazonaws.com:6380/0"
                    )
                else:
                    log.warning(
                        "[H-4] REDIS_URL uses plain redis:// with local/container host — "
                        "TLS exemption applied. For external Redis, use rediss://."
                    )
            except Exception:
                # Unparseable URL — let other validators catch it
                pass

        if s.KEY_LENGTH < 8:
            errors.append(
                f"KEY_LENGTH={s.KEY_LENGTH} is dangerously short. "
                "Minimum recommended value is 8 (prefer 12+)."
            )

        if errors:
            print("=" * 70, file=sys.stderr)
            print("FATAL: DropKey startup validation failed (NODE_ENV=production)", file=sys.stderr)
            for e in errors:
                print(f"  ✗ {e}", file=sys.stderr)
            print("=" * 70, file=sys.stderr)
            sys.exit(1)

        if not s.METRICS_TOKEN:
            log.warning(
                "[C4] METRICS_TOKEN is not set — /metrics endpoint is not "
                "token-protected at the application layer. "
                "Relying on Nginx IP allowlist only."
            )


# ── AWS Secrets Manager helper ────────────────────────────────────────
def get_secret(secret_name: str, region: str = "ap-south-1") -> str:
    """
    [M-1] Retrieve a plaintext secret from AWS Secrets Manager.

    Requires IAM policy: secretsmanager:GetSecretValue on the target ARN.
    Falls back gracefully if boto3 is not installed or IAM credentials are
    unavailable — returns "" so the caller can fall back to env vars.

    Usage:
        from config import get_secret
        token = get_secret("dropkey/metrics_token") or os.environ.get("METRICS_TOKEN", "")
    """
    try:
        import boto3
        client = boto3.client("secretsmanager", region_name=region)
        response = client.get_secret_value(SecretId=secret_name)
        return response.get("SecretString", "")
    except ImportError:
        log.warning(
            "[M-1] boto3 not installed — cannot retrieve secret from Secrets Manager",
            extra={"secret_name": secret_name},
        )
        return ""
    except Exception as e:
        log.error(
            "[M-1] Failed to retrieve secret from Secrets Manager",
            extra={"secret_name": secret_name, "error": str(e)},
        )
        return ""
