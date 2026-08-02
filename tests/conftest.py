"""
conftest.py — Shared pytest configuration for DropKey v3.1 test suite.

Ensures the backend/ directory is always on sys.path regardless of where
pytest is invoked from, and sets safe environment defaults so the app
starts without a real Redis connection or production secrets.
"""
import os
import sys

# ── Path setup ────────────────────────────────────────────────────────────────
_backend_dir = os.path.join(os.path.dirname(__file__), "..", "backend")
if _backend_dir not in sys.path:
    sys.path.insert(0, _backend_dir)

# ── Minimal safe defaults ─────────────────────────────────────────────────────
# These must be set BEFORE any module imports to prevent Settings.validate()
# from failing in development/test environments.
os.environ.setdefault("NODE_ENV",      "development")
os.environ.setdefault("REDIS_URL",     "")
os.environ.setdefault("CORS_ORIGINS",  "http://localhost")
os.environ.setdefault("KEY_LENGTH",    "12")
os.environ.setdefault("METRICS_TOKEN", "")
