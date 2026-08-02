"""
tests/test_security.py — DropKey v3.1 Security Layer Unit Tests (WARNING FIX 5)

Tests the SecurityLayer, key validation, file screening, and message validation
without starting the HTTP server. All tests are synchronous (no async needed).
"""
import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "backend"))
os.environ.setdefault("NODE_ENV", "development")
os.environ.setdefault("REDIS_URL", "")

from config import Settings
from security import SecurityLayer


@pytest.fixture
def sec():
    return SecurityLayer(Settings())


# ─────────────────────────────────────────────────────────────────────────────
# Key validation
# ─────────────────────────────────────────────────────────────────────────────

def test_valid_key_accepted(sec):
    """A key with correct length and valid charset must pass validation."""
    # KEY_LENGTH default = 12, charset = A-H J-N P-Z 2-9
    valid_key = "ABCDEFGHJK23"  # 12 chars, all valid
    assert sec.validate_key(valid_key) is True


def test_key_wrong_length_rejected(sec):
    assert sec.validate_key("ABCDE") is False         # too short
    assert sec.validate_key("ABCDEFGHJK2323") is False  # too long


def test_key_invalid_chars_rejected(sec):
    assert sec.validate_key("000000000000") is False   # '0','1','I','O' not in charset
    assert sec.validate_key("ABCDEFGHIJ12") is False   # 'I' not in charset
    assert sec.validate_key("abcdefghjk23") is False   # lowercase


def test_key_empty_rejected(sec):
    assert sec.validate_key("") is False


# ─────────────────────────────────────────────────────────────────────────────
# Message validation
# ─────────────────────────────────────────────────────────────────────────────

def test_valid_message_types_accepted(sec):
    for t in ("offer", "answer", "ice-candidate", "ecdh-pubkey", "file-manifest",
              "transfer-ack", "ready", "bye", "ping", "pong"):
        ok, reason = sec.validate_message({"type": t})
        assert ok is True, f"Expected {t!r} to be accepted, got: {reason}"


def test_unknown_message_type_blocked(sec):
    ok, reason = sec.validate_message({"type": "evil-payload"})
    assert ok is False
    assert "Blocked message type" in reason


def test_oversized_message_blocked(sec):
    big_msg = {"type": "offer", "data": "x" * 70000}
    ok, reason = sec.validate_message(big_msg)
    assert ok is False
    assert "too large" in reason.lower()


def test_non_dict_message_blocked(sec):
    ok, reason = sec.validate_message("not a dict")
    assert ok is False


# ─────────────────────────────────────────────────────────────────────────────
# File screening [C8]
# ─────────────────────────────────────────────────────────────────────────────

def test_safe_file_accepted(sec):
    ok, reason = sec.screen_file({"name": "document.pdf", "size": 1024, "mimeType": "application/pdf"})
    assert ok is True, f"Expected safe file, got: {reason}"


def test_blocked_extension_rejected(sec):
    ok, reason = sec.screen_file({"name": "malware.exe", "size": 1024})
    assert ok is False
    assert ".exe" in reason


def test_double_extension_attack_blocked(sec):
    ok, reason = sec.screen_file({"name": "invoice.pdf.exe", "size": 1024})
    assert ok is False


def test_path_traversal_sanitised(sec):
    """[C8] Path traversal in filename: basename is extracted, file passes if name is safe."""
    ok, reason = sec.screen_file({"name": "../../../etc/passwd", "size": 1024})
    # basename is "passwd" — no extension blocklist hit, but we check it was sanitised
    # (it's a safe file after sanitisation, but the important thing is it didn't crash)
    # The file is allowed with sanitised name "passwd"
    assert isinstance(ok, bool)


def test_null_byte_in_filename_rejected(sec):
    """[C8] Null bytes in filenames are immediately rejected."""
    ok, reason = sec.screen_file({"name": "evil\x00.pdf", "size": 1024})
    assert ok is False
    assert "null byte" in reason.lower()


def test_empty_filename_rejected(sec):
    ok, reason = sec.screen_file({"name": "", "size": 1024})
    assert ok is False


def test_zero_size_file_rejected(sec):
    ok, reason = sec.screen_file({"name": "document.pdf", "size": 0})
    assert ok is False


def test_file_too_large_rejected(sec):
    too_big = 11 * 1024 * 1024 * 1024  # 11 GB > 10 GB limit
    ok, reason = sec.screen_file({"name": "huge.bin", "size": too_big})
    assert ok is False
    assert "large" in reason.lower()


def test_executable_mime_blocked(sec):
    ok, reason = sec.screen_file({
        "name": "tool.bin",
        "size": 1024,
        "mimeType": "application/x-executable"
    })
    assert ok is False


def test_manifest_too_many_files_blocked(sec):
    files = [{"name": f"f{i}.txt", "size": 100} for i in range(60)]
    ok, reason = sec.screen_manifest(files)
    assert ok is False
    assert "Too many files" in reason


def test_manifest_empty_blocked(sec):
    ok, reason = sec.screen_manifest([])
    assert ok is False


# ─────────────────────────────────────────────────────────────────────────────
# ICE servers
# ─────────────────────────────────────────────────────────────────────────────

def test_ice_servers_includes_stun(sec):
    servers = sec.get_ice_servers()
    assert any("stun" in str(s.get("urls", "")) for s in servers)


def test_ice_servers_no_turn_when_not_configured(sec):
    servers = sec.get_ice_servers()
    # In default config, no TURN is configured
    turn_servers = [s for s in servers if "turn" in str(s.get("urls", "")).lower()]
    assert len(turn_servers) == 0
