"""Structured JSON logging utilities with recursive defense-in-depth redaction.

Supported redaction controls:
- Case-insensitive sensitive field-name redaction (e.g. ``api_key``,
  ``x-api-key``, ``authorization``, ``proxy-authorization``, ``token``,
  ``access_token``, ``refresh_token``, ``id_token``, ``secret``, ``password``,
  ``passwd``, ``pwd``, ``credential``, ``credentials``, ``cookie``,
  ``set-cookie``, ``private_key``, ``sha256_digest``, ``key_digest``).
- Inline text redaction for TRACEGUARD API keys (``tg_(live|dev|test)_...``),
  ``Bearer``/``Basic`` authorization values, header/assignment key-value pairs
  matching sensitive names, PEM private-key blocks, and URL userinfo passwords.
- Recursive redaction across formatted messages, nested dicts/mappings, lists,
  tuples, sets, frozensets, byte strings, object string representations, and
  formatted exception tracebacks (with cycle and depth guards).
- Preserves safe correlation keys (``key_id``, ``tenant_id``, ``request_id``,
  ``run_id``, ``trace_id``, ``span_id``, ``correlation_id``) by name while
  still scanning their string values for embedded secret patterns.

Limitations:
- Pattern- and key-name-based redaction is **not** a complete DLP guarantee.
  Unknown secret formats without a recognized prefix/key name, encoded/split
  secrets (e.g. base64 or chunked across fields), or secrets embedded inside
  unlabeled prose may escape redaction. Callers must avoid passing raw
  credentials or credential digests to loggers or exceptions.
"""

from __future__ import annotations

import json
import logging
import re
import sys
from collections.abc import Mapping
from datetime import UTC, datetime
from typing import Any

REDACTED = "[REDACTED]"
_MAX_REDACTION_DEPTH = 16

_SAFE_CORRELATION_KEYS = frozenset(
    {
        "key_id",
        "tenant_id",
        "request_id",
        "run_id",
        "trace_id",
        "span_id",
        "correlation_id",
        "event",
        "method",
        "path",
        "status_code",
    }
)

_SENSITIVE_EXACT_KEYS = frozenset(
    {
        "api_key",
        "api_keys",
        "api_keys_json",
        "x_api_key",
        "authorization",
        "proxy_authorization",
        "auth",
        "auth_header",
        "auth_token",
        "access_token",
        "refresh_token",
        "id_token",
        "bearer",
        "token",
        "tokens",
        "secret",
        "secrets",
        "client_secret",
        "password",
        "passwd",
        "pwd",
        "credential",
        "credentials",
        "sha256_digest",
        "key_digest",
        "credential_digest",
        "api_key_digest",
        "password_hash",
        "secret_hash",
        "cookie",
        "set_cookie",
        "private_key",
        "signing_key",
        "session_id",
    }
)

_SENSITIVE_KEY_SUFFIXES = (
    "_api_key",
    "_api_keys",
    "_authorization",
    "_access_token",
    "_refresh_token",
    "_id_token",
    "_auth_token",
    "_token",
    "_secret",
    "_password",
    "_passwd",
    "_pwd",
    "_credential",
    "_credentials",
    "_cookie",
    "_private_key",
    "_signing_key",
    "_key_digest",
    "_credential_digest",
    "_api_key_digest",
    "_password_hash",
    "_secret_hash",
)

_TG_API_KEY_RE = re.compile(r"\btg_(?:live|dev|test)_[A-Za-z0-9_-]{8,}\b")
_PEM_PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
    re.DOTALL,
)
_AUTH_SCHEME_RE = re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]+")
_URL_USERINFO_RE = re.compile(r"(https?://)([^/\s:@]+):([^/\s@]+)@")
_KV_SECRET_RE = re.compile(
    r"(?i)(\b(?:x[-_]api[-_]key|api[-_]key|authorization|proxy[-_]authorization|"
    r"access[-_]token|refresh[-_]token|id[-_]token|auth[-_]token|token|client[-_]secret|"
    r"private[-_]key|signing[-_]key|sha256[-_]digest|key[-_]digest|"
    r"credential[-_]digest|api[-_]key[-_]digest|secret|password|passwd|pwd|"
    r"cookie|set[-_]cookie|credential)\s*[\"']?\s*[:=]\s*[\"']?)"
    r"([^\"'\s,;&}\]\)]+)"
)


def _normalize_key(key: str) -> str:
    return key.strip().lower().replace("-", "_").replace(" ", "_")


def is_sensitive_field_name(key: str) -> bool:
    """Return True if a field name indicates credential or secret material."""
    normalized = _normalize_key(key)
    if normalized in _SAFE_CORRELATION_KEYS:
        return False
    if normalized in _SENSITIVE_EXACT_KEYS:
        return True
    return normalized.endswith(_SENSITIVE_KEY_SUFFIXES)


def redact_text(text: str) -> str:
    """Apply supported inline secret-redaction patterns to a string."""
    redacted = _PEM_PRIVATE_KEY_RE.sub(REDACTED, text)
    redacted = _TG_API_KEY_RE.sub(REDACTED, redacted)
    redacted = _AUTH_SCHEME_RE.sub(rf"\1 {REDACTED}", redacted)
    redacted = _URL_USERINFO_RE.sub(rf"\1{REDACTED}:{REDACTED}@", redacted)
    redacted = _KV_SECRET_RE.sub(rf"\1{REDACTED}", redacted)
    return redacted


def _safe_str(value: Any) -> str:
    try:
        return str(value)
    except Exception:
        return "[UNSERIALIZABLE]"


def redact_value(value: Any, *, _depth: int = 0, _seen: set[int] | None = None) -> Any:
    """Recursively redact values into JSON-safe redacted structures."""
    if _depth >= _MAX_REDACTION_DEPTH:
        return "[MAX_DEPTH_EXCEEDED]"
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, str):
        return redact_text(value)
    if isinstance(value, (bytes, bytearray)):
        return redact_text(bytes(value).decode("utf-8", errors="replace"))

    seen = set() if _seen is None else _seen
    if isinstance(value, Mapping):
        obj_id = id(value)
        if obj_id in seen:
            return "[CYCLIC_REF]"
        seen.add(obj_id)
        try:
            result: dict[str, Any] = {}
            for raw_key, raw_val in value.items():
                key_str = redact_text(_safe_str(raw_key))
                if is_sensitive_field_name(_safe_str(raw_key)):
                    result[key_str] = REDACTED
                else:
                    result[key_str] = redact_value(raw_val, _depth=_depth + 1, _seen=seen)
            return result
        finally:
            seen.remove(obj_id)

    if isinstance(value, (list, tuple, set, frozenset)):
        obj_id = id(value)
        if obj_id in seen:
            return "[CYCLIC_REF]"
        seen.add(obj_id)
        try:
            items: list[Any] = list(value)
            if isinstance(value, (set, frozenset)):
                items.sort(key=_safe_str)
            return [redact_value(item, _depth=_depth + 1, _seen=seen) for item in items]
        finally:
            seen.remove(obj_id)

    return redact_text(_safe_str(value))


class JsonLogFormatter(logging.Formatter):
    """Formats log records as single-line secret-redacted JSON payloads."""

    _RESERVED = frozenset(
        {
            "name",
            "msg",
            "args",
            "levelname",
            "levelno",
            "pathname",
            "filename",
            "module",
            "exc_info",
            "exc_text",
            "stack_info",
            "lineno",
            "funcName",
            "created",
            "msecs",
            "relativeCreated",
            "thread",
            "threadName",
            "processName",
            "process",
            "message",
            "taskName",
        }
    )

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "timestamp": datetime.now(UTC).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": redact_text(record.getMessage()),
        }
        for key, value in record.__dict__.items():
            if key not in self._RESERVED and not key.startswith("_"):
                safe_key = redact_text(key)
                if is_sensitive_field_name(key):
                    payload[safe_key] = REDACTED
                else:
                    payload[safe_key] = redact_value(value)
        if record.exc_info:
            payload["exception"] = redact_text(self.formatException(record.exc_info))
        elif record.exc_text:
            payload["exception"] = redact_text(record.exc_text)
        if record.stack_info:
            payload["stack_info"] = redact_text(record.stack_info)
        return json.dumps(payload, default=lambda v: redact_text(_safe_str(v)), ensure_ascii=True)


def configure_logging(level: str = "INFO") -> None:
    """Configure root logger with structured JSON handler."""
    root = logging.getLogger()
    root.setLevel(getattr(logging, level.upper(), logging.INFO))
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(JsonLogFormatter())
    root.handlers.clear()
    root.addHandler(handler)


def get_logger(name: str) -> logging.Logger:
    """Return a named logger."""
    return logging.getLogger(name)
