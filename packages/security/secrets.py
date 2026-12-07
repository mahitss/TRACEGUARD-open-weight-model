"""Secret detection and deterministic redaction for untrusted specs and repos."""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import PurePosixPath

_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "private_key_block",
        re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----"),
    ),
    ("stripe_key", re.compile(r"\b(?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{16,}\b")),
    ("adaption_key", re.compile(r"\bpt_(?:live|test)_[A-Za-z0-9_-]{12,}\b")),
    ("github_token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b")),
    ("github_pat", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b")),
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("twilio_sid_secret", re.compile(r"\b(?:SK|AC)[0-9a-fA-F]{32}\b")),
    ("bearer_token", re.compile(r"(?i)(Bearer\s+)[A-Za-z0-9._\-]{20,}")),
    (
        "generic_secret_assignment",
        re.compile(
            r"""(?i)\b(api_key|secret_key|access_token|auth_token|password|client_secret)\s*[:=]\s*["']([A-Za-z0-9_\-./+=]{12,})["']"""
        ),
    ),
)

_SENSITIVE_FILENAMES = frozenset(
    {
        ".env",
        ".env.local",
        ".env.production",
        ".env.development",
        "id_rsa",
        "id_ed25519",
        "credentials.json",
        ".npmrc",
        ".pypirc",
    }
)

_SENSITIVE_SUFFIXES = (".pem", ".key", ".p12", ".pfx", ".jks", ".keystore")


@dataclass(frozen=True)
class SecretScanResult:
    """Result of scanning and redacting secrets from text."""

    redacted_text: str
    findings_count: int
    finding_types: tuple[str, ...]


def is_sensitive_filename(relative_path: str) -> bool:
    """Return True if a relative file path names a known credential or key file."""
    norm = PurePosixPath(relative_path.replace("\\", "/"))
    name = norm.name.lower()
    if name in _SENSITIVE_FILENAMES or name.startswith(".env."):
        return True
    return any(name.endswith(suffix) for suffix in _SENSITIVE_SUFFIXES)


def scan_and_redact_secrets(text: str) -> SecretScanResult:
    """Detect and redact common secret patterns without altering non-secret code structure."""
    redacted = text
    total = 0
    found_types: list[str] = []

    for label, pattern in _SECRET_PATTERNS:
        if label == "bearer_token":
            matches = list(pattern.finditer(redacted))
            if matches:
                total += len(matches)
                found_types.append(label)
                redacted = pattern.sub(r"\1[REDACTED:BEARER_TOKEN]", redacted)
        elif label == "generic_secret_assignment":
            matches = list(pattern.finditer(redacted))
            if matches:
                total += len(matches)
                found_types.append(label)
                redacted = pattern.sub(r'\1="[REDACTED:SECRET]"', redacted)
        else:
            matches = list(pattern.finditer(redacted))
            if matches:
                total += len(matches)
                found_types.append(label)
                redacted = pattern.sub(f"[REDACTED:{label.upper()}]", redacted)

    return SecretScanResult(
        redacted_text=redacted,
        findings_count=total,
        finding_types=tuple(sorted(set(found_types))),
    )
