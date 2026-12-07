"""Safe subprocess execution and SHA-256 binary integrity checks."""

from __future__ import annotations

import hashlib
import os
import subprocess
from dataclasses import dataclass
from pathlib import Path

from packages.domain.errors import BinaryIntegrityError, SubprocessExecutionError


@dataclass(frozen=True)
class SafeSubprocessResult:
    """Captured output of a bounded, shell=False subprocess invocation."""

    returncode: int
    stdout: str
    stderr: str
    truncated: bool = False


def compute_file_sha256(file_path: Path) -> str:
    """Return lowercase hex SHA-256 digest of a file."""
    if not file_path.exists() or not file_path.is_file():
        raise BinaryIntegrityError(f"Binary not found at path: {file_path}")
    digest = hashlib.sha256()
    with file_path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest().lower()


def verify_file_sha256(file_path: Path, expected_sha256: str) -> str:
    """Verify a file's SHA-256 digest matches expected_sha256."""
    expected = expected_sha256.strip().lower()
    if not expected:
        raise BinaryIntegrityError("Expected SHA-256 checksum must not be empty")
    actual = compute_file_sha256(file_path)
    if actual != expected:
        raise BinaryIntegrityError(
            f"SHA-256 checksum mismatch for {file_path.name}",
            details={"expected": expected, "actual": actual},
        )
    return actual


def _sanitized_env() -> dict[str, str]:
    """Build a minimal environment omitting secrets and sensitive tokens."""
    allowlist = ("PATH", "PATHEXT", "SYSTEMROOT", "COMSPEC", "TEMP", "TMP", "HOME", "LANG")
    return {k: v for k in allowlist if (v := os.environ.get(k)) is not None}


def run_safe_subprocess(
    args: list[str],
    *,
    timeout_seconds: int = 30,
    max_output_bytes: int = 10_485_760,
    cwd: Path | None = None,
) -> SafeSubprocessResult:
    """Execute a subprocess with shell=False, scrubbed env, timeout, and output bounds."""
    if not args:
        raise SubprocessExecutionError("Subprocess argument list must not be empty")

    try:
        completed = subprocess.run(  # noqa: S603
            args,
            cwd=str(cwd) if cwd is not None else None,
            env=_sanitized_env(),
            shell=False,
            capture_output=True,
            timeout=timeout_seconds,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise SubprocessExecutionError(
            f"Subprocess timed out after {timeout_seconds}s: {Path(args[0]).name}",
            code="SUBPROCESS_TIMEOUT",
            details={"timeout_seconds": timeout_seconds},
        ) from exc
    except OSError as exc:
        raise SubprocessExecutionError(
            f"Subprocess failed to start: {exc}",
            code="SUBPROCESS_START_ERROR",
        ) from exc

    raw_out = completed.stdout or b""
    raw_err = completed.stderr or b""
    truncated = len(raw_out) > max_output_bytes or len(raw_err) > max_output_bytes
    if len(raw_out) > max_output_bytes:
        raw_out = raw_out[:max_output_bytes]
    if len(raw_err) > max_output_bytes:
        raw_err = raw_err[:max_output_bytes]

    return SafeSubprocessResult(
        returncode=completed.returncode,
        stdout=raw_out.decode("utf-8", errors="replace"),
        stderr=raw_err.decode("utf-8", errors="replace"),
        truncated=truncated,
    )
