"""Pinned oasdiff CLI runner with SHA-256 verification and strict output validation."""

from __future__ import annotations

import json
import platform
import shutil
import tempfile
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, TypeAdapter
from pydantic import ValidationError as PydanticValidationError

from packages.domain.config import TraceGuardSettings, get_settings
from packages.domain.errors import BinaryIntegrityError, SubprocessExecutionError
from packages.domain.logging import get_logger
from packages.security.subprocess_runner import run_safe_subprocess, verify_file_sha256

logger = get_logger(__name__)

PINNED_OASDIFF_VERSION = "1.42.0"

PINNED_BINARY_SHA256: dict[tuple[str, str], str] = {
    ("windows", "amd64"): "d05589d78ba81f58fb9a94724a7a4f7db911a39a40edbf1092925a15acc92162",
    ("linux", "amd64"): "72c03c2a10423f9f897d4eb68b60e21752da0bf92e3c211f4f54e2834e5cbe0c",
}


class RawOasdiffSource(BaseModel):
    """Source location emitted by oasdiff JSON changelog."""

    model_config = ConfigDict(extra="allow")

    file: str = ""
    line: int = 1
    column: int = 1
    endLine: int | None = None
    endColumn: int | None = None


class RawOasdiffChange(BaseModel):
    """Validated schema for a single oasdiff changelog --format json item."""

    model_config = ConfigDict(extra="allow")

    id: str
    text: str
    level: int
    operation: str = ""
    path: str = ""
    section: str = ""
    baseSource: RawOasdiffSource | None = None
    revisionSource: RawOasdiffSource | None = None
    fingerprint: str = ""


_CHANGELOG_ADAPTER = TypeAdapter(list[RawOasdiffChange])


def _current_platform_key() -> tuple[str, str]:
    sys_name = platform.system().lower()
    machine = platform.machine().lower()
    arch = "amd64" if machine in {"x86_64", "amd64"} else machine
    return sys_name, arch


class OasdiffRunner:
    """Executes verified pinned oasdiff binary safely on normalized spec files."""

    def __init__(self, settings: TraceGuardSettings | None = None) -> None:
        self._settings = settings or get_settings()

    def resolve_and_verify_binary(self) -> tuple[Path, str, str]:
        """Locate oasdiff binary, verify its SHA-256 digest, and verify its version string."""
        bin_path = self._resolve_binary_path()
        expected_sha = self._expected_sha256()
        verified_sha = verify_file_sha256(bin_path, expected_sha)

        ver_res = run_safe_subprocess(
            [str(bin_path), "--version"],
            timeout_seconds=min(10, self._settings.subprocess_timeout_seconds),
            max_output_bytes=4096,
        )
        if ver_res.returncode != 0:
            raise SubprocessExecutionError(
                f"oasdiff --version failed with exit code {ver_res.returncode}: {ver_res.stderr}"
            )
        version_text = ver_res.stdout.strip()
        if self._settings.oasdiff_version not in version_text:
            raise BinaryIntegrityError(
                f"oasdiff version mismatch: expected '{self._settings.oasdiff_version}', "
                f"got '{version_text}'"
            )
        return bin_path, verified_sha, version_text

    def _resolve_binary_path(self) -> Path:
        if self._settings.oasdiff_bin_path is not None:
            return self._settings.oasdiff_bin_path

        exe_name = "oasdiff.exe" if platform.system().lower() == "windows" else "oasdiff"
        local_bin = Path("bin") / exe_name
        if local_bin.exists():
            return local_bin

        which_path = shutil.which("oasdiff")
        if which_path:
            return Path(which_path)

        raise BinaryIntegrityError(
            "Pinned oasdiff binary not found. Run `uv run python scripts/install_oasdiff.py`."
        )

    def _expected_sha256(self) -> str:
        if self._settings.oasdiff_bin_sha256:
            return self._settings.oasdiff_bin_sha256.strip().lower()
        key = _current_platform_key()
        if key not in PINNED_BINARY_SHA256:
            raise BinaryIntegrityError(f"No pinned oasdiff SHA-256 configured for platform {key}")
        return PINNED_BINARY_SHA256[key]

    def run_changelog(
        self,
        old_oas3: dict[str, Any],
        new_oas3: dict[str, Any],
    ) -> tuple[list[RawOasdiffChange], str, str, str, str]:
        """Run oasdiff changelog --format json and validate the returned items.

        Returns (changes, binary_sha256, version_text, old_pretty_json, new_pretty_json).
        """
        bin_path, bin_sha, version_text = self.resolve_and_verify_binary()
        old_pretty = json.dumps(old_oas3, indent=2, sort_keys=True, ensure_ascii=True)
        new_pretty = json.dumps(new_oas3, indent=2, sort_keys=True, ensure_ascii=True)

        with tempfile.TemporaryDirectory(prefix="traceguard_diff_") as tmpdir:
            tmp = Path(tmpdir)
            old_file = tmp / "old_spec.json"
            new_file = tmp / "new_spec.json"
            old_file.write_text(old_pretty, encoding="utf-8")
            new_file.write_text(new_pretty, encoding="utf-8")

            res = run_safe_subprocess(
                [str(bin_path), "changelog", str(old_file), str(new_file), "--format", "json"],
                timeout_seconds=self._settings.subprocess_timeout_seconds,
                max_output_bytes=self._settings.max_subprocess_output_bytes,
            )

        if res.returncode != 0:
            raise SubprocessExecutionError(
                f"oasdiff changelog failed (code={res.returncode}): {res.stderr.strip()}",
                details={"returncode": res.returncode},
            )
        if res.truncated:
            raise SubprocessExecutionError("oasdiff output exceeded maximum allowed byte limit")

        raw_stdout = res.stdout.strip()
        if not raw_stdout or raw_stdout == "null":
            logger.info("oasdiff reported empty changelog", extra={"oasdiff_version": version_text})
            return [], bin_sha, version_text, old_pretty, new_pretty

        try:
            raw_parsed = json.loads(raw_stdout)
            if raw_parsed is None:
                return [], bin_sha, version_text, old_pretty, new_pretty
            validated = _CHANGELOG_ADAPTER.validate_python(raw_parsed)
        except (json.JSONDecodeError, PydanticValidationError) as exc:
            raise SubprocessExecutionError(
                f"Failed to validate raw oasdiff JSON output: {exc}",
                code="INVALID_CLI_OUTPUT",
            ) from exc

        return validated, bin_sha, version_text, old_pretty, new_pretty
