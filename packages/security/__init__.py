"""Security boundary utilities for untrusted specs, archives, secrets, and subprocesses."""

from packages.security.archive import (
    is_safe_workspace_path,
    iter_safe_workspace_files,
    safe_extract_zip,
)
from packages.security.limits import (
    AsyncReadableStream,
    enforce_tree_limits,
    find_external_refs,
    parse_untrusted_spec_text,
    read_bounded_async_upload,
    validate_spec_bytes,
)
from packages.security.secrets import (
    SecretScanResult,
    is_sensitive_filename,
    scan_and_redact_secrets,
)
from packages.security.subprocess_runner import (
    SafeSubprocessResult,
    compute_file_sha256,
    run_safe_subprocess,
    verify_file_sha256,
)

__all__ = [
    "AsyncReadableStream",
    "SafeSubprocessResult",
    "SecretScanResult",
    "compute_file_sha256",
    "enforce_tree_limits",
    "find_external_refs",
    "is_safe_workspace_path",
    "is_sensitive_filename",
    "iter_safe_workspace_files",
    "parse_untrusted_spec_text",
    "read_bounded_async_upload",
    "run_safe_subprocess",
    "safe_extract_zip",
    "scan_and_redact_secrets",
    "validate_spec_bytes",
    "verify_file_sha256",
]
