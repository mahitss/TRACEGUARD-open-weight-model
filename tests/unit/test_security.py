"""Security boundary tests for untrusted OpenAPI specs, archives, secrets, and subprocesses."""

from __future__ import annotations

import io
import zipfile
from pathlib import Path

import pytest
from packages.domain.errors import (
    BinaryIntegrityError,
    ExternalRefForbiddenError,
    ResourceLimitError,
    SecurityViolationError,
    SubprocessExecutionError,
)
from packages.security.archive import iter_safe_workspace_files, safe_extract_zip
from packages.security.limits import (
    parse_untrusted_spec_text,
    read_bounded_async_upload,
    validate_spec_bytes,
)
from packages.security.secrets import is_sensitive_filename, scan_and_redact_secrets
from packages.security.subprocess_runner import run_safe_subprocess, verify_file_sha256

pytestmark = pytest.mark.security


def test_rejects_oversized_and_null_byte_specs() -> None:
    with pytest.raises(ResourceLimitError):
        validate_spec_bytes(b"a" * 2048, max_bytes=1024)

    with pytest.raises(SecurityViolationError):
        validate_spec_bytes(b'{"openapi": "3.0.3"}\x00', max_bytes=4096)


def test_rejects_yaml_billion_laughs_alias_bomb() -> None:
    yaml_bomb = """
openapi: "3.0.3"
info:
  title: Bomb
  version: "1.0"
x-a: &a ["lol", "lol", "lol"]
x-b: &b [*a, *a, *a]
paths: {}
"""
    with pytest.raises(SecurityViolationError, match="aliases"):
        parse_untrusted_spec_text(yaml_bomb)


def test_rejects_excessive_nesting_depth_and_node_count() -> None:
    deep_obj: dict[str, object] = {}
    cur = deep_obj
    for _ in range(30):
        nxt: dict[str, object] = {}
        cur["nested"] = nxt
        cur = nxt

    import json

    with pytest.raises(ResourceLimitError, match="depth"):
        parse_untrusted_spec_text(json.dumps(deep_obj), max_depth=10)

    wide = {
        "openapi": "3.0.3",
        "info": {"title": "W", "version": "1"},
        "paths": {},
        "x": list(range(200)),
    }
    with pytest.raises(ResourceLimitError, match="node count"):
        parse_untrusted_spec_text(json.dumps(wide), max_nodes=50)


@pytest.mark.parametrize(
    "bad_ref",
    [
        "http://169.254.169.254/latest/meta-data/",
        "https://evil.example.com/schema.json",
        "file:///etc/passwd",
        "../shared/common.yaml#/User",
    ],
)
def test_blocks_external_refs(bad_ref: str) -> None:
    spec = f"""
{{
  "openapi": "3.0.3",
  "info": {{"title": "SSRF", "version": "1.0"}},
  "paths": {{
    "/x": {{
      "get": {{
        "responses": {{
          "200": {{
            "description": "ok",
            "content": {{"application/json": {{"schema": {{"$ref": "{bad_ref}"}}}}}}
          }}
        }}
      }}
    }}
  }}
}}
"""
    with pytest.raises(ExternalRefForbiddenError):
        parse_untrusted_spec_text(spec, allow_external_refs=False)


def test_safe_extract_zip_blocks_path_traversal_and_symlinks(tmp_path: Path) -> None:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("../../outside.py", "print('pwned')")
    with pytest.raises(SecurityViolationError, match="traversal"):
        safe_extract_zip(buf.getvalue(), tmp_path / "out1")

    buf_sym = io.BytesIO()
    with zipfile.ZipFile(buf_sym, "w") as zf:
        info = zipfile.ZipInfo("link.py")
        info.create_system = 3
        info.external_attr = (0o120777 << 16)
        zf.writestr(info, "/etc/passwd")
    with pytest.raises(SecurityViolationError, match="Symlink"):
        safe_extract_zip(buf_sym.getvalue(), tmp_path / "out2")


def test_iter_safe_workspace_skips_sensitive_files(tmp_path: Path) -> None:
    (tmp_path / ".env").write_text("SECRET=123", encoding="utf-8")
    (tmp_path / "client.py").write_text("x = 1", encoding="utf-8")
    files = list(iter_safe_workspace_files(tmp_path))
    assert [rel for rel, _ in files] == ["client.py"]
    assert is_sensitive_filename(".env.production")
    assert is_sensitive_filename("certs/private.pem")


def test_secret_detection_and_redaction() -> None:
    sample = (
        'STRIPE="sk_live_51ABCdef1234567890XYZ"\n'
        'ADAPTION="pt_live_abc1234567890"\n'
        'GH="ghp_1234567890abcdef1234567890abcdef"\n'
        'AUTH="Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.payload"\n'
    )
    res = scan_and_redact_secrets(sample)
    assert res.findings_count >= 4
    assert "sk_live_" not in res.redacted_text
    assert "pt_live_" not in res.redacted_text
    assert "ghp_" not in res.redacted_text
    assert "[REDACTED:" in res.redacted_text


def test_subprocess_checksum_and_timeout(tmp_path: Path) -> None:
    dummy = tmp_path / "tool.bin"
    dummy.write_bytes(b"hello")
    with pytest.raises(BinaryIntegrityError):
        verify_file_sha256(dummy, "0" * 64)

    import sys

    with pytest.raises(SubprocessExecutionError, match="timed out"):
        run_safe_subprocess([sys.executable, "-c", "import time; time.sleep(2)"], timeout_seconds=1)


class _CountingAsyncStream:
    """Mock chunked async stream verifying incremental reads stop early and always close."""

    def __init__(self, payload: bytes) -> None:
        self._payload = payload
        self._offset = 0
        self.bytes_pulled = 0
        self.read_calls = 0
        self.closed = False

    async def read(self, size: int = -1) -> bytes:
        self.read_calls += 1
        if self._offset >= len(self._payload):
            return b""
        take = len(self._payload) - self._offset if size < 0 else size
        chunk = self._payload[self._offset : self._offset + take]
        self._offset += len(chunk)
        self.bytes_pulled += len(chunk)
        return chunk

    async def close(self) -> None:
        self.closed = True


@pytest.mark.asyncio
async def test_bounded_async_upload_stops_early_and_closes_on_limit() -> None:
    exact = _CountingAsyncStream(b"x" * 100)
    data = await read_bounded_async_upload(exact, max_bytes=100, chunk_size=32, label="spec")
    assert len(data) == 100
    assert exact.closed is True

    huge = _CountingAsyncStream(b"x" * 10_000)
    with pytest.raises(ResourceLimitError, match="exceeds maximum"):
        await read_bounded_async_upload(huge, max_bytes=100, chunk_size=32, label="spec")
    assert huge.closed is True
    assert huge.bytes_pulled == 101
    assert huge.read_calls == 4

