"""Safe YAML/JSON parsing bounds and external $ref restriction controls."""

from __future__ import annotations

import json
from typing import Any, Protocol
from urllib.parse import urlparse

import yaml
from yaml.nodes import Node

from packages.domain.errors import (
    ExternalRefForbiddenError,
    MalformedSpecError,
    ResourceLimitError,
    SecurityViolationError,
)


class _NoAliasSafeLoader(yaml.SafeLoader):
    """YAML SafeLoader that rejects anchors/aliases to prevent Billion Laughs bombs."""

    def __init__(self, stream: str) -> None:
        super().__init__(stream)
        self._node_count = 0

    def compose_node(self, parent: Node | None, index: Any) -> Node | None:
        if self.check_event(yaml.AliasEvent):
            raise SecurityViolationError(
                "YAML aliases are forbidden in untrusted OpenAPI specifications",
                code="YAML_ALIAS_FORBIDDEN",
            )
        self._node_count += 1
        return super().compose_node(parent, index)


def _ignore_aliases(_self: Any, _data: Any) -> bool:
    return True


def validate_spec_bytes(raw_bytes: bytes, *, max_bytes: int) -> str:
    """Validate raw byte length, null bytes, and UTF-8 decoding before parsing."""
    if not raw_bytes:
        raise MalformedSpecError("Specification payload is empty")
    if len(raw_bytes) > max_bytes:
        raise ResourceLimitError(
            f"Specification size {len(raw_bytes)} bytes exceeds max limit {max_bytes} bytes",
            details={"size_bytes": len(raw_bytes), "max_bytes": max_bytes},
        )
    if b"\x00" in raw_bytes:
        raise SecurityViolationError(
            "Null bytes are not permitted in OpenAPI specifications",
            code="NULL_BYTE_FORBIDDEN",
        )
    try:
        return raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise MalformedSpecError(f"Specification is not valid UTF-8: {exc}") from exc


def enforce_tree_limits(
    obj: Any,
    *,
    max_depth: int,
    max_nodes: int,
) -> int:
    """Iteratively validate nesting depth and total node count of parsed YAML/JSON."""
    stack: list[tuple[Any, int]] = [(obj, 1)]
    node_count = 0

    while stack:
        current, depth = stack.pop()
        if depth > max_depth:
            raise ResourceLimitError(
                f"Specification nesting depth {depth} exceeds max depth {max_depth}",
                details={"depth": depth, "max_depth": max_depth},
            )
        node_count += 1
        if node_count > max_nodes:
            raise ResourceLimitError(
                f"Specification node count exceeds max limit {max_nodes}",
                details={"max_nodes": max_nodes},
            )
        if isinstance(current, dict):
            for key, value in current.items():
                if not isinstance(key, (str, int, float, bool)):
                    raise MalformedSpecError(
                        f"Unsupported non-scalar mapping key type: {type(key).__name__}"
                    )
                stack.append((value, depth + 1))
        elif isinstance(current, list):
            for item in current:
                stack.append((item, depth + 1))

    return node_count


def find_external_refs(obj: Any) -> list[tuple[str, str]]:
    """Return list of (json_path, ref_value) for any non-document-local $ref."""
    external_refs: list[tuple[str, str]] = []
    stack: list[tuple[Any, str]] = [(obj, "$")]

    while stack:
        current, path = stack.pop()
        if isinstance(current, dict):
            for key, value in current.items():
                child_path = f"{path}.{key}"
                if key == "$ref" and isinstance(value, str):
                    stripped = value.strip()
                    if not stripped.startswith("#"):
                        external_refs.append((child_path, stripped))
                    else:
                        parsed = urlparse(stripped)
                        if parsed.scheme or parsed.netloc:
                            external_refs.append((child_path, stripped))
                else:
                    stack.append((value, child_path))
        elif isinstance(current, list):
            for idx, item in enumerate(current):
                stack.append((item, f"{path}[{idx}]"))

    return external_refs


def parse_untrusted_spec_text(
    text: str,
    *,
    max_depth: int = 64,
    max_nodes: int = 500_000,
    allow_external_refs: bool = False,
) -> dict[str, Any]:
    """Safely parse YAML/JSON OpenAPI text with strict limits and $ref controls."""
    stripped = text.lstrip()
    parsed: Any
    if stripped.startswith("{"):
        try:
            parsed = json.loads(text)
        except json.JSONDecodeError as exc:
            raise MalformedSpecError(f"Malformed JSON specification: {exc}") from exc
    else:
        loader = _NoAliasSafeLoader(text)
        try:
            parsed = loader.get_single_data()
        except SecurityViolationError:
            raise
        except yaml.YAMLError as exc:
            raise MalformedSpecError(f"Malformed YAML specification: {exc}") from exc
        finally:
            loader.dispose()

    if not isinstance(parsed, dict):
        raise MalformedSpecError("OpenAPI root document must be a JSON object or YAML mapping")

    enforce_tree_limits(parsed, max_depth=max_depth, max_nodes=max_nodes)

    if not allow_external_refs:
        external = find_external_refs(parsed)
        if external:
            raise ExternalRefForbiddenError(
                f"External $ref references are disabled ({len(external)} detected)",
                details={"external_refs": external[:10]},
            )

    return parsed


class AsyncReadableStream(Protocol):
    """Protocol for chunk-readable asynchronous upload streams."""

    async def read(self, size: int = -1) -> bytes: ...
    async def close(self) -> Any: ...


async def read_bounded_async_upload(
    stream: AsyncReadableStream,
    *,
    max_bytes: int,
    chunk_size: int = 65_536,
    label: str = "upload",
) -> bytes:
    """Incrementally read an async upload in fixed chunks without trusting Content-Length.

    Stops reading and raises ResourceLimitError (HTTP 413) immediately if streamed bytes
    exceed max_bytes, clearing buffered memory and always closing stream resources.
    """
    if max_bytes < 1:
        raise ValueError("max_bytes must be positive")
    if chunk_size < 1:
        raise ValueError("chunk_size must be positive")

    buf = bytearray()
    total = 0
    try:
        while True:
            remaining = max_bytes - total
            to_read = min(chunk_size, remaining + 1)
            chunk = await stream.read(to_read)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                buf.clear()
                raise ResourceLimitError(
                    f"Uploaded {label} size exceeds maximum allowed limit of {max_bytes} bytes",
                    details={"label": label, "max_bytes": max_bytes, "bytes_read": total},
                )
            buf.extend(chunk)
        return bytes(buf)
    finally:
        buf.clear()
        await stream.close()
