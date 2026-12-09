"""Safe OpenAPI 2.0, 3.0, and 3.1 parser and structural validator."""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any

from packages.contracts.normalizer import canonicalize_spec, try_build_operation_identity
from packages.domain.config import TraceGuardSettings, get_settings
from packages.domain.errors import MalformedSpecError
from packages.domain.models import OpenAPIVersion, OperationIdentity, SpecDocument
from packages.security.limits import parse_untrusted_spec_text, validate_spec_bytes
from packages.security.secrets import scan_and_redact_secrets


def _detect_openapi_version(spec: dict[str, Any]) -> tuple[str, OpenAPIVersion]:
    """Detect and validate Swagger 2.0 or OpenAPI 3.0 / 3.1 version header."""
    if "swagger" in spec:
        raw_ver = str(spec["swagger"]).strip()
        if raw_ver != "2.0":
            raise MalformedSpecError(f"Unsupported Swagger version '{raw_ver}'; expected '2.0'")
        return raw_ver, OpenAPIVersion.OPENAPI_2_0

    if "openapi" in spec:
        raw_ver = str(spec["openapi"]).strip()
        if raw_ver.startswith("3.0.") or raw_ver == "3.0":
            return raw_ver, OpenAPIVersion.OPENAPI_3_0
        if raw_ver.startswith("3.1.") or raw_ver == "3.1":
            return raw_ver, OpenAPIVersion.OPENAPI_3_1
        raise MalformedSpecError(
            f"Unsupported OpenAPI version '{raw_ver}'; supported versions are 2.0, 3.0.x, 3.1.x"
        )

    raise MalformedSpecError("Specification missing required 'swagger' or 'openapi' version field")


def _validate_structure(spec: dict[str, Any], version: OpenAPIVersion) -> list[str]:
    """Validate core structural invariants of an OpenAPI 2.0 / 3.0 / 3.1 document."""
    warnings: list[str] = []
    info = spec.get("info")
    if not isinstance(info, dict):
        raise MalformedSpecError("Specification 'info' field must be an object")
    if "title" not in info or "version" not in info:
        raise MalformedSpecError("Specification 'info' object must declare 'title' and 'version'")

    paths = spec.get("paths")
    if version == OpenAPIVersion.OPENAPI_3_1:
        has_surface = any(
            isinstance(spec.get(k), dict) for k in ("paths", "webhooks", "components")
        )
        if not has_surface:
            raise MalformedSpecError(
                "OpenAPI 3.1 document must define at least one of "
                "'paths', 'webhooks', or 'components'"
            )
    elif not isinstance(paths, dict):
        raise MalformedSpecError("Specification must define a 'paths' mapping object")

    if paths is not None:
        if not isinstance(paths, dict):
            raise MalformedSpecError("Specification 'paths' must be a mapping object")
        for path_key, path_item in paths.items():
            if not isinstance(path_key, str) or not path_key.startswith("/"):
                raise MalformedSpecError(
                    f"Invalid OpenAPI path key '{path_key}'; must start with '/'"
                )
            if not isinstance(path_item, dict):
                raise MalformedSpecError(f"Path item '{path_key}' must be an object")

    if not paths:
        warnings.append("Specification defines zero paths")
    return warnings


def _resolve_json_pointer(root: dict[str, Any], pointer: str) -> bool:
    """Return True if a local #/... JSON pointer resolves inside root."""
    if pointer in {"#", "#/"}:
        return True
    if not pointer.startswith("#/"):
        return False
    parts = [p.replace("~1", "/").replace("~0", "~") for p in pointer[2:].split("/")]
    cur: Any = root
    for part in parts:
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        elif isinstance(cur, list) and part.isdigit() and int(part) < len(cur):
            cur = cur[int(part)]
        else:
            return False
    return True


def _audit_local_refs(spec: dict[str, Any]) -> list[str]:
    """Check local JSON pointers for dangling references without expanding cycles."""
    warnings: list[str] = []
    dangling: list[str] = []
    stack: list[Any] = [spec]
    while stack:
        cur = stack.pop()
        if isinstance(cur, dict):
            ref = cur.get("$ref")
            if isinstance(ref, str) and ref.startswith("#"):
                if not _resolve_json_pointer(spec, ref):
                    dangling.append(ref)
            for v in cur.values():
                if isinstance(v, (dict, list)):
                    stack.append(v)
        elif isinstance(cur, list):
            for item in cur:
                if isinstance(item, (dict, list)):
                    stack.append(item)
    if dangling:
        sample = ", ".join(sorted(set(dangling))[:5])
        warnings.append(f"Detected {len(dangling)} dangling local $ref pointer(s): {sample}")
    return warnings


def _count_endpoints_and_schemas(
    oas3: dict[str, Any],
) -> tuple[list[str], list[OperationIdentity], int]:
    """Count HTTP method endpoints, canonical operations, and schemas in normalized OAS 3 spec."""
    http_methods = {"get", "put", "post", "delete", "options", "head", "patch", "trace"}
    endpoints: list[str] = []
    operations: list[OperationIdentity] = []
    seen_ops: set[tuple[str, str]] = set()
    for path_key, path_item in (oas3.get("paths") or {}).items():
        if not isinstance(path_item, dict):
            continue
        for method in sorted(path_item.keys()):
            if method.lower() in http_methods:
                endpoints.append(f"{method.upper()} {path_key}")
                op_id = try_build_operation_identity(method, str(path_key))
                if op_id is not None and op_id.as_tuple() not in seen_ops:
                    seen_ops.add(op_id.as_tuple())
                    operations.append(op_id)

    schemas = (oas3.get("components") or {}).get("schemas") or {}
    schema_count = len(schemas) if isinstance(schemas, dict) else 0
    return endpoints, operations, schema_count


def _redact_spec_secrets(obj: Any) -> tuple[Any, int]:
    """Recursively scan string fields in parsed OpenAPI data and redact embedded secrets."""
    count = 0
    if isinstance(obj, str):
        res = scan_and_redact_secrets(obj)
        return res.redacted_text, res.findings_count
    if isinstance(obj, list):
        out_list = []
        for item in obj:
            cleaned, c = _redact_spec_secrets(item)
            count += c
            out_list.append(cleaned)
        return out_list, count
    if isinstance(obj, dict):
        out_dict: dict[str, Any] = {}
        for k, v in obj.items():
            cleaned, c = _redact_spec_secrets(v)
            count += c
            out_dict[k] = cleaned
        return out_dict, count
    return obj, 0


def parse_openapi_bytes(
    raw_bytes: bytes,
    *,
    spec_id: str = "spec",
    settings: TraceGuardSettings | None = None,
) -> SpecDocument:
    """Safely parse, validate, redact secrets, and normalize OpenAPI 2.0 / 3.0 / 3.1 bytes."""
    cfg = settings or get_settings()
    raw_sha256 = hashlib.sha256(raw_bytes).hexdigest()
    text = validate_spec_bytes(raw_bytes, max_bytes=cfg.max_spec_bytes)
    parsed = parse_untrusted_spec_text(
        text,
        max_depth=cfg.max_yaml_depth,
        max_nodes=cfg.max_yaml_nodes,
        allow_external_refs=cfg.allow_external_refs,
    )

    declared_ver, norm_ver = _detect_openapi_version(parsed)
    warnings = _validate_structure(parsed, norm_ver)
    warnings.extend(_audit_local_refs(parsed))

    cleaned_spec, redacted_count = _redact_spec_secrets(parsed)
    if redacted_count > 0:
        warnings.append(f"Redacted {redacted_count} potential secret literal(s) in spec content")

    canonical, oas3, canonical_sha256 = canonicalize_spec(cleaned_spec, norm_ver)
    endpoints, operations, schema_count = _count_endpoints_and_schemas(oas3)
    info = cleaned_spec.get("info") or {}

    return SpecDocument(
        spec_id=spec_id,
        raw_sha256=raw_sha256,
        canonical_sha256=canonical_sha256,
        declared_version=declared_ver,
        normalized_version=norm_ver,
        title=str(info.get("title") or ""),
        api_version=str(info.get("version") or ""),
        endpoint_count=len(endpoints),
        schema_count=schema_count,
        endpoints=endpoints,
        operations=operations,
        canonical_spec=canonical,
        normalized_openapi3_spec=oas3,
        warnings=warnings,
    )


def parse_openapi_file(
    file_path: Path,
    *,
    spec_id: str | None = None,
    settings: TraceGuardSettings | None = None,
) -> SpecDocument:
    """Read and safely parse an OpenAPI specification file from disk."""
    cfg = settings or get_settings()
    if not file_path.exists() or not file_path.is_file():
        raise MalformedSpecError(f"Specification file not found: {file_path}")
    size = file_path.stat().st_size
    if size > cfg.max_spec_bytes:
        raise MalformedSpecError(
            f"Specification file size {size} bytes exceeds limit {cfg.max_spec_bytes}"
        )
    return parse_openapi_bytes(
        file_path.read_bytes(),
        spec_id=spec_id or file_path.name,
        settings=cfg,
    )
