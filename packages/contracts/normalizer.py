"""Canonical normalization and Swagger 2.0 -> OpenAPI 3.0.3 conversion."""

from __future__ import annotations

import copy
import hashlib
import json
import re
from collections.abc import Sequence
from datetime import date, datetime
from typing import Any, Literal
from urllib.parse import urlparse

from packages.domain.models import (
    SUPPORTED_HTTP_METHODS,
    OpenAPIVersion,
    OperationIdentity,
)

_PATH_PARAM_RE = re.compile(r"\{[^}]+\}")
_FULL_PLACEHOLDER_SEG_RE = re.compile(r"^\{[^}]+\}$")
_MULTI_SLASH_RE = re.compile(r"/+")


def normalize_path_template(path: str) -> str:
    """Replace path parameter names positionally so {id} and {user_id} align canonically."""
    counter = 0

    def _repl(_match: re.Match[str]) -> str:
        nonlocal counter
        counter += 1
        return f"{{param_{counter}}}"

    return _PATH_PARAM_RE.sub(_repl, path)


def normalize_http_method(raw_method: str) -> str | None:
    """Normalize HTTP method to uppercase if supported by OpenAPI, else return None."""
    cleaned = raw_method.strip().upper()
    return cleaned if cleaned in SUPPORTED_HTTP_METHODS else None


def normalize_exact_path(raw_path: str) -> str:
    """Collapse slashes and trim trailing slash while preserving parameters and root '/'."""
    cleaned = raw_path.strip()
    if "?" in cleaned:
        cleaned = cleaned.split("?", 1)[0]
    if "#" in cleaned:
        cleaned = cleaned.split("#", 1)[0]
    cleaned = _MULTI_SLASH_RE.sub("/", cleaned)
    if len(cleaned) > 1:
        cleaned = cleaned.rstrip("/")
    return cleaned


def is_placeholder_only_path(path: str) -> bool:
    """Return True if every path segment is a brace placeholder (e.g. '/{endpoint}')."""
    clean = normalize_exact_path(path)
    segs = [s for s in clean.split("/") if s]
    return bool(segs) and all(_FULL_PLACEHOLDER_SEG_RE.match(s) is not None for s in segs)


def extract_spec_server_base_paths(spec_dict: dict[str, Any] | None) -> tuple[str, ...]:
    """Extract normalized non-root path prefixes declared in OpenAPI `servers[].url`."""
    if not isinstance(spec_dict, dict):
        return ()
    raw_servers = spec_dict.get("servers")
    if not isinstance(raw_servers, list):
        return ()
    prefixes: list[str] = []
    for srv in raw_servers:
        if not isinstance(srv, dict):
            continue
        raw_url = str(srv.get("url") or "").strip()
        if not raw_url:
            continue
        parsed_path = urlparse(raw_url).path if "://" in raw_url else raw_url
        clean = normalize_exact_path(parsed_path)
        if clean.startswith("/") and clean != "/" and "{" not in clean and clean not in prefixes:
            prefixes.append(clean)
    return tuple(sorted(prefixes, key=lambda p: (-len(p), p)))


def build_operation_identity(method: str, path: str) -> OperationIdentity:
    """Construct validated canonical OperationIdentity or raise ValueError."""
    return OperationIdentity(method=method, path=path)


def try_build_operation_identity(method: str, path: str) -> OperationIdentity | None:
    """Return validated OperationIdentity or None when method/path is dynamic or invalid."""
    try:
        return OperationIdentity(method=method, path=path)
    except ValueError:
        return None


def _segments_compatible(norm_spec: str, norm_cons: str) -> bool:
    """Match spec template segments against consumer segments safely."""
    s_segs = [s for s in norm_spec.split("/") if s]
    c_segs = [s for s in norm_cons.split("/") if s]
    if len(s_segs) != len(c_segs):
        return False
    for ss, cs in zip(s_segs, c_segs, strict=True):
        if ss == cs:
            continue
        if _FULL_PLACEHOLDER_SEG_RE.match(ss) is not None and bool(cs):
            continue
        return False
    return True


def paths_match_ignoring_method(
    spec_path: str,
    consumer_path: str,
    *,
    server_base_paths: Sequence[str] = (),
) -> Literal["EXACT", "SERVER_PREFIX_EXACT", "SUFFIX_POSSIBLE", "NONE"]:
    """Compare normalized spec path vs consumer path deterministically."""
    clean_spec = normalize_exact_path(spec_path)
    clean_cons = normalize_exact_path(consumer_path)
    if not clean_spec.startswith("/") or not clean_cons.startswith("/"):
        return "NONE"
    norm_spec = normalize_path_template(clean_spec)
    norm_cons = normalize_path_template(clean_cons)
    if norm_spec == norm_cons or _segments_compatible(norm_spec, norm_cons):
        return "EXACT"

    for base_p in sorted(server_base_paths, key=lambda p: (-len(p), p)):
        bp = normalize_exact_path(base_p)
        if not bp or bp == "/":
            continue
        if norm_cons == bp:
            stripped = "/"
        elif norm_cons.startswith(bp + "/"):
            stripped = norm_cons[len(bp) :]
        else:
            continue
        if norm_spec == stripped or _segments_compatible(norm_spec, stripped):
            return "SERVER_PREFIX_EXACT"

    if (
        norm_spec.endswith(norm_cons)
        and len(norm_cons) > 1
        and not is_placeholder_only_path(norm_cons)
    ):
        return "SUFFIX_POSSIBLE"
    return "NONE"


def match_operation_paths(
    spec_op: OperationIdentity,
    consumer_op: OperationIdentity,
    *,
    server_base_paths: Sequence[str] = (),
) -> Literal["EXACT", "SERVER_PREFIX_EXACT", "SUFFIX_POSSIBLE", "NONE"]:
    """Compare two OperationIdentities enforcing exact HTTP method + path compatibility."""
    if spec_op.method != consumer_op.method:
        return "NONE"
    return paths_match_ignoring_method(
        spec_op.path,
        consumer_op.path,
        server_base_paths=server_base_paths,
    )


def canonicalize_value(value: Any) -> Any:
    """Recursively sort mapping keys for deterministic JSON serialization."""
    if isinstance(value, dict):
        return {
            str(k): canonicalize_value(v)
            for k, v in sorted(value.items(), key=lambda kv: str(kv[0]))
        }
    if isinstance(value, list):
        return [canonicalize_value(item) for item in value]
    if isinstance(value, (date, datetime)):
        return value.isoformat()
    return value


def canonical_json_sha256(spec: dict[str, Any]) -> str:
    """Compute SHA-256 over deterministic sorted-key compact JSON."""
    serialized = json.dumps(
        canonicalize_value(spec),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    )
    return hashlib.sha256(serialized.encode("utf-8")).hexdigest()


def _rewrite_swagger2_refs(obj: Any) -> Any:
    """Rewrite #/definitions/ refs and tuple-style array items to OAS 3 components."""
    if isinstance(obj, dict):
        updated: dict[str, Any] = {}
        for k, v in obj.items():
            if k == "$ref" and isinstance(v, str):
                ref = v
                if ref.startswith("#/definitions/"):
                    ref = "#/components/schemas/" + ref[len("#/definitions/") :]
                elif ref.startswith("#/parameters/"):
                    ref = "#/components/parameters/" + ref[len("#/parameters/") :]
                elif ref.startswith("#/responses/"):
                    ref = "#/components/responses/" + ref[len("#/responses/") :]
                updated[k] = ref
            elif k == "items" and isinstance(v, list):
                # Convert JSON Schema draft-04 tuple `items: [...]` to valid OAS 3.0 schema.
                opts = [_rewrite_swagger2_refs(item) for item in v if isinstance(item, dict)]
                if len(opts) == 1:
                    updated[k] = opts[0]
                elif opts:
                    updated[k] = {"oneOf": opts}
                else:
                    updated[k] = {}
            else:
                updated[k] = _rewrite_swagger2_refs(v)
        return updated
    if isinstance(obj, list):
        return [_rewrite_swagger2_refs(item) for item in obj]
    return obj


def _convert_parameter_v2(
    param: dict[str, Any], consumes: list[str]
) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    """Convert a Swagger 2.0 parameter into an OAS 3 parameter or requestBody."""
    p = copy.deepcopy(param)
    location = p.get("in")
    if location == "body":
        schema = p.get("schema", {})
        media_types = consumes or ["application/json"]
        body: dict[str, Any] = {
            "required": bool(p.get("required", False)),
            "content": {mt: {"schema": schema} for mt in media_types},
        }
        if "description" in p:
            body["description"] = p["description"]
        return None, body

    if location == "formData":
        prop_name = str(p.get("name", "field"))
        prop_schema = {
            k: v for k, v in p.items() if k in {"type", "format", "enum", "items", "description"}
        }
        media_types = consumes or ["application/x-www-form-urlencoded"]
        body = {
            "content": {
                mt: {
                    "schema": {
                        "type": "object",
                        "properties": {prop_name: prop_schema},
                        **({"required": [prop_name]} if p.get("required") else {}),
                    }
                }
                for mt in media_types
            }
        }
        return None, body

    schema_keys = {"type", "format", "items", "enum", "default", "minimum", "maximum", "pattern"}
    schema = {k: p.pop(k) for k in list(p.keys()) if k in schema_keys}
    if schema and "schema" not in p:
        p["schema"] = schema
    return p, None


def _convert_response_v2(resp: dict[str, Any], produces: list[str]) -> dict[str, Any]:
    """Convert a Swagger 2.0 response object into OAS 3 response with content media map."""
    r = copy.deepcopy(resp)
    r.setdefault("description", "")
    schema = r.pop("schema", None)
    examples = r.pop("examples", None)
    if schema is not None:
        media_types = produces or ["application/json"]
        content: dict[str, Any] = {}
        for mt in media_types:
            media_obj: dict[str, Any] = {"schema": schema}
            if isinstance(examples, dict) and mt in examples:
                media_obj["example"] = examples[mt]
            content[mt] = media_obj
        r["content"] = content
    return r


def convert_swagger2_to_openapi3(spec: dict[str, Any]) -> dict[str, Any]:
    """Deterministically up-convert a Swagger 2.0 document to OpenAPI 3.0.3 for unified diffing."""
    doc = _rewrite_swagger2_refs(copy.deepcopy(spec))
    root_consumes = list(doc.get("consumes") or ["application/json"])
    root_produces = list(doc.get("produces") or ["application/json"])

    servers: list[dict[str, str]] = []
    host = doc.get("host")
    base_path = str(doc.get("basePath") or "")
    schemes = doc.get("schemes") or ["https"]
    if host:
        for scheme in schemes:
            servers.append({"url": f"{scheme}://{host}{base_path}"})
    elif base_path:
        servers.append({"url": base_path})

    components: dict[str, Any] = {}
    if isinstance(doc.get("definitions"), dict):
        components["schemas"] = doc["definitions"]
    if isinstance(doc.get("parameters"), dict):
        converted_params: dict[str, Any] = {}
        for name, param in doc["parameters"].items():
            if isinstance(param, dict):
                oas3_param, _ = _convert_parameter_v2(param, root_consumes)
                if oas3_param is not None:
                    converted_params[name] = oas3_param
        if converted_params:
            components["parameters"] = converted_params
    if isinstance(doc.get("responses"), dict):
        components["responses"] = {
            name: _convert_response_v2(resp, root_produces)
            for name, resp in doc["responses"].items()
            if isinstance(resp, dict)
        }
    if isinstance(doc.get("securityDefinitions"), dict):
        sec_schemes: dict[str, Any] = {}
        for name, scheme in doc["securityDefinitions"].items():
            if not isinstance(scheme, dict):
                continue
            stype = scheme.get("type")
            if stype == "basic":
                sec_schemes[name] = {"type": "http", "scheme": "basic"}
            elif stype == "oauth2":
                flow_name = str(scheme.get("flow") or "implicit")
                flow_map = {
                    "accessCode": "authorizationCode",
                    "application": "clientCredentials",
                }
                oas3_flow = flow_map.get(flow_name, flow_name)
                flow_obj: dict[str, Any] = {"scopes": scheme.get("scopes", {})}
                if "authorizationUrl" in scheme:
                    flow_obj["authorizationUrl"] = scheme["authorizationUrl"]
                if "tokenUrl" in scheme:
                    flow_obj["tokenUrl"] = scheme["tokenUrl"]
                sec_schemes[name] = {"type": "oauth2", "flows": {oas3_flow: flow_obj}}
            else:
                sec_schemes[name] = scheme
        components["securitySchemes"] = sec_schemes

    new_paths: dict[str, Any] = {}
    http_methods = {"get", "put", "post", "delete", "options", "head", "patch", "trace"}
    for path_key, path_item in (doc.get("paths") or {}).items():
        if not isinstance(path_item, dict):
            continue
        new_item: dict[str, Any] = {}
        raw_path_params = path_item.get("parameters")
        path_params = raw_path_params if isinstance(raw_path_params, list) else []
        if path_params:
            converted_path_params = []
            for p in path_params:
                if isinstance(p, dict):
                    cp, _ = _convert_parameter_v2(p, root_consumes)
                    if cp is not None:
                        converted_path_params.append(cp)
            if converted_path_params:
                new_item["parameters"] = converted_path_params

        for key, val in path_item.items():
            if key not in http_methods or not isinstance(val, dict):
                if key != "parameters":
                    new_item[key] = val
                continue
            op = copy.deepcopy(val)
            op_consumes = list(op.pop("consumes", None) or root_consumes)
            op_produces = list(op.pop("produces", None) or root_produces)

            raw_params = op.get("parameters") or []
            oas3_params: list[dict[str, Any]] = []
            merged_body: dict[str, Any] | None = None
            for p in raw_params:
                if not isinstance(p, dict):
                    continue
                if "$ref" in p:
                    oas3_params.append(p)
                    continue
                cp, body = _convert_parameter_v2(p, op_consumes)
                if cp is not None:
                    oas3_params.append(cp)
                if body is not None:
                    if merged_body is None:
                        merged_body = body
                    else:
                        # Merge multiple formData properties cleanly
                        for mt, media in body.get("content", {}).items():
                            existing_media = merged_body.setdefault("content", {}).setdefault(
                                mt, {"schema": {"type": "object", "properties": {}}}
                            )
                            props = media.get("schema", {}).get("properties", {})
                            existing_media["schema"].setdefault("properties", {}).update(props)
            if oas3_params:
                op["parameters"] = oas3_params
            else:
                op.pop("parameters", None)
            if merged_body is not None:
                op["requestBody"] = merged_body

            raw_resps = op.get("responses") or {}
            op["responses"] = {
                str(code): (
                    _convert_response_v2(resp, op_produces)
                    if isinstance(resp, dict) and "$ref" not in resp
                    else resp
                )
                for code, resp in raw_resps.items()
            }
            new_item[key] = op
        new_paths[path_key] = new_item

    oas3: dict[str, Any] = {
        "openapi": "3.0.3",
        "info": doc.get("info", {"title": "", "version": ""}),
        "paths": new_paths,
    }
    if servers:
        oas3["servers"] = servers
    if components:
        oas3["components"] = components
    if "security" in doc:
        oas3["security"] = doc["security"]
    if "tags" in doc:
        oas3["tags"] = doc["tags"]
    return oas3


def canonicalize_spec(
    parsed_spec: dict[str, Any],
    normalized_version: OpenAPIVersion,
) -> tuple[dict[str, Any], dict[str, Any], str]:
    """Produce canonicalized spec dict, OpenAPI 3.x normalized dict, and canonical SHA-256."""
    canonical = canonicalize_value(parsed_spec)
    if normalized_version == OpenAPIVersion.OPENAPI_2_0:
        oas3 = canonicalize_value(convert_swagger2_to_openapi3(parsed_spec))
    else:
        oas3 = canonical
    sha = canonical_json_sha256(canonical)
    return canonical, oas3, sha
