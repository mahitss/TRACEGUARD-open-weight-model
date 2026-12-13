"""Deterministic SDK-to-Operation mapping extractors and fail-closed registry (Workstream D).

Verification discipline:
- Never infers HTTP method/path from an SDK method name alone.
- Only accepts VERIFIED_DIRECT / VERIFIED_GENERATED mappings extracted from pinned,
  hash-verified SDK source files or generated OpenAPI operation tables.
- Downgrades overloaded symbols (mapping to multiple distinct operations), dynamic URL
  constructions, stale/mismatched SDK versions, and documentation-only examples.
"""

from __future__ import annotations

import re
from collections import defaultdict
from pathlib import Path
from typing import Any, Literal

import tree_sitter
import tree_sitter_javascript
import tree_sitter_python
import tree_sitter_typescript

from packages.contracts.normalizer import (
    normalize_exact_path,
    normalize_path_template,
    try_build_operation_identity,
)
from packages.dataset.github_client import git_blob_sha1_hex, sha256_hex
from packages.domain.models import (
    ConfidenceLevel,
    OperationIdentity,
    SdkMappingStatus,
    SdkOperationMappingEntry,
    SdkRegistryAuditV16Report,
    StrictModel,
)

_TS_PARSER = tree_sitter.Parser(tree_sitter.Language(tree_sitter_typescript.language_typescript()))
_PY_PARSER = tree_sitter.Parser(tree_sitter.Language(tree_sitter_python.language()))
_JS_PARSER = tree_sitter.Parser(tree_sitter.Language(tree_sitter_javascript.language()))

_OCTOKIT_NS_RE = re.compile(r"^\s*([A-Za-z0-9_]+)\s*:\s*\{\s*$")
_OCTOKIT_EP_SINGLE_RE = re.compile(
    r'^\s*([A-Za-z0-9_]+)\s*:\s*\[\s*"([A-Z]+)\s+([^"]+)"\s*(?:,|\])'
)
_OCTOKIT_KEY_START_RE = re.compile(r"^\s*([A-Za-z0-9_]+)\s*:\s*\[\s*$")
_OCTOKIT_ROUTE_LINE_RE = re.compile(r'^\s*"([A-Z]+)\s+([^"]+)"')
_HEX_40_RE = re.compile(r"^[0-9a-f]{40}$")
_HEX_64_RE = re.compile(r"^[0-9a-f]{64}$")


class SdkMappingResolution(StrictModel):
    """Deterministic outcome when resolving an sdk:// call against the SDK registry."""

    sdk_method_symbol: str
    resolved: bool = False
    mapping_status: SdkMappingStatus = SdkMappingStatus.UNSUPPORTED
    operation_identity: OperationIdentity | None = None
    mapping_id: str = ""
    sdk_package_name: str = ""
    sdk_version: str = ""
    reason: str = ""


def _clean_ts_or_str(node_text: str) -> str:
    return node_text.strip().strip("\"'`")


def _extract_excerpt(lines: list[str], start_line: int, end_line: int) -> str:
    s = max(1, start_line)
    e = min(len(lines), max(s, end_line))
    return "\n".join(lines[s - 1 : e])


def _make_mapping_id(pkg: str, version: str, symbol: str, method: str, path: str) -> str:
    seed = f"{pkg}@{version}:{symbol}:{method.upper()}:{path}"
    return "sdk-" + sha256_hex(seed.encode("utf-8"))[:16]


def extract_octokit_endpoints_ts(
    raw_bytes: bytes,
    *,
    source_commit_sha: str,
    source_file_path: str = "src/generated/endpoints.ts",
    sdk_package_name: str = "@octokit/plugin-rest-endpoint-methods",
    sdk_version: str = "HEAD",
    api_family_id: str = "github_rest_v3",
    source_repository: str = "octokit/plugin-rest-endpoint-methods.js",
) -> list[SdkOperationMappingEntry]:
    """Deterministically parse Octokit generated src/generated/endpoints.ts entries."""
    text = raw_bytes.decode("utf-8", errors="replace")
    lines = text.splitlines()
    file_sha256 = sha256_hex(raw_bytes)
    blob_sha1 = git_blob_sha1_hex(raw_bytes)

    entries: list[SdkOperationMappingEntry] = []
    cur_ns = ""
    pending_method_name = ""
    pending_start = 1

    for idx, line in enumerate(lines, start=1):
        if line.strip() in ("},", "};"):
            if cur_ns and line.startswith("  }"):
                cur_ns = ""
            pending_method_name = ""
            continue
        m_ns = _OCTOKIT_NS_RE.match(line)
        if m_ns and line.startswith("  ") and not line.startswith("    "):
            cur_ns = m_ns.group(1)
            pending_method_name = ""
            continue
        if not cur_ns:
            continue

        m_single = _OCTOKIT_EP_SINGLE_RE.match(line)
        if m_single:
            meth_name, http_m, raw_p = m_single.groups()
            op = try_build_operation_identity(http_m, raw_p)
            sym = f"octokit.rest.{cur_ns}.{meth_name}"
            if op is not None:
                entries.append(
                    SdkOperationMappingEntry(
                        mapping_id=_make_mapping_id(
                            sdk_package_name, sdk_version, sym, op.method, op.normalized_path
                        ),
                        sdk_ecosystem="npm",
                        sdk_package_name=sdk_package_name,
                        sdk_language="typescript",
                        sdk_version=sdk_version,
                        sdk_method_symbol=sym,
                        http_method=op.method,
                        normalized_http_path=op.normalized_path,
                        operation_identity=op,
                        api_family_id=api_family_id,
                        source_repository=source_repository,
                        source_commit_sha=source_commit_sha,
                        source_file_path=source_file_path,
                        source_file_sha256=file_sha256,
                        git_blob_sha1=blob_sha1,
                        source_line_start=idx,
                        source_line_end=idx,
                        source_excerpt=_extract_excerpt(lines, idx, idx),
                        mapping_method="generated_openapi_operation_def",
                        confidence_level=ConfidenceLevel.HIGH,
                        verification_status=SdkMappingStatus.VERIFIED_GENERATED,
                    )
                )
            pending_method_name = ""
            continue

        m_start = _OCTOKIT_KEY_START_RE.match(line)
        if m_start:
            pending_method_name = m_start.group(1)
            pending_start = idx
            continue

        if pending_method_name:
            m_route = _OCTOKIT_ROUTE_LINE_RE.match(line)
            if m_route:
                http_m, raw_p = m_route.groups()
                op = try_build_operation_identity(http_m, raw_p)
                sym = f"octokit.rest.{cur_ns}.{pending_method_name}"
                if op is not None:
                    entries.append(
                        SdkOperationMappingEntry(
                            mapping_id=_make_mapping_id(
                                sdk_package_name, sdk_version, sym, op.method, op.normalized_path
                            ),
                            sdk_ecosystem="npm",
                            sdk_package_name=sdk_package_name,
                            sdk_language="typescript",
                            sdk_version=sdk_version,
                            sdk_method_symbol=sym,
                            http_method=op.method,
                            normalized_http_path=op.normalized_path,
                            operation_identity=op,
                            api_family_id=api_family_id,
                            source_repository=source_repository,
                            source_commit_sha=source_commit_sha,
                            source_file_path=source_file_path,
                            source_file_sha256=file_sha256,
                            git_blob_sha1=blob_sha1,
                            source_line_start=pending_start,
                            source_line_end=idx,
                            source_excerpt=_extract_excerpt(lines, pending_start, idx),
                            mapping_method="generated_openapi_operation_def",
                            confidence_level=ConfidenceLevel.HIGH,
                            verification_status=SdkMappingStatus.VERIFIED_GENERATED,
                        )
                    )
                pending_method_name = ""

    return entries


def extract_stripe_node_resource_ts(
    raw_bytes: bytes,
    *,
    resource_namespace: str,
    source_commit_sha: str,
    source_file_path: str,
    sdk_version: str = "HEAD",
    api_family_id: str = "stripe_rest",
    source_repository: str = "stripe/stripe-node",
) -> list[SdkOperationMappingEntry]:
    """Extract verified Stripe Node SDK resource method -> HTTP operation mappings.

    Supports both legacy ``stripeMethod({ method, fullPath })`` definitions and modern
    ``this._makeRequest('METHOD', '/v1/...', ...)`` generated methods.
    """
    text = raw_bytes.decode("utf-8", errors="replace")
    lines = text.splitlines()
    file_sha256 = sha256_hex(raw_bytes)
    blob_sha1 = git_blob_sha1_hex(raw_bytes)
    is_generated = "File generated from our OpenAPI spec" in "\n".join(lines[:5])
    map_method: Literal["generated_openapi_operation_def", "sdk_source_implementation"] = (
        "generated_openapi_operation_def" if is_generated else "sdk_source_implementation"
    )
    v_status = (
        SdkMappingStatus.VERIFIED_GENERATED if is_generated else SdkMappingStatus.VERIFIED_DIRECT
    )

    entries: list[SdkOperationMappingEntry] = []

    # Pattern 1: Modern class methods calling this._makeRequest('POST', '/v1/...', ...)
    src_b = text.encode("utf-8")
    tree = _TS_PARSER.parse(src_b)
    ns_parts = [p for p in resource_namespace.split(".") if p]
    camel_ns = ".".join(p[:1].lower() + p[1:] if len(p) > 1 else p.lower() for p in ns_parts)

    def _text(n: tree_sitter.Node | None) -> str:
        if n is None:
            return ""
        return src_b[n.start_byte : n.end_byte].decode("utf-8", errors="replace")

    stack: list[tuple[tree_sitter.Node, str]] = [(tree.root_node, "")]
    while stack:
        cur, cur_method = stack.pop()
        if cur.type == "method_definition":
            name_node = cur.child_by_field_name("name")
            mname = _text(name_node).strip()
            for ch in reversed(cur.children):
                stack.append((ch, mname))
            continue
        if cur.type == "call_expression" and cur_method:
            fn_t = _text(cur.child_by_field_name("function")).strip()
            if fn_t == "this._makeRequest":
                args_n = cur.child_by_field_name("arguments")
                if args_n is not None:
                    args = [c for c in args_n.children if c.type not in ("(", ")", ",")]
                    if len(args) >= 2:
                        m_str = _clean_ts_or_str(_text(args[0])).upper()
                        p_str = _clean_ts_or_str(_text(args[1]))
                        # Only accept statically resolved paths (not unanchored expressions)
                        if (
                            m_str
                            and p_str.startswith("/")
                            and "${" not in p_str
                            and "+" not in _text(args[1])
                        ):
                            op = try_build_operation_identity(m_str, p_str)
                            if op is not None:
                                sl = cur.start_point[0] + 1
                                el = cur.end_point[0] + 1
                                sym = f"stripe.{camel_ns}.{cur_method}"
                                entries.append(
                                    SdkOperationMappingEntry(
                                        mapping_id=_make_mapping_id(
                                            "stripe",
                                            sdk_version,
                                            sym,
                                            op.method,
                                            op.normalized_path,
                                        ),
                                        sdk_ecosystem="npm",
                                        sdk_package_name="stripe",
                                        sdk_language="typescript",
                                        sdk_version=sdk_version,
                                        sdk_method_symbol=sym,
                                        http_method=op.method,
                                        normalized_http_path=op.normalized_path,
                                        operation_identity=op,
                                        api_family_id=api_family_id,
                                        source_repository=source_repository,
                                        source_commit_sha=source_commit_sha,
                                        source_file_path=source_file_path,
                                        source_file_sha256=file_sha256,
                                        git_blob_sha1=blob_sha1,
                                        source_line_start=sl,
                                        source_line_end=el,
                                        source_excerpt=_extract_excerpt(lines, sl, el),
                                        mapping_method=map_method,
                                        confidence_level=ConfidenceLevel.HIGH,
                                        verification_status=v_status,
                                    )
                                )
        for ch in reversed(cur.children):
            stack.append((ch, cur_method))

    # Pattern 2: Legacy stripeMethod({ method: 'POST', fullPath: '/v1/...' })
    legacy_re = re.compile(
        r"([A-Za-z0-9_]+)\s*:\s*stripeMethod\s*\(\s*\{(.*?)\}\s*\)",
        re.DOTALL,
    )
    meth_re = re.compile(r"method\s*:\s*['\"]([A-Za-z]+)['\"]")
    path_re = re.compile(r"(?:fullPath|path)\s*:\s*['\"]([^'\"]+)['\"]")
    for m_blk in legacy_re.finditer(text):
        mname = m_blk.group(1)
        body = m_blk.group(2)
        mm = meth_re.search(body)
        pm = path_re.search(body)
        if not (mm and pm):
            continue
        raw_p = pm.group(1).strip()
        if not raw_p.startswith("/"):
            raw_p = "/v1/" + raw_p.lstrip("/")
        op = try_build_operation_identity(mm.group(1).upper(), raw_p)
        if op is None:
            continue
        sl = text[: m_blk.start()].count("\n") + 1
        el = text[: m_blk.end()].count("\n") + 1
        sym = f"stripe.{camel_ns}.{mname}"
        entries.append(
            SdkOperationMappingEntry(
                mapping_id=_make_mapping_id(
                    "stripe", sdk_version, sym, op.method, op.normalized_path
                ),
                sdk_ecosystem="npm",
                sdk_package_name="stripe",
                sdk_language="typescript",
                sdk_version=sdk_version,
                sdk_method_symbol=sym,
                http_method=op.method,
                normalized_http_path=op.normalized_path,
                operation_identity=op,
                api_family_id=api_family_id,
                source_repository=source_repository,
                source_commit_sha=source_commit_sha,
                source_file_path=source_file_path,
                source_file_sha256=file_sha256,
                git_blob_sha1=blob_sha1,
                source_line_start=sl,
                source_line_end=el,
                source_excerpt=_extract_excerpt(lines, sl, el),
                mapping_method=map_method,
                confidence_level=ConfidenceLevel.HIGH,
                verification_status=v_status,
            )
        )

    return entries


def extract_stripe_python_service_py(
    raw_bytes: bytes,
    *,
    resource_namespace: str,
    source_commit_sha: str,
    source_file_path: str,
    sdk_version: str = "HEAD",
    api_family_id: str = "stripe_rest",
    source_repository: str = "stripe/stripe-python",
) -> list[SdkOperationMappingEntry]:
    """Extract verified Python Stripe service mappings from self._request / cls._static_request."""
    text = raw_bytes.decode("utf-8", errors="replace")
    lines = text.splitlines()
    file_sha256 = sha256_hex(raw_bytes)
    blob_sha1 = git_blob_sha1_hex(raw_bytes)
    is_generated = "File generated from our OpenAPI spec" in "\n".join(lines[:5])
    map_method: Literal["generated_openapi_operation_def", "sdk_source_implementation"] = (
        "generated_openapi_operation_def" if is_generated else "sdk_source_implementation"
    )
    v_status = (
        SdkMappingStatus.VERIFIED_GENERATED if is_generated else SdkMappingStatus.VERIFIED_DIRECT
    )

    src_b = text.encode("utf-8")
    tree = _PY_PARSER.parse(src_b)

    def _text(n: tree_sitter.Node | None) -> str:
        if n is None:
            return ""
        return src_b[n.start_byte : n.end_byte].decode("utf-8", errors="replace")

    entries: list[SdkOperationMappingEntry] = []
    stack: list[tuple[tree_sitter.Node, str]] = [(tree.root_node, "")]
    while stack:
        cur, cur_def = stack.pop()
        if cur.type == "function_definition":
            name_node = cur.child_by_field_name("name")
            mname = _text(name_node).strip()
            for ch in reversed(cur.children):
                stack.append((ch, mname))
            continue
        if cur.type == "call" and cur_def:
            fn_t = _text(cur.child_by_field_name("function")).strip()
            if fn_t in ("self._request", "cls._static_request", "self._request_async"):
                args_n = cur.child_by_field_name("arguments")
                if args_n is not None:
                    pos_args = [
                        c
                        for c in args_n.children
                        if c.type not in ("(", ")", ",", "keyword_argument")
                    ]
                    if (
                        len(pos_args) >= 2
                        and pos_args[0].type == "string"
                        and pos_args[1].type == "string"
                    ):
                        m_str = _clean_ts_or_str(_text(pos_args[0])).upper()
                        p_str = _clean_ts_or_str(_text(pos_args[1]))
                        if m_str and p_str.startswith("/") and "{" not in p_str.replace(" ", ""):
                            pass
                        if m_str and p_str.startswith("/"):
                            op = try_build_operation_identity(m_str, p_str)
                            if op is not None:
                                sl = cur.start_point[0] + 1
                                el = cur.end_point[0] + 1
                                sym = f"stripe.{resource_namespace}.{cur_def}"
                                entries.append(
                                    SdkOperationMappingEntry(
                                        mapping_id=_make_mapping_id(
                                            "stripe",
                                            sdk_version,
                                            sym,
                                            op.method,
                                            op.normalized_path,
                                        ),
                                        sdk_ecosystem="pypi",
                                        sdk_package_name="stripe",
                                        sdk_language="python",
                                        sdk_version=sdk_version,
                                        sdk_method_symbol=sym,
                                        http_method=op.method,
                                        normalized_http_path=op.normalized_path,
                                        operation_identity=op,
                                        api_family_id=api_family_id,
                                        source_repository=source_repository,
                                        source_commit_sha=source_commit_sha,
                                        source_file_path=source_file_path,
                                        source_file_sha256=file_sha256,
                                        git_blob_sha1=blob_sha1,
                                        source_line_start=sl,
                                        source_line_end=el,
                                        source_excerpt=_extract_excerpt(lines, sl, el),
                                        mapping_method=map_method,
                                        confidence_level=ConfidenceLevel.HIGH,
                                        verification_status=v_status,
                                    )
                                )
        for ch in reversed(cur.children):
            stack.append((ch, cur_def))
    return entries


def extract_resend_python_emails_py(
    raw_bytes: bytes,
    *,
    source_commit_sha: str,
    source_file_path: str = "resend/emails/_emails.py",
    sdk_version: str = "HEAD",
    api_family_id: str = "resend_emails_v1",
    source_repository: str = "resend/resend-python",
) -> list[SdkOperationMappingEntry]:
    """Extract verified Resend Python SDK Email method bindings from Request(...) calls."""
    text = raw_bytes.decode("utf-8", errors="replace")
    lines = text.splitlines()
    file_sha256 = sha256_hex(raw_bytes)
    blob_sha1 = git_blob_sha1_hex(raw_bytes)

    src_b = text.encode("utf-8")
    tree = _PY_PARSER.parse(src_b)

    def _text(n: tree_sitter.Node | None) -> str:
        if n is None:
            return ""
        return src_b[n.start_byte : n.end_byte].decode("utf-8", errors="replace")

    entries: list[SdkOperationMappingEntry] = []
    stack: list[tree_sitter.Node] = [tree.root_node]
    while stack:
        cur = stack.pop()
        if cur.type == "function_definition":
            mname = _text(cur.child_by_field_name("name")).strip()
            body_text = _text(cur)
            path_m = re.search(r'path\s*=\s*f?["\']([^"\']+)["\']', body_text)
            verb_m = re.search(r'verb\s*=\s*["\']([A-Za-z]+)["\']', body_text)
            if mname and not mname.startswith("_") and path_m and verb_m:
                raw_p = re.sub(r"\{[^}]+\}", "{email_id}", path_m.group(1).strip())
                op = try_build_operation_identity(verb_m.group(1).upper(), raw_p)
                if op is not None:
                    sl = cur.start_point[0] + 1
                    el = min(cur.end_point[0] + 1, sl + 30)
                    sym = f"resend.Emails.{mname}"
                    entries.append(
                        SdkOperationMappingEntry(
                            mapping_id=_make_mapping_id(
                                "resend", sdk_version, sym, op.method, op.normalized_path
                            ),
                            sdk_ecosystem="pypi",
                            sdk_package_name="resend",
                            sdk_language="python",
                            sdk_version=sdk_version,
                            sdk_method_symbol=sym,
                            http_method=op.method,
                            normalized_http_path=op.normalized_path,
                            operation_identity=op,
                            api_family_id=api_family_id,
                            source_repository=source_repository,
                            source_commit_sha=source_commit_sha,
                            source_file_path=source_file_path,
                            source_file_sha256=file_sha256,
                            git_blob_sha1=blob_sha1,
                            source_line_start=sl,
                            source_line_end=el,
                            source_excerpt=_extract_excerpt(lines, sl, el),
                            mapping_method="sdk_source_implementation",
                            confidence_level=ConfidenceLevel.HIGH,
                            verification_status=SdkMappingStatus.VERIFIED_DIRECT,
                        )
                    )
        for ch in reversed(cur.children):
            stack.append(ch)
    return entries


def extract_slacker_python_py(
    raw_bytes: bytes,
    *,
    source_commit_sha: str,
    source_file_path: str = "slacker/__init__.py",
    sdk_version: str = "0.14.0",
    api_family_id: str = "slack_web_api",
    source_repository: str = "os/slacker",
) -> list[SdkOperationMappingEntry]:
    """Extract verified Slacker Python class-method -> Slack Web API endpoint bindings."""
    text = raw_bytes.decode("utf-8", errors="replace")
    lines = text.splitlines()
    file_sha256 = sha256_hex(raw_bytes)
    blob_sha1 = git_blob_sha1_hex(raw_bytes)

    src_b = text.encode("utf-8")
    tree = _PY_PARSER.parse(src_b)

    def _text(n: tree_sitter.Node | None) -> str:
        if n is None:
            return ""
        return src_b[n.start_byte : n.end_byte].decode("utf-8", errors="replace")

    entries: list[SdkOperationMappingEntry] = []
    stack: list[tuple[tree_sitter.Node, str, str]] = [(tree.root_node, "", "")]
    while stack:
        cur, cls_name, def_name = stack.pop()
        if cur.type == "class_definition":
            cname = _text(cur.child_by_field_name("name")).strip()
            for ch in reversed(cur.children):
                stack.append((ch, cname, ""))
            continue
        if cur.type == "function_definition" and cls_name and cls_name != "BaseAPI":
            fname = _text(cur.child_by_field_name("name")).strip()
            for ch in reversed(cur.children):
                stack.append((ch, cls_name, fname))
            continue
        if cur.type == "call" and cls_name and def_name and not def_name.startswith("_"):
            fn_t = _text(cur.child_by_field_name("function")).strip()
            if fn_t in ("self.get", "self.post"):
                verb = "GET" if fn_t == "self.get" else "POST"
                args_n = cur.child_by_field_name("arguments")
                if args_n is not None:
                    pos_args = [
                        c
                        for c in args_n.children
                        if c.type not in ("(", ")", ",", "keyword_argument")
                    ]
                    if pos_args and pos_args[0].type == "string":
                        raw_ep = "/" + _clean_ts_or_str(_text(pos_args[0])).lstrip("/")
                        op = try_build_operation_identity(verb, raw_ep)
                        if op is not None:
                            sl = cur.start_point[0] + 1
                            el = cur.end_point[0] + 1
                            sym = f"slacker.{cls_name.lower()}.{def_name}"
                            entries.append(
                                SdkOperationMappingEntry(
                                    mapping_id=_make_mapping_id(
                                        "slacker", sdk_version, sym, op.method, op.normalized_path
                                    ),
                                    sdk_ecosystem="pypi",
                                    sdk_package_name="slacker",
                                    sdk_language="python",
                                    sdk_version=sdk_version,
                                    sdk_method_symbol=sym,
                                    http_method=op.method,
                                    normalized_http_path=op.normalized_path,
                                    operation_identity=op,
                                    api_family_id=api_family_id,
                                    source_repository=source_repository,
                                    source_commit_sha=source_commit_sha,
                                    source_file_path=source_file_path,
                                    source_file_sha256=file_sha256,
                                    git_blob_sha1=blob_sha1,
                                    source_line_start=sl,
                                    source_line_end=el,
                                    source_excerpt=_extract_excerpt(lines, sl, el),
                                    mapping_method="sdk_source_implementation",
                                    confidence_level=ConfidenceLevel.HIGH,
                                    verification_status=SdkMappingStatus.VERIFIED_DIRECT,
                                )
                            )
        for ch in reversed(cur.children):
            stack.append((ch, cls_name, def_name))
    return entries


def build_sdk_mapping_registry(
    entries: list[SdkOperationMappingEntry],
) -> tuple[list[SdkOperationMappingEntry], dict[str, int]]:
    """Normalize registry entries and fail-closed on overloaded/ambiguous symbols.

    If a (sdk_package_name, sdk_method_symbol, sdk_version) or unversioned symbol
    resolves to >1 distinct canonical (method, normalized_path) operations, all colliding
    entries are downgraded to AMBIGUOUS so no consumer call can silently match the wrong one.
    """
    ops_by_pkg_sym_ver: dict[tuple[str, str, str], set[str]] = defaultdict(set)
    for entry in entries:
        if entry.operation_identity is not None and entry.verification_status in (
            SdkMappingStatus.VERIFIED_DIRECT,
            SdkMappingStatus.VERIFIED_GENERATED,
        ):
            ops_by_pkg_sym_ver[
                (
                    entry.sdk_package_name.strip().lower(),
                    entry.sdk_method_symbol.strip(),
                    entry.sdk_version.strip(),
                )
            ].add(entry.operation_identity.canonical_key)

    final: list[SdkOperationMappingEntry] = []
    counts: dict[str, int] = {s.value: 0 for s in SdkMappingStatus}

    for entry in entries:
        key = (
            entry.sdk_package_name.strip().lower(),
            entry.sdk_method_symbol.strip(),
            entry.sdk_version.strip(),
        )
        updated = entry
        if len(ops_by_pkg_sym_ver.get(key, set())) > 1 and entry.verification_status in (
            SdkMappingStatus.VERIFIED_DIRECT,
            SdkMappingStatus.VERIFIED_GENERATED,
        ):
            updated = entry.model_copy(
                update={
                    "verification_status": SdkMappingStatus.AMBIGUOUS,
                    "confidence_level": ConfidenceLevel.LOW,
                    "operation_identity": None,
                    "http_method": "",
                    "normalized_http_path": "",
                    "mapping_limitations": [
                        *entry.mapping_limitations,
                        (
                            f"Overloaded symbol '{entry.sdk_method_symbol}' maps to multiple "
                            f"operations: {sorted(ops_by_pkg_sym_ver[key])}"
                        ),
                    ],
                }
            )
        final.append(updated)
        counts[updated.verification_status.value] = (
            counts.get(updated.verification_status.value, 0) + 1
        )

    return final, counts


def verify_sdk_entry_integrity(entry: SdkOperationMappingEntry) -> tuple[bool, str]:
    """Re-verify entry cryptographic hashes, commit pin, and mapping consistency."""
    if entry.verification_status not in (
        SdkMappingStatus.VERIFIED_DIRECT,
        SdkMappingStatus.VERIFIED_GENERATED,
    ):
        return False, f"Non-verified SDK mapping status '{entry.verification_status.value}'"
    if entry.mapping_method == "documentation_example_only":
        return False, "Documentation example alone cannot authorize verified SDK mapping"
    if not _HEX_40_RE.match(entry.source_commit_sha.strip().lower()):
        return False, "Missing valid 40-hex source_commit_sha"
    if not _HEX_64_RE.match(entry.source_file_sha256.strip().lower()):
        return False, "Missing valid 64-hex source_file_sha256"
    if not entry.source_excerpt.strip():
        return False, "Missing source excerpt evidence"
    if entry.operation_identity is None:
        return False, "Missing resolved OperationIdentity"
    expected_norm = normalize_path_template(normalize_exact_path(entry.normalized_http_path))
    if expected_norm != entry.operation_identity.normalized_path:
        return (
            False,
            f"normalized_http_path '{entry.normalized_http_path}' contradicts "
            f"operation_identity '{entry.operation_identity.canonical_key}'",
        )
    return True, "OK"


def resolve_sdk_call_with_registry(
    sdk_endpoint: str,
    registry: list[SdkOperationMappingEntry],
    *,
    sdk_package_name: str = "",
    sdk_version: str = "",
    spec_dict: dict[str, Any] | None = None,
) -> SdkMappingResolution:
    """Resolve an `sdk://symbol` reference strictly through verified SDK mappings."""
    symbol = sdk_endpoint[len("sdk://") :] if sdk_endpoint.startswith("sdk://") else sdk_endpoint
    symbol = symbol.strip()
    if not symbol:
        return SdkMappingResolution(
            sdk_method_symbol="",
            resolved=False,
            mapping_status=SdkMappingStatus.UNSUPPORTED,
            reason="Empty SDK symbol",
        )

    matches = [
        e
        for e in registry
        if (e.sdk_method_symbol == symbol or e.sdk_method_symbol.endswith("." + symbol))
        and (
            not sdk_package_name
            or e.sdk_package_name.strip().lower() == sdk_package_name.strip().lower()
        )
    ]
    if not matches:
        return SdkMappingResolution(
            sdk_method_symbol=symbol,
            resolved=False,
            mapping_status=SdkMappingStatus.UNSUPPORTED,
            reason=f"No verified SDK mapping registered for '{symbol}'",
        )

    if sdk_version:
        version_matches = [e for e in matches if e.sdk_version == sdk_version]
        if not version_matches:
            return SdkMappingResolution(
                sdk_method_symbol=symbol,
                resolved=False,
                mapping_status=SdkMappingStatus.UNSUPPORTED,
                sdk_package_name=matches[0].sdk_package_name,
                sdk_version=sdk_version,
                reason=(
                    f"SDK version mismatch for '{symbol}': requested '{sdk_version}', "
                    f"registered {[m.sdk_version for m in matches]}"
                ),
            )
        matches = version_matches

    distinct_ops = {
        m.operation_identity.canonical_key
        for m in matches
        if m.operation_identity is not None
        and m.verification_status
        in (SdkMappingStatus.VERIFIED_DIRECT, SdkMappingStatus.VERIFIED_GENERATED)
    }
    if (
        any(m.verification_status == SdkMappingStatus.AMBIGUOUS for m in matches)
        or len(distinct_ops) > 1
    ):
        return SdkMappingResolution(
            sdk_method_symbol=symbol,
            resolved=False,
            mapping_status=SdkMappingStatus.AMBIGUOUS,
            sdk_package_name=matches[0].sdk_package_name,
            sdk_version=matches[0].sdk_version,
            reason=f"Ambiguous SDK mapping for '{symbol}' ({sorted(distinct_ops)})",
        )

    chosen = matches[0]
    ok, reason = verify_sdk_entry_integrity(chosen)
    if not ok or chosen.operation_identity is None:
        return SdkMappingResolution(
            sdk_method_symbol=symbol,
            resolved=False,
            mapping_status=chosen.verification_status,
            mapping_id=chosen.mapping_id,
            sdk_package_name=chosen.sdk_package_name,
            sdk_version=chosen.sdk_version,
            reason=reason,
        )

    # Ensure mapped operation exists in pinned OpenAPI spec when provided (no stale ops)
    if spec_dict is not None:
        paths_map = spec_dict.get("paths") or {}
        found_in_spec = False
        want_m = chosen.operation_identity.method.lower()
        want_p = chosen.operation_identity.normalized_path
        for raw_p, p_item in paths_map.items():
            if normalize_path_template(normalize_exact_path(str(raw_p))) == want_p and isinstance(
                p_item, dict
            ):
                if want_m in p_item:
                    found_in_spec = True
                    break
        if not found_in_spec:
            return SdkMappingResolution(
                sdk_method_symbol=symbol,
                resolved=False,
                mapping_status=SdkMappingStatus.UNSUPPORTED,
                mapping_id=chosen.mapping_id,
                sdk_package_name=chosen.sdk_package_name,
                sdk_version=chosen.sdk_version,
                reason=(
                    f"Mapped operation '{chosen.operation_identity.canonical_key}' is stale or "
                    "absent from pinned OpenAPI spec"
                ),
            )

    return SdkMappingResolution(
        sdk_method_symbol=symbol,
        resolved=True,
        mapping_status=chosen.verification_status,
        operation_identity=chosen.operation_identity,
        mapping_id=chosen.mapping_id,
        sdk_package_name=chosen.sdk_package_name,
        sdk_version=chosen.sdk_version,
        reason="Verified SDK-to-operation mapping resolved deterministically",
    )


def serialize_sdk_registry(
    entries: list[SdkOperationMappingEntry],
    counts: dict[str, int],
    *,
    output_path: Path = Path("data/manifests/sdk_operation_mappings_v1_5.json"),
) -> dict[str, Any]:
    """Persist deterministic SDK registry manifest."""
    import json
    from datetime import UTC, datetime

    output_path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "registry_version": "v1.5",
        "generated_at": datetime.now(UTC).isoformat(),
        "total_mappings": len(entries),
        "counts_by_status": counts,
        "entries": [e.model_dump(mode="json") for e in entries],
    }
    output_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return payload


_SDK_PKG_TO_PROVIDER: dict[str, str] = {
    "stripe": "stripe",
    "@octokit/plugin-rest-endpoint-methods": "github",
    "resend": "resend",
    "slacker": "slack",
    "slack-sdk": "slack",
    "@slack/web-api": "slack",
    "openai": "openai",
    "cloudflare": "cloudflare",
}


def _provider_for_sdk_entry(entry: SdkOperationMappingEntry) -> str:
    pkg = entry.sdk_package_name.strip().lower()
    if pkg in _SDK_PKG_TO_PROVIDER:
        return _SDK_PKG_TO_PROVIDER[pkg]
    fam = entry.api_family_id.strip().lower()
    for p in ("stripe", "github", "slack", "discord", "twilio", "resend", "openai", "cloudflare"):
        if fam.startswith(p):
            return p
    return fam or "unknown"


def extract_slack_python_sdk_py(
    raw_bytes: bytes,
    *,
    source_commit_sha: str,
    source_file_path: str = "slack_sdk/web/client.py",
    sdk_version: str = "v3.51.0",
    api_family_id: str = "slack_web_api",
    source_repository: str = "slackapi/python-slack-sdk",
) -> list[SdkOperationMappingEntry]:
    """Deterministically extract slack-sdk WebClient methods from official Python source."""
    text = raw_bytes.decode("utf-8", errors="replace")
    lines = text.splitlines()
    file_sha256 = sha256_hex(raw_bytes)
    blob_sha1 = git_blob_sha1_hex(raw_bytes)
    src_b = text.encode("utf-8")
    tree = _PY_PARSER.parse(src_b)

    def _text(n: tree_sitter.Node | None) -> str:
        if n is None:
            return ""
        return src_b[n.start_byte : n.end_byte].decode("utf-8", errors="replace")

    entries: list[SdkOperationMappingEntry] = []
    stack: list[tuple[tree_sitter.Node, str]] = [(tree.root_node, "")]
    while stack:
        cur, cls_name = stack.pop()
        if cur.type == "class_definition":
            cname = _text(cur.child_by_field_name("name")).strip()
            for ch in reversed(cur.children):
                stack.append((ch, cname))
            continue
        if cur.type == "function_definition" and cls_name in ("WebClient", "AsyncWebClient"):
            mname = _text(cur.child_by_field_name("name")).strip()
            if mname.startswith("_") or not mname:
                continue
            body_text = _text(cur)
            sl = cur.start_point[0] + 1
            el = min(cur.end_point[0] + 1, sl + 35)
            sym = f"slack_sdk.{cls_name}.{mname}"
            api_calls = re.findall(
                r'self\.api_call\(\s*["\']([A-Za-z0-9_.]+)["\']([^)]*)\)',
                body_text,
            )
            if len(api_calls) == 1:
                ep_name, tail_args = api_calls[0]
                verb_m = re.search(r'http_verb\s*=\s*["\']([A-Za-z]+)["\']', tail_args)
                verb = verb_m.group(1).upper() if verb_m else "POST"
                op = try_build_operation_identity(verb, "/" + ep_name.lstrip("/"))
                if op is not None:
                    entries.append(
                        SdkOperationMappingEntry(
                            mapping_id=_make_mapping_id(
                                "slack-sdk", sdk_version, sym, op.method, op.normalized_path
                            ),
                            sdk_ecosystem="pypi",
                            sdk_package_name="slack-sdk",
                            sdk_language="python",
                            sdk_version=sdk_version,
                            sdk_method_symbol=sym,
                            http_method=op.method,
                            normalized_http_path=op.normalized_path,
                            operation_identity=op,
                            api_family_id=api_family_id,
                            source_repository=source_repository,
                            source_commit_sha=source_commit_sha,
                            source_file_path=source_file_path,
                            source_file_sha256=file_sha256,
                            git_blob_sha1=blob_sha1,
                            source_line_start=sl,
                            source_line_end=el,
                            source_excerpt=_extract_excerpt(lines, sl, el),
                            mapping_method="sdk_source_implementation",
                            confidence_level=ConfidenceLevel.HIGH,
                            verification_status=SdkMappingStatus.VERIFIED_DIRECT,
                        )
                    )
                    continue
            # Multi-step wrapper (e.g. files_upload_v2) or non-single-endpoint helper
            if len(api_calls) > 1 or "getUploadURLExternal" in body_text or mname == "api_call":
                is_dyn = mname == "api_call"
                entries.append(
                    SdkOperationMappingEntry(
                        mapping_id=_make_mapping_id(
                            "slack-sdk", sdk_version, sym, "UNRESOLVED", "/" + mname
                        ),
                        sdk_ecosystem="pypi",
                        sdk_package_name="slack-sdk",
                        sdk_language="python",
                        sdk_version=sdk_version,
                        sdk_method_symbol=sym,
                        http_method="",
                        normalized_http_path="",
                        operation_identity=None,
                        api_family_id=api_family_id,
                        source_repository=source_repository,
                        source_commit_sha=source_commit_sha,
                        source_file_path=source_file_path,
                        source_file_sha256=file_sha256,
                        git_blob_sha1=blob_sha1,
                        source_line_start=sl,
                        source_line_end=el,
                        source_excerpt=_extract_excerpt(lines, sl, el),
                        mapping_method="sdk_source_implementation",
                        confidence_level=ConfidenceLevel.LOW,
                        verification_status=(
                            SdkMappingStatus.UNSUPPORTED if is_dyn else SdkMappingStatus.AMBIGUOUS
                        ),
                        mapping_limitations=[
                            "Dynamic dispatcher api_call(endpoint) lacks fixed endpoint"
                            if is_dyn
                            else "Composite multi-operation Slack WebClient helper"
                        ],
                    )
                )
        for ch in reversed(cur.children):
            stack.append((ch, cls_name))
    return entries


def extract_slack_node_sdk_ts(
    raw_bytes: bytes,
    *,
    source_commit_sha: str,
    source_file_path: str = "packages/web-api/src/methods.ts",
    sdk_version: str = "@slack/web-api@7.7.0",
    api_family_id: str = "slack_web_api",
    source_repository: str = "slackapi/node-slack-sdk",
    slack_openapi_doc: dict[str, Any] | None = None,
) -> list[SdkOperationMappingEntry]:
    """Extract @slack/web-api bindApiCall bindings and cross-verify HTTP verbs against spec."""
    text = raw_bytes.decode("utf-8", errors="replace")
    lines = text.splitlines()
    file_sha256 = sha256_hex(raw_bytes)
    blob_sha1 = git_blob_sha1_hex(raw_bytes)
    spec_paths: dict[str, Any] = (
        dict(slack_openapi_doc.get("paths") or {}) if isinstance(slack_openapi_doc, dict) else {}
    )
    bind_re = re.compile(
        r"bindApiCall(?:WithOptionalArgument)?<[^>]*>\(\s*this,\s*'([A-Za-z0-9_.]+)'\s*\)"
    )
    entries: list[SdkOperationMappingEntry] = []
    seen_sym: set[str] = set()

    for idx, line in enumerate(lines, start=1):
        snippet = line
        if "bindApiCall" in line and idx + 3 <= len(lines):
            snippet = "\n".join(lines[idx - 1 : idx + 3])
        m = bind_re.search(snippet)
        if not m:
            continue
        ep_name = m.group(1).strip()
        sym = f"slack_web_api.{ep_name}"
        if sym in seen_sym:
            continue
        seen_sym.add(sym)
        raw_p = "/" + ep_name.lstrip("/")
        sl = idx
        el = min(len(lines), idx + 3)

        spec_entry = spec_paths.get(raw_p)
        methods_in_spec: list[str] = (
            sorted(
                k.upper()
                for k, v in spec_entry.items()
                if isinstance(v, dict)
                and k.lower() in ("get", "post", "put", "delete", "patch")
            )
            if isinstance(spec_entry, dict)
            else []
        )
        if len(methods_in_spec) == 1:
            op = try_build_operation_identity(methods_in_spec[0], raw_p)
            if op is not None:
                entries.append(
                    SdkOperationMappingEntry(
                        mapping_id=_make_mapping_id(
                            "@slack/web-api", sdk_version, sym, op.method, op.normalized_path
                        ),
                        sdk_ecosystem="npm",
                        sdk_package_name="@slack/web-api",
                        sdk_language="typescript",
                        sdk_version=sdk_version,
                        sdk_method_symbol=sym,
                        http_method=op.method,
                        normalized_http_path=op.normalized_path,
                        operation_identity=op,
                        api_family_id=api_family_id,
                        source_repository=source_repository,
                        source_commit_sha=source_commit_sha,
                        source_file_path=source_file_path,
                        source_file_sha256=file_sha256,
                        git_blob_sha1=blob_sha1,
                        source_line_start=sl,
                        source_line_end=el,
                        source_excerpt=_extract_excerpt(lines, sl, el),
                        mapping_method="sdk_source_implementation",
                        confidence_level=ConfidenceLevel.HIGH,
                        verification_status=SdkMappingStatus.VERIFIED_DIRECT,
                    )
                )
        else:
            status = (
                SdkMappingStatus.AMBIGUOUS
                if len(methods_in_spec) > 1
                else SdkMappingStatus.DOCUMENTED_UNVERIFIED
            )
            entries.append(
                SdkOperationMappingEntry(
                    mapping_id=_make_mapping_id(
                        "@slack/web-api", sdk_version, sym, "UNVERIFIED", raw_p
                    ),
                    sdk_ecosystem="npm",
                    sdk_package_name="@slack/web-api",
                    sdk_language="typescript",
                    sdk_version=sdk_version,
                    sdk_method_symbol=sym,
                    http_method="",
                    normalized_http_path=raw_p,
                    operation_identity=None,
                    api_family_id=api_family_id,
                    source_repository=source_repository,
                    source_commit_sha=source_commit_sha,
                    source_file_path=source_file_path,
                    source_file_sha256=file_sha256,
                    git_blob_sha1=blob_sha1,
                    source_line_start=sl,
                    source_line_end=el,
                    source_excerpt=_extract_excerpt(lines, sl, el),
                    mapping_method="sdk_source_implementation",
                    confidence_level=ConfidenceLevel.LOW,
                    verification_status=status,
                    mapping_limitations=[
                        f"Multiple HTTP verbs in OpenAPI spec: {methods_in_spec}"
                        if len(methods_in_spec) > 1
                        else (
                            "HTTP verb absent from @slack/web-api bindApiCall & spec for "
                            f"'{raw_p}'"
                        )
                    ],
                )
            )
    return entries


def extract_stainless_sdk_entries(
    raw_bytes: bytes,
    *,
    language: Literal["python", "typescript"],
    sdk_package_name: str,
    sdk_ecosystem: Literal["pypi", "npm"],
    sdk_version: str,
    api_family_id: str,
    source_repository: str,
    source_commit_sha: str,
    source_file_path: str,
    resource_prefix: str,
) -> list[SdkOperationMappingEntry]:
    """Extract verified HTTP bindings and ambiguous multi-target routes from Stainless SDKs."""
    text = raw_bytes.decode("utf-8", errors="replace")
    lines = text.splitlines()
    file_sha256 = sha256_hex(raw_bytes)
    blob_sha1 = git_blob_sha1_hex(raw_bytes)

    call_re = (
        re.compile(r"self\._(get|post|put|delete|patch)\(\s*f?[\"']([^\"']+)[\"']")
        if language == "python"
        else re.compile(
            r"this\._client\.(get|post|put|delete|patch)\(\s*"
            r"(?:path`([^`]+)`|[\"']([^\"']+)[\"'])"
        )
    )
    entries: list[SdkOperationMappingEntry] = []
    seen: set[tuple[str, str, str]] = set()

    for idx, line in enumerate(lines, start=1):
        m = call_re.search(line)
        if not m:
            continue
        verb = m.group(1).upper()
        raw_path = m.group(2) if language == "python" else (m.group(2) or m.group(3) or "")
        raw_path = raw_path.strip()
        if not raw_path.startswith("/"):
            continue
        # Search upward up to 35 lines for nearest method definition
        meth_name = resource_prefix.split(".")[-1]
        for back in range(idx - 1, max(0, idx - 45), -1):
            ln = lines[back]
            if language == "python":
                dm = re.match(r"^\s*(?:async\s+)?def\s+([A-Za-z0-9_]+)\s*\(", ln)
            else:
                dm = re.match(r"^\s*(?:public\s+|async\s+)?([A-Za-z0-9_]+)\s*\(", ln)
            if dm and dm.group(1) not in ("if", "for", "while", "catch"):
                meth_name = dm.group(1)
                break
        if meth_name.startswith("_"):
            continue
        sym = f"{resource_prefix}.{meth_name}"

        # Normalize TS ${var} interpolation into OpenAPI {var}
        norm_src_path = re.sub(r"\$\{([A-Za-z0-9_]+)\}", r"{\1}", raw_path)
        op = try_build_operation_identity(verb, norm_src_path)
        if op is None:
            continue
        dedup_k = (sym, op.method, op.normalized_path)
        if dedup_k in seen:
            continue
        seen.add(dedup_k)

        # Multi-tenant path prefix variable (e.g. /{accountOrZone}/{id}/...) matches CF spec path
        entries.append(
            SdkOperationMappingEntry(
                mapping_id=_make_mapping_id(
                    sdk_package_name, sdk_version, sym, op.method, op.normalized_path
                ),
                sdk_ecosystem=sdk_ecosystem,
                sdk_package_name=sdk_package_name,
                sdk_language=language,
                sdk_version=sdk_version,
                sdk_method_symbol=sym,
                http_method=op.method,
                normalized_http_path=op.normalized_path,
                operation_identity=op,
                api_family_id=api_family_id,
                source_repository=source_repository,
                source_commit_sha=source_commit_sha,
                source_file_path=source_file_path,
                source_file_sha256=file_sha256,
                git_blob_sha1=blob_sha1,
                source_line_start=idx,
                source_line_end=idx,
                source_excerpt=_extract_excerpt(lines, idx, idx),
                mapping_method="generated_openapi_operation_def",
                confidence_level=ConfidenceLevel.HIGH,
                verification_status=SdkMappingStatus.VERIFIED_GENERATED,
            )
        )
    return entries


def deduplicate_sdk_registry_entries(
    entries: list[SdkOperationMappingEntry],
) -> tuple[list[SdkOperationMappingEntry], list[dict[str, Any]]]:
    """Deterministically deduplicate exact (package, symbol, method, path) collisions."""
    by_sig: dict[tuple[str, str, str, str], list[SdkOperationMappingEntry]] = defaultdict(list)
    ordered_sigs: list[tuple[str, str, str, str]] = []
    for e in entries:
        sig = (
            e.sdk_package_name.strip().lower(),
            e.sdk_method_symbol.strip(),
            e.http_method.strip().upper(),
            e.normalized_http_path.strip(),
        )
        if sig not in by_sig:
            ordered_sigs.append(sig)
        by_sig[sig].append(e)

    deduped: list[SdkOperationMappingEntry] = []
    dup_records: list[dict[str, Any]] = []
    for sig in ordered_sigs:
        grp = by_sig[sig]
        # Prefer explicit semantic version over mutable HEAD label when collapsing exact duplicates
        grp_sorted = sorted(
            grp,
            key=lambda x: (
                1 if x.sdk_version.strip().upper() == "HEAD" else 0,
                x.mapping_id,
            ),
        )
        deduped.append(grp_sorted[0])
        if len(grp) > 1:
            dup_records.append(
                {
                    "sdk_package_name": sig[0],
                    "sdk_method_symbol": sig[1],
                    "http_method": sig[2],
                    "normalized_http_path": sig[3],
                    "occurrence_count": len(grp),
                    "kept_mapping_id": grp_sorted[0].mapping_id,
                    "dropped_mapping_ids": [g.mapping_id for g in grp_sorted[1:]],
                    "versions_seen": sorted({g.sdk_version for g in grp}),
                }
            )
    return deduped, dup_records


def audit_sdk_registry_v1_6(
    entries: list[SdkOperationMappingEntry],
    *,
    source_manifests: list[Path],
    sdk_source_dirs: list[Path],
    registry_manifest_path: Path,
    output_path: Path | None = None,
) -> SdkRegistryAuditV16Report:
    """Comprehensive Workstream D SDK audit detecting duplicates, conflicts, and stale pins."""
    import json
    from collections import Counter
    from datetime import UTC, datetime

    src_lines_by_key: dict[tuple[str, str, str], list[str]] = {}
    src_bytes_by_key: dict[tuple[str, str, str], tuple[str, str]] = {}
    for sm_path, sdk_dir in zip(source_manifests, sdk_source_dirs, strict=True):
        if not sm_path.exists():
            continue
        sm = json.loads(sm_path.read_text(encoding="utf-8"))
        for src in sm.get("sources", []):
            lp = sdk_dir / str(src["local_file"])
            if not lp.exists():
                continue
            raw_b = lp.read_bytes()
            key = (
                str(src["repo_slug"]).strip().lower(),
                str(src["commit_sha"]).strip().lower(),
                str(src["file_path"]).strip(),
            )
            src_lines_by_key[key] = raw_b.decode("utf-8", errors="replace").splitlines()
            src_bytes_by_key[key] = (git_blob_sha1_hex(raw_b), sha256_hex(raw_b))

    status_counts: dict[str, int] = {s.value: 0 for s in SdkMappingStatus}
    by_provider: Counter[str] = Counter()
    by_pkg: Counter[str] = Counter()
    by_lang: Counter[str] = Counter()
    by_method: Counter[str] = Counter()
    head_count = 0
    commit_ok_all = True
    sha256_ok_all = True
    blob_ok_all = True
    excerpt_ok_all = True
    failed_ids: list[str] = []

    sig_counter: Counter[tuple[str, str, str, str]] = Counter()
    by_sig_entries: dict[tuple[str, str, str, str], list[SdkOperationMappingEntry]] = defaultdict(
        list
    )
    sym_to_ops: dict[tuple[str, str], set[str]] = defaultdict(set)
    op_to_syms: dict[tuple[str, str, str], set[str]] = defaultdict(set)

    for entry in entries:
        status_counts[entry.verification_status.value] = (
            status_counts.get(entry.verification_status.value, 0) + 1
        )
        by_provider[_provider_for_sdk_entry(entry)] += 1
        by_pkg[entry.sdk_package_name] += 1
        by_lang[entry.sdk_language] += 1
        by_method[entry.mapping_method] += 1
        if entry.sdk_version.strip().upper() == "HEAD":
            head_count += 1

        sig = (
            entry.sdk_package_name.strip().lower(),
            entry.sdk_method_symbol.strip(),
            entry.http_method.strip().upper(),
            entry.normalized_http_path.strip(),
        )
        sig_counter[sig] += 1
        by_sig_entries[sig].append(entry)

        if entry.verification_status in (
            SdkMappingStatus.VERIFIED_DIRECT,
            SdkMappingStatus.VERIFIED_GENERATED,
        ) and entry.operation_identity is not None:
            pkg_sym_key = (
                entry.sdk_package_name.strip().lower(),
                entry.sdk_method_symbol.strip(),
            )
            sym_to_ops[pkg_sym_key].add(entry.operation_identity.canonical_key)
            op_to_syms[
                (
                    entry.api_family_id,
                    entry.http_method.strip().upper(),
                    entry.normalized_http_path.strip(),
                )
            ].add(f"{entry.sdk_package_name}:{entry.sdk_method_symbol}")

        c_ok = bool(_HEX_40_RE.match(entry.source_commit_sha.strip().lower()))
        s_ok = bool(_HEX_64_RE.match(entry.source_file_sha256.strip().lower()))
        commit_ok_all = commit_ok_all and c_ok
        sha256_ok_all = sha256_ok_all and s_ok

        skey = (
            entry.source_repository.strip().lower(),
            entry.source_commit_sha.strip().lower(),
            entry.source_file_path.strip(),
        )
        blob_pair = src_bytes_by_key.get(skey)
        src_lines = src_lines_by_key.get(skey)
        b_ok = (
            blob_pair is not None
            and entry.git_blob_sha1.strip().lower() == blob_pair[0]
            and entry.source_file_sha256.strip().lower() == blob_pair[1]
        )
        blob_ok_all = blob_ok_all and b_ok

        ex_ok = False
        if (
            src_lines is not None
            and 1 <= entry.source_line_start <= entry.source_line_end <= len(src_lines)
        ):
            actual_slice = "\n".join(src_lines[entry.source_line_start - 1 : entry.source_line_end])
            ex_ok = (
                entry.source_excerpt in actual_slice
                or actual_slice.strip() in entry.source_excerpt.strip()
            )
        excerpt_ok_all = excerpt_ok_all and ex_ok

        verified_struct_ok = True
        if entry.verification_status in (
            SdkMappingStatus.VERIFIED_DIRECT,
            SdkMappingStatus.VERIFIED_GENERATED,
        ):
            verified_struct_ok, _ = verify_sdk_entry_integrity(entry)

        if not (verified_struct_ok and c_ok and s_ok and b_ok and ex_ok):
            failed_ids.append(entry.mapping_id)

    dup_list = [
        {
            "sdk_package_name": sig[0],
            "sdk_method_symbol": sig[1],
            "http_method": sig[2],
            "normalized_http_path": sig[3],
            "count": cnt,
            "mapping_ids": [item.mapping_id for item in by_sig_entries[sig]],
        }
        for sig, cnt in sorted(sig_counter.items())
        if cnt > 1
    ]
    conflict_list = [
        {
            "sdk_package_name": k[0],
            "sdk_method_symbol": k[1],
            "operations": sorted(ops),
        }
        for k, ops in sorted(sym_to_ops.items())
        if len(ops) > 1
    ]
    multi_alias_cnt = sum(1 for syms in op_to_syms.values() if len(syms) > 1)

    report = SdkRegistryAuditV16Report(
        audit_version="v1.6",
        generated_at=datetime.now(UTC).isoformat(),
        source_manifests=[p.as_posix() for p in source_manifests],
        registry_manifest_path=registry_manifest_path.as_posix(),
        total_mappings_inspected=len(entries),
        unique_canonical_mappings_count=len(sig_counter),
        exact_duplicate_signatures_count=len(dup_list),
        duplicate_signatures=dup_list,
        conflicting_method_symbols_count=len(conflict_list),
        conflicting_method_symbols=conflict_list,
        multi_symbol_same_operation_count=multi_alias_cnt,
        entries_with_head_version_label_count=head_count,
        counts_by_status=status_counts,
        counts_by_provider=dict(sorted(by_provider.items())),
        counts_by_package=dict(sorted(by_pkg.items())),
        counts_by_language=dict(sorted(by_lang.items())),
        counts_by_mapping_method=dict(sorted(by_method.items())),
        entries_all_commit_sha_valid=commit_ok_all,
        entries_all_sha256_valid=sha256_ok_all,
        entries_all_git_blob_sha1_valid=blob_ok_all,
        entries_all_excerpt_verified=excerpt_ok_all,
        failed_entry_ids=failed_ids,
    )
    if output_path is not None:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(report.model_dump_json(indent=2) + "\n", encoding="utf-8")
    return report
