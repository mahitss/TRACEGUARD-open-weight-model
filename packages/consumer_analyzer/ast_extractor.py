"""Static Tree-sitter AST extraction for Python, TypeScript, and JavaScript HTTP clients."""

from __future__ import annotations

import hashlib
import re
from typing import Any
from urllib.parse import parse_qs, urlparse

import tree_sitter
from tree_sitter import Node

from packages.consumer_analyzer.ast_utils import (
    LANG_PARSERS,
    walk_bounded_nodes,
)
from packages.consumer_analyzer.ast_utils import (
    node_text as _node_text,
)
from packages.consumer_analyzer.request_compat import (
    extract_js_request_params,
    extract_python_request_params,
    supported_language_name,
)
from packages.consumer_analyzer.request_resolver import (
    UNSUPPORTED_CLIENT_NAMES,
    apply_client_base_url,
    build_resolved_request_model,
    resolve_js_url_expr,
    resolve_python_url_expr,
    resolve_scope_bindings,
)
from packages.consumer_analyzer.response_analyzer import extract_response_usages_from_source
from packages.consumer_analyzer.wrapper_and_sdk import (
    extract_intrafile_http_wrappers,
    extract_sdk_constructor_bindings,
    unwrap_js_member_chain,
)
from packages.contracts.normalizer import (
    is_placeholder_only_path,
    normalize_http_method,
    try_build_operation_identity,
)
from packages.domain.models import (
    ConsumerReference,
    OperationIdentity,
    ReferenceStatus,
    RequestParameterUsage,
    ResolvedRequestExpression,
    ResponsePropertyUsage,
)

_LANG_PARSERS = LANG_PARSERS

_HTTP_VERBS = frozenset({"get", "post", "put", "delete", "patch", "head", "options"})
_HTTP_CLIENT_NAMES = frozenset(
    {
        "requests",
        "httpx",
        "aiohttp",
        "urllib",
        "axios",
        "fetch",
        "ky",
        "got",
        "client",
        "session",
        "api",
        "http",
        "octokit",
    }
)
_SDK_NAMES = frozenset({"stripe", "twilio", "octokit"})
_DYNAMIC_CONSTRUCTS = frozenset({"eval", "exec", "getattr", "Function"})
_PATH_PLACEHOLDER_RE = re.compile(r"\{([^}]+)\}")
_LEADING_BASE_VAR_RE = re.compile(
    r"^\{([A-Za-z0-9_]*(?:base|url|host|origin|root)[A-Za-z0-9_]*)\}(?=/|$)",
    re.IGNORECASE,
)


def _strip_leading_base_var(path_str: str) -> tuple[str, set[str]]:
    removed: set[str] = set()
    match = _LEADING_BASE_VAR_RE.match(path_str)
    if match:
        removed.add(match.group(1))
        path_str = path_str[match.end() :] or "/"
    return path_str, removed


def _node_text_unused_removed() -> None:
    return None


def _walk_nodes(root: Node) -> list[Node]:
    nodes: list[Node] = []
    stack = [root]
    while stack:
        cur = stack.pop()
        nodes.append(cur)
        for child in reversed(cur.children):
            stack.append(child)
    return nodes


def _normalize_endpoint_from_url(raw_url: str) -> tuple[str, list[str]]:
    """Extract normalized path template and query keys from a static URL or path string."""
    cleaned = raw_url.strip().strip("\"'`")
    cleaned, _ = _strip_leading_base_var(cleaned)
    if cleaned.startswith(("http://", "https://")):
        parsed = urlparse(cleaned)
        path = parsed.path or "/"
        query_keys = sorted(parse_qs(parsed.query, keep_blank_values=True).keys())
        return path, query_keys
    if "?" in cleaned:
        path_part, query_part = cleaned.split("?", 1)
        path_part, _ = _strip_leading_base_var(path_part)
        query_keys = sorted(parse_qs(query_part, keep_blank_values=True).keys())
        return path_part or "/", query_keys
    return cleaned, []


def _extract_python_string_template(node: Node, src: bytes) -> tuple[str, list[str], bool]:
    """Extract literal or f-string endpoint template and placeholder variable names."""
    if node.type == "string":
        parts: list[str] = []
        path_vars: list[str] = []
        is_fstring = False
        has_interpolation = False
        for child in node.children:
            if child.type == "string_start":
                if "f" in _node_text(child, src).lower():
                    is_fstring = True
            elif child.type == "string_content":
                parts.append(_node_text(child, src))
            elif child.type == "interpolation":
                has_interpolation = True
                expr = child.child_by_field_name("expression") or (
                    child.children[1] if len(child.children) > 1 else None
                )
                var_name = _node_text(expr, src).strip() or "param"
                safe_name = re.sub(r"[^A-Za-z0-9_]", "_", var_name)
                parts.append(f"{{{safe_name}}}")
                path_vars.append(safe_name)
        joined = "".join(parts)
        if not joined and not has_interpolation:
            joined = _node_text(node, src).strip("\"'")
        return joined, path_vars, (is_fstring or has_interpolation)
    return "", [], False


def _extract_js_string_template(node: Node, src: bytes) -> tuple[str, list[str], bool]:
    """Extract JS/TS string literal or template_string endpoint and ${var} placeholders."""
    if node.type == "string":
        txt = _node_text(node, src)
        if len(txt) >= 2 and txt[0] in ("'", '"') and txt[-1] == txt[0]:
            return txt[1:-1], [], False
        return txt.strip("\"'"), [], False
    if node.type == "template_string":
        parts: list[str] = []
        path_vars: list[str] = []
        has_sub = False
        for child in node.children:
            if child.type == "string_fragment":
                parts.append(_node_text(child, src))
            elif child.type == "template_substitution":
                has_sub = True
                inner = [c for c in child.children if c.type not in ("${", "}")]
                var_name = _node_text(inner[0], src).strip() if inner else "param"
                safe_name = re.sub(r"[^A-Za-z0-9_]", "_", var_name)
                parts.append(f"{{{safe_name}}}")
                path_vars.append(safe_name)
        return "".join(parts), path_vars, has_sub
    return "", [], False


def _extract_dict_keys_python(node: Node, src: bytes) -> list[str]:
    if node.type == "dictionary":
        keys: list[str] = []
        for child in node.children:
            if child.type == "pair":
                k_node = child.child_by_field_name("key")
                if k_node is not None:
                    keys.append(_node_text(k_node, src).strip("\"'"))
        return sorted(set(k for k in keys if k))
    if node.type == "call":
        fn = _node_text(node.child_by_field_name("function"), src)
        if fn == "dict":
            args = node.child_by_field_name("arguments")
            if args:
                return sorted(
                    _node_text(c.child_by_field_name("name"), src)
                    for c in args.children
                    if c.type == "keyword_argument" and c.child_by_field_name("name") is not None
                )
    return []


def _extract_object_keys_js(node: Node, src: bytes) -> list[str]:
    if node.type != "object":
        return []
    keys: list[str] = []
    for child in node.children:
        if child.type == "pair":
            k_node = child.child_by_field_name("key")
            if k_node is not None:
                keys.append(_node_text(k_node, src).strip("\"'"))
        elif child.type == "shorthand_property_identifier":
            keys.append(_node_text(child, src))
    return sorted(set(k for k in keys if k))


def _collect_python_var_strings(root: Node, src: bytes) -> dict[str, tuple[str, list[str], bool]]:
    """Collect simple identifier = '...' or f'...' assignments for intra-file URL resolution."""
    env: dict[str, tuple[str, list[str], bool]] = {}
    for node in _walk_nodes(root):
        if node.type == "assignment":
            left = node.child_by_field_name("left")
            right = node.child_by_field_name("right")
            if left is not None and right is not None and left.type == "identifier":
                val, pvars, interp = _extract_python_string_template(right, src)
                if val:
                    env[_node_text(left, src)] = (val, pvars, interp)
    return env


def _collect_js_var_strings(root: Node, src: bytes) -> dict[str, tuple[str, list[str], bool]]:
    env: dict[str, tuple[str, list[str], bool]] = {}
    for node in _walk_nodes(root):
        if node.type == "variable_declarator":
            name_node = node.child_by_field_name("name")
            val_node = node.child_by_field_name("value")
            if name_node is not None and val_node is not None and name_node.type == "identifier":
                val, pvars, interp = _extract_js_string_template(val_node, src)
                if val:
                    env[_node_text(name_node, src)] = (val, pvars, interp)
    return env


def _enclosing_scope(node: Node, scope_types: tuple[str, ...]) -> Node:
    cur: Node | None = node
    while cur is not None:
        if cur.type in scope_types:
            return cur
        cur = cur.parent
    return node


def _build_http_operation_fields(
    *,
    is_sdk: bool,
    raw_method: str,
    method_source_kind: str,
    endpoint: str,
    path_interpolated: bool,
) -> tuple[
    str,
    OperationIdentity | None,
    str,
    str,
    bool,
    ReferenceStatus,
    str | None,
]:
    """Derive strict H-02 method/path confidence, ambiguity, and OperationIdentity."""
    if is_sdk:
        return (
            raw_method or "SDK_CALL",
            None,
            "SDK",
            "SDK",
            True,
            ReferenceStatus.CONFIRMED_REFERENCE,
            None,
        )

    clean_m = raw_method.strip().upper()
    if method_source_kind in ("DYNAMIC", "MISSING") or not clean_m:
        final_method = ""
        method_conf = (
            method_source_kind if method_source_kind in ("DYNAMIC", "MISSING") else "MISSING"
        )
    else:
        norm_m = normalize_http_method(clean_m)
        if norm_m is None:
            final_method = clean_m
            method_conf = "UNSUPPORTED"
        else:
            final_method = norm_m
            method_conf = "DEFAULTED" if method_source_kind == "DEFAULTED" else "EXACT"

    if not endpoint:
        path_conf = "MISSING"
    elif (
        endpoint == "<dynamic>"
        or not endpoint.startswith("/")
        or is_placeholder_only_path(endpoint)
    ):
        path_conf = "DYNAMIC"
    elif path_interpolated or "{" in endpoint:
        path_conf = "TEMPLATE"
    else:
        path_conf = "EXACT"

    if method_conf == "UNSUPPORTED":
        return (
            final_method,
            None,
            "UNSUPPORTED",
            path_conf,
            True,
            ReferenceStatus.ANALYSIS_UNSUPPORTED,
            f"Unsupported HTTP method '{final_method}' cannot resolve to an OpenAPI operation",
        )

    op_id = (
        try_build_operation_identity(final_method, endpoint)
        if method_conf in ("EXACT", "DEFAULTED") and path_conf in ("EXACT", "TEMPLATE")
        else None
    )
    if op_id is not None:
        return (
            final_method,
            op_id,
            method_conf,
            path_conf,
            False,
            ReferenceStatus.CONFIRMED_REFERENCE,
            None,
        )

    if method_conf in ("DYNAMIC", "MISSING"):
        reason_override = (
            f"{method_conf.lower().capitalize()} HTTP method prevents exact operation match"
        )
    elif path_conf == "DYNAMIC" and endpoint != "<dynamic>":
        reason_override = f"Ambiguous placeholder or unrooted path '{endpoint}'"
    else:
        reason_override = None
    return (
        final_method,
        None,
        method_conf,
        path_conf,
        True,
        ReferenceStatus.POSSIBLE_REFERENCE,
        reason_override,
    )


def _extract_python_response_fields(scope: Node, src: bytes, after_line: int) -> list[str]:
    fields: set[str] = set()
    for node in _walk_nodes(scope):
        if node.start_point[0] + 1 < after_line:
            continue
        if node.type == "subscript":
            sub = node.child_by_field_name("subscript")
            if sub is not None and sub.type == "string":
                key = _node_text(sub, src).strip("\"'")
                if key:
                    fields.add(key)
        elif node.type == "call":
            fn = node.child_by_field_name("function")
            if fn is not None and fn.type == "attribute":
                attr = _node_text(fn.child_by_field_name("attribute"), src)
                if attr == "get":
                    args = node.child_by_field_name("arguments")
                    if args:
                        for child in args.children:
                            if child.type == "string":
                                key = _node_text(child, src).strip("\"'")
                                if key:
                                    fields.add(key)
                                break
    return sorted(fields)


def _extract_js_response_fields(scope: Node, src: bytes, after_line: int) -> list[str]:
    fields: set[str] = set()
    skip = {"json", "data", "status", "ok", "headers", "text", "then", "catch"}
    for node in _walk_nodes(scope):
        if node.start_point[0] + 1 < after_line:
            continue
        if node.type == "object_pattern":
            for child in node.children:
                if child.type in ("shorthand_property_identifier_pattern", "pair_pattern"):
                    if child.type == "pair_pattern":
                        k = child.child_by_field_name("key")
                        if k:
                            fields.add(_node_text(k, src).strip("\"'"))
                    else:
                        fields.add(_node_text(child, src))
        elif node.type == "member_expression":
            prop = node.child_by_field_name("property")
            if prop is not None:
                name = _node_text(prop, src)
                if name and name not in skip:
                    fields.add(name)
    return sorted(fields)


def _parse_python_calls(
    tree: tree_sitter.Tree,
    src: bytes,
    file_path: str,
    *,
    max_ast_nodes: int = 25_000,
    max_ast_depth: int = 128,
    max_resolution_depth: int = 8,
    warnings_out: list[str] | None = None,
    resolve_wrappers: bool = False,
    extra_sdk_names: frozenset[str] = frozenset(),
) -> tuple[
    list[ConsumerReference],
    list[ResolvedRequestExpression],
    list[RequestParameterUsage],
]:
    lines = src.decode("utf-8", errors="replace").splitlines()
    refs: list[ConsumerReference] = []
    resolved_reqs: list[ResolvedRequestExpression] = []
    all_param_usages: list[RequestParameterUsage] = []
    active_sdks = _SDK_NAMES | extra_sdk_names
    ctor_bindings = (
        extract_sdk_constructor_bindings(
            tree.root_node, src, "python", max_nodes=max_ast_nodes, max_depth=max_ast_depth
        )
        if resolve_wrappers
        else {}
    )
    if resolve_wrappers and ctor_bindings:
        active_sdks = active_sdks | frozenset(ctor_bindings.values())

    nodes, truncated, trunc_msg = walk_bounded_nodes(
        tree.root_node, max_nodes=max_ast_nodes, max_depth=max_ast_depth
    )
    if truncated and warnings_out is not None and trunc_msg:
        warnings_out.append(f"{file_path}: {trunc_msg}")

    for node in nodes:
        if node.type != "call":
            continue
        fn_node = node.child_by_field_name("function")
        args_node = node.child_by_field_name("arguments")
        if fn_node is None or args_node is None:
            continue

        fn_text = _node_text(fn_node, src)
        if fn_text in _DYNAMIC_CONSTRUCTS:
            s_line = node.start_point[0] + 1
            e_line = node.end_point[0] + 1
            excerpt = "\n".join(lines[s_line - 1 : e_line])
            refs.append(
                ConsumerReference(
                    ref_id=f"ref-{hashlib.sha256(f'{file_path}:{s_line}:{fn_text}'.encode()).hexdigest()[:10]}",
                    language="python",
                    file_path=file_path,
                    start_line=s_line,
                    end_line=e_line,
                    excerpt=excerpt,
                    client_library=fn_text,
                    method_confidence="DYNAMIC",
                    path_confidence="DYNAMIC",
                    is_ambiguous=True,
                    status=ReferenceStatus.ANALYSIS_UNSUPPORTED,
                    reason=(
                        f"Dynamic metaprogramming construct '{fn_text}' "
                        "cannot be statically resolved"
                    ),
                )
            )
            continue

        parts = fn_text.split(".")
        raw_root = parts[0]
        if resolve_wrappers and raw_root in ctor_bindings:
            parts = [ctor_bindings[raw_root], *parts[1:]]
        root_name = parts[0].lower()
        method_attr = parts[-1].lower()
        is_unsupported_client = (
            root_name in UNSUPPORTED_CLIENT_NAMES
            or fn_text.lower() == "http.client"
            or fn_text.lower().startswith("http.client.")
        )
        is_http_call = (
            method_attr in _HTTP_VERBS
            or (method_attr == "request" and root_name in _HTTP_CLIENT_NAMES)
            or is_unsupported_client
        )
        is_sdk_call = root_name in active_sdks and len(parts) >= 2
        if not (is_http_call or is_sdk_call):
            continue

        pos_args: list[Node] = []
        kw_args: dict[str, Node] = {}
        for child in args_node.children:
            if child.type == "keyword_argument":
                k_n = child.child_by_field_name("name")
                v_n = child.child_by_field_name("value")
                if k_n is not None and v_n is not None:
                    kw_args[_node_text(k_n, src)] = v_n
            elif child.type not in ("(", ")", ","):
                pos_args.append(child)

        http_method = method_attr.upper() if method_attr in _HTTP_VERBS else ""
        method_source_kind = (
            "UNSUPPORTED"
            if is_unsupported_client
            else ("EXACT" if method_attr in _HTTP_VERBS else "MISSING")
        )
        url_node: Node | None = None
        if method_attr == "request" and len(pos_args) >= 2 and "method" not in kw_args:
            m_txt, _, m_interp = _extract_python_string_template(pos_args[0], src)
            if m_txt and not m_interp and not is_unsupported_client:
                http_method = m_txt.upper()
                method_source_kind = "EXACT"
            elif not is_unsupported_client:
                http_method = ""
                method_source_kind = "DYNAMIC"
            url_node = pos_args[1]
        elif "url" in kw_args:
            url_node = kw_args["url"]
        elif pos_args:
            url_node = pos_args[0]

        if "method" in kw_args and not is_unsupported_client:
            m_txt, _, m_interp = _extract_python_string_template(kw_args["method"], src)
            if m_txt and not m_interp:
                http_method = m_txt.upper()
                method_source_kind = "EXACT"
            else:
                http_method = ""
                method_source_kind = "DYNAMIC"

        endpoint = ""
        path_params: list[str] = []
        query_params: list[str] = []
        path_interp = False
        reason = "Static HTTP/SDK call detected"
        url_trace = None
        url_expr_text = _node_text(url_node, src) if url_node is not None else ""

        if is_sdk_call and method_attr not in _HTTP_VERBS:
            endpoint = f"sdk://{'.'.join(parts)}"
            http_method = http_method or "SDK_CALL"
            reason = f"Direct {root_name} SDK method call"
        elif url_node is not None:
            bindings, client_bases = resolve_scope_bindings(
                node, src, "python", max_nodes=max_ast_nodes, max_depth=max_ast_depth
            )
            url_trace = resolve_python_url_expr(
                url_node, src, bindings, max_depth=max_resolution_depth
            )
            if root_name in client_bases:
                url_trace = apply_client_base_url(
                    url_trace,
                    parts[0],
                    client_bases,
                    src,
                    bindings,
                    language="python",
                    max_depth=max_resolution_depth,
                )
            elif parts[0] in client_bases:
                url_trace = apply_client_base_url(
                    url_trace,
                    parts[0],
                    client_bases,
                    src,
                    bindings,
                    language="python",
                    max_depth=max_resolution_depth,
                )

            if url_trace.ambiguity_status in ("EXACT", "TEMPLATE") and url_trace.resolved_path:
                endpoint = url_trace.resolved_path
                path_params = list(url_trace.path_vars)
                query_params.extend(url_trace.query_keys)
                path_interp = url_trace.interpolated or ("{" in endpoint)
                if url_trace.variable_chain or url_trace.base_url_provenance in (
                    "STATIC_CONSTANT",
                    "CLIENT_BASE_URL",
                ):
                    reason = "Bounded variable/base-URL chain resolved statically: " + " -> ".join(
                        url_trace.variable_chain or [url_trace.base_url_provenance]
                    )
                else:
                    reason = (
                        "Literal or template URL resolved statically"
                        if not path_interp
                        else "F-string endpoint template resolved statically"
                    )
            else:
                # Preserve partial known path for ENV_DEPENDENT or unrooted template safely
                endpoint = (
                    url_trace.resolved_path
                    if (
                        url_trace.resolved_path
                        and url_trace.resolved_path != "<dynamic>"
                        and (
                            url_trace.ambiguity_status == "ENV_DEPENDENT"
                            or "{" in url_trace.resolved_path
                        )
                    )
                    else "<dynamic>"
                )
                query_params.extend(url_trace.query_keys)
                reason = (
                    "; ".join(url_trace.limitations)
                    if url_trace.limitations
                    else "Dynamic URL expression could not be resolved statically"
                )
        else:
            endpoint = "<dynamic>"
            reason = "Missing URL expression"

        if "params" in kw_args:
            query_params.extend(_extract_dict_keys_python(kw_args["params"], src))
        body_fields: list[str] = []
        for bkey in ("json", "data"):
            if bkey in kw_args:
                arg_node = kw_args[bkey]
                direct = _extract_dict_keys_python(arg_node, src)
                if direct:
                    body_fields.extend(direct)
                else:
                    sub_nodes, _, _ = walk_bounded_nodes(arg_node, max_nodes=250, max_depth=32)
                    for sub in sub_nodes:
                        if sub.type in ("dictionary", "call"):
                            body_fields.extend(_extract_dict_keys_python(sub, src))
        if is_sdk_call and kw_args:
            body_fields.extend(sorted(kw_args.keys()))

        # Map resolver-detected dynamic states strictly so negative controls NEVER confirm
        effective_path_interp = path_interp
        if url_trace is not None and url_trace.ambiguity_status in (
            "ENV_DEPENDENT",
            "UNKNOWN_HELPER",
            "CONDITIONAL_BRANCH",
            "CYCLE_DETECTED",
            "DEPTH_EXCEEDED",
            "DYNAMIC_URL",
        ):
            force_dynamic = True
        else:
            force_dynamic = False

        final_method, op_id, m_conf, p_conf, is_ambig, status, reason_ov = (
            _build_http_operation_fields(
                is_sdk=(is_sdk_call and method_attr not in _HTTP_VERBS),
                raw_method=http_method,
                method_source_kind=method_source_kind,
                endpoint="<dynamic>" if force_dynamic and endpoint == "<dynamic>" else endpoint,
                path_interpolated=effective_path_interp,
            )
        )
        if force_dynamic and not (is_sdk_call and method_attr not in _HTTP_VERBS):
            op_id = None
            p_conf = "DYNAMIC"
            is_ambig = True
            if status != ReferenceStatus.ANALYSIS_UNSUPPORTED:
                status = ReferenceStatus.POSSIBLE_REFERENCE
        if is_unsupported_client:
            op_id = None
            m_conf = "UNSUPPORTED"
            status = ReferenceStatus.ANALYSIS_UNSUPPORTED
            is_ambig = True
            reason = f"Unsupported HTTP client library '{parts[0]}' requires manual review"
        if reason_ov and not force_dynamic and not is_unsupported_client:
            reason = reason_ov

        s_line = node.start_point[0] + 1
        e_line = node.end_point[0] + 1
        scope = _enclosing_scope(node, ("function_definition", "module"))
        resp_fields = _extract_python_response_fields(scope, src, s_line)
        excerpt = "\n".join(lines[s_line - 1 : e_line])
        rid = hashlib.sha256(
            f"{file_path}:{s_line}:{endpoint}:{final_method}".encode()
        ).hexdigest()[:12]

        op_key_str = op_id.canonical_key if op_id is not None else ""
        req_expr = build_resolved_request_model(
            language="python",
            file_path=file_path,
            start_line=s_line,
            end_line=e_line,
            http_method=final_method,
            method_confidence=m_conf,
            url_expression=url_expr_text,
            trace=url_trace,
            client_library=parts[0],
            excerpt=excerpt,
            operation_identity=op_id,
        )
        resolved_reqs.append(req_expr)

        url_qkeys = url_trace.query_keys if url_trace is not None else []
        param_usages = extract_python_request_params(
            file_path=file_path,
            start_line=s_line,
            end_line=e_line,
            excerpt=excerpt,
            src=src,
            kw_args=kw_args,
            path_params=sorted(set(path_params)),
            url_query_params=url_qkeys,
            op_key=op_key_str,
        )
        all_param_usages.extend(param_usages)

        refs.append(
            ConsumerReference(
                ref_id=f"ref-{rid}",
                language="python",
                file_path=file_path,
                start_line=s_line,
                end_line=e_line,
                excerpt=excerpt,
                http_method=final_method,
                endpoint_candidate=endpoint,
                operation_identity=op_id,
                method_confidence=m_conf,  # type: ignore[arg-type]
                path_confidence=p_conf,  # type: ignore[arg-type]
                is_ambiguous=is_ambig,
                path_params=sorted(set(path_params)),
                query_params=sorted(set(query_params)),
                request_body_fields=sorted(set(body_fields)),
                response_fields=resp_fields,
                client_library=parts[0],
                status=status,
                reason=reason,
                resolved_request=req_expr,
                request_params_supplied=param_usages,
            )
        )
    return refs, resolved_reqs, all_param_usages


def _resolve_js_options_object(
    arg_node: Node | None,
    call_node: Node,
    src: bytes,
    bindings: dict[str, Any],
) -> Node | None:
    if arg_node is None:
        return None
    if arg_node.type == "object":
        return arg_node
    if arg_node.type == "identifier":
        st = bindings.get(_node_text(arg_node, src))
        if st is not None and not st.conditional and st.nodes:
            last_node = st.nodes[-1]
            if isinstance(last_node, Node) and last_node.type == "object":
                return last_node
    return None


def _parse_js_ts_calls(
    tree: tree_sitter.Tree,
    src: bytes,
    file_path: str,
    language: str,
    *,
    max_ast_nodes: int = 25_000,
    max_ast_depth: int = 128,
    max_resolution_depth: int = 8,
    warnings_out: list[str] | None = None,
    resolve_wrappers: bool = False,
    extra_sdk_names: frozenset[str] = frozenset(),
) -> tuple[
    list[ConsumerReference],
    list[ResolvedRequestExpression],
    list[RequestParameterUsage],
]:
    lines = src.decode("utf-8", errors="replace").splitlines()
    refs: list[ConsumerReference] = []
    resolved_reqs: list[ResolvedRequestExpression] = []
    all_param_usages: list[RequestParameterUsage] = []
    out_lang = supported_language_name(language)
    active_sdks = _SDK_NAMES | extra_sdk_names
    wrappers = (
        extract_intrafile_http_wrappers(
            tree.root_node, src, out_lang, max_nodes=max_ast_nodes, max_depth=max_ast_depth
        )
        if resolve_wrappers
        else {}
    )
    ctor_bindings = (
        extract_sdk_constructor_bindings(
            tree.root_node, src, out_lang, max_nodes=max_ast_nodes, max_depth=max_ast_depth
        )
        if resolve_wrappers
        else {}
    )
    if resolve_wrappers and ctor_bindings:
        active_sdks = active_sdks | frozenset(ctor_bindings.values())

    nodes, truncated, trunc_msg = walk_bounded_nodes(
        tree.root_node, max_nodes=max_ast_nodes, max_depth=max_ast_depth
    )
    if truncated and warnings_out is not None and trunc_msg:
        warnings_out.append(f"{file_path}: {trunc_msg}")

    for node in nodes:
        if node.type != "call_expression":
            continue
        fn_node = node.child_by_field_name("function")
        args_node = node.child_by_field_name("arguments")
        if fn_node is None or args_node is None:
            continue

        fn_text = (
            unwrap_js_member_chain(fn_node, src)
            if resolve_wrappers
            else _node_text(fn_node, src)
        )
        if fn_text in _DYNAMIC_CONSTRUCTS:
            s_line = node.start_point[0] + 1
            e_line = node.end_point[0] + 1
            refs.append(
                ConsumerReference(
                    ref_id=f"ref-{hashlib.sha256(f'{file_path}:{s_line}:{fn_text}'.encode()).hexdigest()[:10]}",
                    language=out_lang,
                    file_path=file_path,
                    start_line=s_line,
                    end_line=e_line,
                    excerpt="\n".join(lines[s_line - 1 : e_line]),
                    client_library=fn_text,
                    method_confidence="DYNAMIC",
                    path_confidence="DYNAMIC",
                    is_ambiguous=True,
                    status=ReferenceStatus.ANALYSIS_UNSUPPORTED,
                    reason=f"Dynamic JS/TS construct '{fn_text}' cannot be analyzed statically",
                )
            )
            continue

        parts = fn_text.split(".")
        raw_root = parts[0]
        if resolve_wrappers and raw_root in ctor_bindings:
            parts = [ctor_bindings[raw_root], *parts[1:]]
        root_name = parts[0].lower()
        method_attr = parts[-1].lower()
        is_unsupported_client = root_name in UNSUPPORTED_CLIENT_NAMES
        wrapper_def = wrappers.get(fn_text) if resolve_wrappers else None
        is_fetch = fn_text == "fetch" or method_attr == "fetch"
        is_direct_request_cfg = fn_text in ("axios", "ky", "got")
        is_http = (
            is_fetch
            or is_direct_request_cfg
            or wrapper_def is not None
            or method_attr in _HTTP_VERBS
            or (method_attr == "request" and root_name in _HTTP_CLIENT_NAMES)
            or is_unsupported_client
        )
        is_sdk = (
            root_name in active_sdks
            and len(parts) >= 2
            and wrapper_def is None
        )
        if not (is_http or is_sdk):
            continue

        bindings, client_bases = resolve_scope_bindings(
            node, src, out_lang, max_nodes=max_ast_nodes, max_depth=max_ast_depth
        )
        pos_args = [c for c in args_node.children if c.type not in ("(", ")", ",")]
        if wrapper_def is not None:
            http_method = wrapper_def.default_method
            method_source_kind = "EXACT" if http_method else "MISSING"
            m_idx = wrapper_def.method_param_index
            if m_idx is not None and len(pos_args) > m_idx:
                mt, _, mi = _extract_js_string_template(pos_args[m_idx], src)
                if mt and not mi:
                    http_method = mt.upper()
                    method_source_kind = "EXACT"
                else:
                    http_method = ""
                    method_source_kind = "DYNAMIC"
        elif is_unsupported_client:
            http_method = ""
            method_source_kind = "UNSUPPORTED"
        elif method_attr in _HTTP_VERBS:
            http_method = method_attr.upper()
            method_source_kind = "EXACT"
        elif is_fetch:
            http_method = "GET"
            method_source_kind = "DEFAULTED"
        else:
            http_method = ""
            method_source_kind = "MISSING"

        endpoint = ""
        path_params: list[str] = []
        query_params: list[str] = []
        body_fields: list[str] = []
        path_interp = False
        reason = "Static JS/TS HTTP call detected"
        url_arg_node: Node | None = pos_args[0] if pos_args else None
        resolved_opts_obj: Node | None = None
        direct_body_obj: Node | None = None
        url_trace = None

        if is_sdk and method_attr not in _HTTP_VERBS and method_attr != "request":
            endpoint = f"sdk://{'.'.join(parts)}"
            http_method = "SDK_CALL"
            reason = f"Direct {root_name} SDK call"
        else:
            # Handle axios({ url, method }) / axios(configVar) / axios.request(opts)
            if wrapper_def is not None:
                if len(pos_args) > wrapper_def.path_param_index:
                    url_arg_node = pos_args[wrapper_def.path_param_index]
                else:
                    url_arg_node = None
            elif (is_direct_request_cfg or method_attr == "request") and pos_args:
                cfg_obj = _resolve_js_options_object(pos_args[0], node, src, bindings)
                if cfg_obj is not None:
                    resolved_opts_obj = cfg_obj
                    url_arg_node = None
                    for child in cfg_obj.children:
                        if child.type == "pair":
                            ck = _node_text(child.child_by_field_name("key"), src).strip("\"'")
                            cv = child.child_by_field_name("value")
                            if ck == "url" and cv is not None:
                                url_arg_node = cv
                            elif ck == "method" and cv is not None:
                                mt, _, mi = _extract_js_string_template(cv, src)
                                if mt and not mi:
                                    http_method = mt.upper()
                                    method_source_kind = "EXACT"
                                else:
                                    http_method = ""
                                    method_source_kind = "DYNAMIC"
                        elif child.type == "spread_element":
                            if method_source_kind in ("MISSING", "DEFAULTED"):
                                http_method = ""
                                method_source_kind = "DYNAMIC"

            if url_arg_node is not None:
                url_trace = resolve_js_url_expr(
                    url_arg_node, src, bindings, max_depth=max_resolution_depth
                )
                if wrapper_def is not None:
                    w_tail = (
                        url_trace.resolved_path
                        if url_trace.resolved_path != "<dynamic>"
                        else ""
                    )
                    if w_tail:
                        base_p = wrapper_def.url_base_prefix.rstrip("/")
                        composed_w = f"{base_p}/{w_tail.lstrip('/')}"
                        comp_p, comp_q = _normalize_endpoint_from_url(composed_w)
                        is_tpl = url_trace.interpolated or ("{" in comp_p)
                        w_tag = (
                            f"wrapper:{wrapper_def.fn_name}@L{wrapper_def.declaration_line}"
                        )
                        url_trace = url_trace.__class__(
                            resolved_url=composed_w,
                            resolved_path=comp_p,
                            path_vars=url_trace.path_vars,
                            query_keys=sorted(set(url_trace.query_keys + comp_q)),
                            interpolated=is_tpl,
                            base_url_provenance="CLIENT_BASE_URL",
                            ambiguity_status="TEMPLATE" if is_tpl else "EXACT",
                            variable_chain=[w_tag, *url_trace.variable_chain],
                            resolution_depth=url_trace.resolution_depth + 1,
                            limitations=url_trace.limitations,
                            evidence_refs=url_trace.evidence_refs,
                        )
                elif parts[0] in client_bases:
                    url_trace = apply_client_base_url(
                        url_trace,
                        parts[0],
                        client_bases,
                        src,
                        bindings,
                        language=out_lang,
                        max_depth=max_resolution_depth,
                    )

                if url_trace.ambiguity_status in ("EXACT", "TEMPLATE") and url_trace.resolved_path:
                    raw_tpl = url_trace.resolved_path
                    parts_space = raw_tpl.strip().split(" ", 1)
                    if (
                        len(parts_space) == 2
                        and not parts_space[0].startswith("/")
                        and (
                            parts_space[0].upper()
                            in {"GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS", "TRACE"}
                            or parts_space[0].isalpha()
                        )
                    ):
                        http_method = parts_space[0].upper()
                        method_source_kind = "EXACT"
                        raw_tpl = parts_space[1]
                    endpoint = raw_tpl
                    path_params = list(url_trace.path_vars)
                    query_params.extend(url_trace.query_keys)
                    path_interp = url_trace.interpolated or ("{" in endpoint)
                    if url_trace.variable_chain or url_trace.base_url_provenance in (
                        "STATIC_CONSTANT",
                        "CLIENT_BASE_URL",
                    ):
                        reason = (
                            "Bounded JS/TS variable/base-URL chain resolved statically: "
                            + " -> ".join(
                                url_trace.variable_chain or [url_trace.base_url_provenance]
                            )
                        )
                    else:
                        reason = (
                            "Literal or template URL resolved statically"
                            if not path_interp
                            else "Template literal endpoint resolved statically"
                        )
                else:
                    endpoint = (
                        url_trace.resolved_path
                        if (
                            url_trace.resolved_path
                            and url_trace.resolved_path != "<dynamic>"
                            and (
                                url_trace.ambiguity_status == "ENV_DEPENDENT"
                                or "{" in url_trace.resolved_path
                            )
                        )
                        else "<dynamic>"
                    )
                    query_params.extend(url_trace.query_keys)
                    reason = (
                        "; ".join(url_trace.limitations)
                        if url_trace.limitations
                        else "Dynamic URL argument could not be resolved statically"
                    )
            else:
                endpoint = "<dynamic>"
                reason = "Missing or dynamic URL argument could not be resolved statically"

        # Inspect options/payload arguments (inline or constant-propagated variable object)
        second_opts = (
            _resolve_js_options_object(pos_args[1], node, src, bindings)
            if len(pos_args) >= 2
            else None
        )
        if is_fetch and len(pos_args) >= 2 and second_opts is None:
            http_method = ""
            method_source_kind = "DYNAMIC"
        elif (
            len(pos_args) >= 2
            and method_attr == "request"
            and second_opts is None
            and method_source_kind == "MISSING"
        ):
            method_source_kind = "DYNAMIC"

        if second_opts is not None:
            resolved_opts_obj = resolved_opts_obj or second_opts

        for arg in pos_args[1:]:
            opt_arg = _resolve_js_options_object(arg, node, src, bindings) or arg
            if opt_arg.type == "object":
                obj_keys = _extract_object_keys_js(opt_arg, src)
                for child in opt_arg.children:
                    if (
                        child.type == "spread_element"
                        and is_fetch
                        and method_source_kind == "DEFAULTED"
                    ):
                        http_method = ""
                        method_source_kind = "DYNAMIC"
                    elif child.type == "pair":
                        k = _node_text(child.child_by_field_name("key"), src).strip("\"'")
                        v = child.child_by_field_name("value")
                        if k == "method" and v is not None and not is_unsupported_client:
                            m_txt, _, m_interp = _extract_js_string_template(v, src)
                            if m_txt and not m_interp:
                                http_method = m_txt.upper()
                                method_source_kind = "EXACT"
                            else:
                                http_method = ""
                                method_source_kind = "DYNAMIC"
                        elif k == "params" and v is not None and v.type == "object":
                            query_params.extend(_extract_object_keys_js(v, src))
                        elif k == "body" and v is not None:
                            body_text = _node_text(v, src)
                            if v.type == "call_expression" and "JSON.stringify" in body_text:
                                inner_args = v.child_by_field_name("arguments")
                                if inner_args:
                                    for ic in inner_args.children:
                                        if ic.type == "object":
                                            body_fields.extend(_extract_object_keys_js(ic, src))
                            elif v.type == "object":
                                body_fields.extend(_extract_object_keys_js(v, src))
                if (
                    not is_fetch
                    and method_attr in {"post", "put", "patch"}
                    and "params" not in obj_keys
                    and "headers" not in obj_keys
                ):
                    body_fields.extend(obj_keys)
                    direct_body_obj = opt_arg
                elif is_sdk:
                    body_fields.extend(obj_keys)

        force_dynamic = url_trace is not None and url_trace.ambiguity_status in (
            "ENV_DEPENDENT",
            "UNKNOWN_HELPER",
            "CONDITIONAL_BRANCH",
            "CYCLE_DETECTED",
            "DEPTH_EXCEEDED",
            "DYNAMIC_URL",
        )
        final_method, op_id, m_conf, p_conf, is_ambig, status, reason_ov = (
            _build_http_operation_fields(
                is_sdk=(is_sdk and method_attr not in _HTTP_VERBS and method_attr != "request"),
                raw_method=http_method,
                method_source_kind=method_source_kind,
                endpoint="<dynamic>" if force_dynamic and endpoint == "<dynamic>" else endpoint,
                path_interpolated=path_interp,
            )
        )
        if force_dynamic and not (
            is_sdk and method_attr not in _HTTP_VERBS and method_attr != "request"
        ):
            op_id = None
            p_conf = "DYNAMIC"
            is_ambig = True
            if status != ReferenceStatus.ANALYSIS_UNSUPPORTED:
                status = ReferenceStatus.POSSIBLE_REFERENCE
        if is_unsupported_client:
            op_id = None
            m_conf = "UNSUPPORTED"
            status = ReferenceStatus.ANALYSIS_UNSUPPORTED
            is_ambig = True
            reason = f"Unsupported JS/TS HTTP client library '{parts[0]}' requires manual review"
        if reason_ov and not force_dynamic and not is_unsupported_client:
            reason = reason_ov

        s_line = node.start_point[0] + 1
        e_line = node.end_point[0] + 1
        scope = _enclosing_scope(
            node,
            ("function_declaration", "arrow_function", "method_definition", "program"),
        )
        resp_fields = _extract_js_response_fields(scope, src, s_line)
        excerpt = "\n".join(lines[s_line - 1 : e_line])
        rid = hashlib.sha256(
            f"{file_path}:{s_line}:{endpoint}:{final_method}".encode()
        ).hexdigest()[:12]

        url_expr_text = _node_text(url_arg_node, src) if url_arg_node is not None else ""
        op_key_str = op_id.canonical_key if op_id is not None else ""
        req_expr = build_resolved_request_model(
            language=out_lang,
            file_path=file_path,
            start_line=s_line,
            end_line=e_line,
            http_method=final_method,
            method_confidence=m_conf,
            url_expression=url_expr_text,
            trace=url_trace,
            client_library=parts[0],
            excerpt=excerpt,
            operation_identity=op_id,
        )
        resolved_reqs.append(req_expr)

        url_qkeys = url_trace.query_keys if url_trace is not None else []
        param_usages = extract_js_request_params(
            file_path=file_path,
            start_line=s_line,
            end_line=e_line,
            excerpt=excerpt,
            src=src,
            options_node=resolved_opts_obj,
            direct_data_node=direct_body_obj,
            path_params=sorted(set(path_params)),
            url_query_params=url_qkeys,
            op_key=op_key_str,
        )
        all_param_usages.extend(param_usages)

        refs.append(
            ConsumerReference(
                ref_id=f"ref-{rid}",
                language=out_lang,
                file_path=file_path,
                start_line=s_line,
                end_line=e_line,
                excerpt=excerpt,
                http_method=final_method,
                endpoint_candidate=endpoint,
                operation_identity=op_id,
                method_confidence=m_conf,  # type: ignore[arg-type]
                path_confidence=p_conf,  # type: ignore[arg-type]
                is_ambiguous=is_ambig,
                path_params=sorted(set(path_params)),
                query_params=sorted(set(query_params)),
                request_body_fields=sorted(set(body_fields)),
                response_fields=resp_fields,
                client_library=parts[0],
                status=status,
                reason=reason,
                resolved_request=req_expr,
                request_params_supplied=param_usages,
            )
        )
    return refs, resolved_reqs, all_param_usages


def extract_semantic_consumer_artifacts(
    source_text: str,
    *,
    file_path: str,
    language: str,
    max_ast_nodes: int = 25_000,
    max_ast_depth: int = 128,
    max_resolution_depth: int = 8,
    resolve_wrappers: bool = False,
    extra_sdk_names: frozenset[str] = frozenset(),
) -> tuple[
    list[ConsumerReference],
    list[ResolvedRequestExpression],
    list[ResponsePropertyUsage],
    list[RequestParameterUsage],
    list[str],
]:
    """Parse source text safely and extract references + request/response/param semantics."""
    if language not in _LANG_PARSERS:
        return [], [], [], [], []
    parser = _LANG_PARSERS[language]
    src_bytes = source_text.encode("utf-8", errors="replace")
    tree = parser.parse(src_bytes)
    warnings_out: list[str] = []

    if language == "python":
        refs, reqs, params = _parse_python_calls(
            tree,
            src_bytes,
            file_path,
            max_ast_nodes=max_ast_nodes,
            max_ast_depth=max_ast_depth,
            max_resolution_depth=max_resolution_depth,
            warnings_out=warnings_out,
            resolve_wrappers=resolve_wrappers,
            extra_sdk_names=extra_sdk_names,
        )
    else:
        refs, reqs, params = _parse_js_ts_calls(
            tree,
            src_bytes,
            file_path,
            language,
            max_ast_nodes=max_ast_nodes,
            max_ast_depth=max_ast_depth,
            max_resolution_depth=max_resolution_depth,
            warnings_out=warnings_out,
            resolve_wrappers=resolve_wrappers,
            extra_sdk_names=extra_sdk_names,
        )

    op_by_line = {
        ref.start_line: ref.operation_identity.canonical_key
        for ref in refs
        if ref.operation_identity is not None
    }
    resp_usages = extract_response_usages_from_source(
        source_text,
        file_path=file_path,
        language=supported_language_name(language),
        operation_by_line=op_by_line,
        max_ast_nodes=max_ast_nodes,
        max_ast_depth=max_ast_depth,
        max_resolution_depth=max_resolution_depth,
    )

    # Attach operation-matched response usages onto matching ConsumerReference entries
    enriched_refs: list[ConsumerReference] = []
    for ref in refs:
        op_k = ref.operation_identity.canonical_key if ref.operation_identity is not None else ""
        if op_k:
            matched_resp = [u for u in resp_usages if u.operation_key == op_k]
            merged_resp_fields = sorted(
                set(ref.response_fields)
                | {
                    u.property_path
                    for u in matched_resp
                    if u.actually_consumed and u.property_path != "<none>"
                }
            )
            enriched_refs.append(
                ref.model_copy(
                    update={
                        "response_usages": matched_resp,
                        "response_fields": merged_resp_fields,
                    }
                )
            )
        else:
            enriched_refs.append(ref)

    return enriched_refs, reqs, resp_usages, params, warnings_out


def extract_references_from_source(
    source_text: str,
    *,
    file_path: str,
    language: str,
    resolve_wrappers: bool = False,
    extra_sdk_names: frozenset[str] = frozenset(),
) -> list[ConsumerReference]:
    """Parse source text with Tree-sitter (zero execution) and extract client references."""
    refs, _, _, _, _ = extract_semantic_consumer_artifacts(
        source_text,
        file_path=file_path,
        language=language,
        resolve_wrappers=resolve_wrappers,
        extra_sdk_names=extra_sdk_names,
    )
    return refs
