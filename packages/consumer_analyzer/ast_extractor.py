"""Static Tree-sitter AST extraction for Python, TypeScript, and JavaScript HTTP clients."""

from __future__ import annotations

import hashlib
import re
from typing import Any
from urllib.parse import parse_qs, urlparse

import tree_sitter
import tree_sitter_javascript
import tree_sitter_python
import tree_sitter_typescript
from tree_sitter import Node

from packages.contracts.normalizer import (
    is_placeholder_only_path,
    normalize_http_method,
    try_build_operation_identity,
)
from packages.domain.models import ConsumerReference, OperationIdentity, ReferenceStatus

_LANG_PARSERS: dict[str, tree_sitter.Parser] = {
    "python": tree_sitter.Parser(tree_sitter.Language(tree_sitter_python.language())),
    "typescript": tree_sitter.Parser(
        tree_sitter.Language(tree_sitter_typescript.language_typescript())
    ),
    "tsx": tree_sitter.Parser(tree_sitter.Language(tree_sitter_typescript.language_tsx())),
    "javascript": tree_sitter.Parser(tree_sitter.Language(tree_sitter_javascript.language())),
}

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


def _node_text(node: Node | None, src: bytes) -> str:
    if node is None:
        return ""
    return src[node.start_byte : node.end_byte].decode("utf-8", errors="replace")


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
    elif endpoint == "<dynamic>" or not endpoint.startswith("/") or is_placeholder_only_path(
        endpoint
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
    tree: tree_sitter.Tree, src: bytes, file_path: str
) -> list[ConsumerReference]:
    lines = src.decode("utf-8", errors="replace").splitlines()
    var_env = _collect_python_var_strings(tree.root_node, src)
    refs: list[ConsumerReference] = []

    for node in _walk_nodes(tree.root_node):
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
        root_name = parts[0].lower()
        method_attr = parts[-1].lower()

        is_http_call = method_attr in _HTTP_VERBS or (
            method_attr == "request" and root_name in _HTTP_CLIENT_NAMES
        )
        is_sdk_call = root_name in _SDK_NAMES and len(parts) >= 2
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
        method_source_kind = "EXACT" if method_attr in _HTTP_VERBS else "MISSING"
        url_node: Node | None = None
        if method_attr == "request" and len(pos_args) >= 2 and "method" not in kw_args:
            m_txt, _, m_interp = _extract_python_string_template(pos_args[0], src)
            if m_txt and not m_interp:
                http_method = m_txt.upper()
                method_source_kind = "EXACT"
            else:
                http_method = ""
                method_source_kind = "DYNAMIC"
            url_node = pos_args[1]
        elif "url" in kw_args:
            url_node = kw_args["url"]
        elif pos_args:
            url_node = pos_args[0]

        if "method" in kw_args:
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

        if is_sdk_call and method_attr not in _HTTP_VERBS:
            endpoint = f"sdk://{'.'.join(parts)}"
            http_method = http_method or "SDK_CALL"
            reason = f"Direct {root_name} SDK method call"
        elif url_node is not None:
            raw_tpl, pvars, interp = _extract_python_string_template(url_node, src)
            if not raw_tpl and url_node.type == "identifier":
                vname = _node_text(url_node, src)
                if vname in var_env:
                    raw_tpl, pvars, interp = var_env[vname]
            if raw_tpl:
                _, stripped_vars = _strip_leading_base_var(raw_tpl.strip().strip("\"'`"))
                endpoint, qkeys = _normalize_endpoint_from_url(raw_tpl)
                filtered_pvars = [v for v in pvars if v not in stripped_vars]
                path_params = sorted(set(filtered_pvars + _PATH_PLACEHOLDER_RE.findall(endpoint)))
                query_params.extend(qkeys)
                path_interp = interp
                reason = (
                    "Literal or template URL resolved statically"
                    if not interp
                    else "F-string endpoint template resolved statically"
                )
            else:
                endpoint = "<dynamic>"
                reason = "Dynamic URL expression could not be resolved statically"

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
                    for sub in _walk_nodes(arg_node):
                        if sub.type in ("dictionary", "call"):
                            body_fields.extend(_extract_dict_keys_python(sub, src))
        if is_sdk_call and kw_args:
            body_fields.extend(sorted(kw_args.keys()))

        final_method, op_id, m_conf, p_conf, is_ambig, status, reason_ov = (
            _build_http_operation_fields(
                is_sdk=(is_sdk_call and method_attr not in _HTTP_VERBS),
                raw_method=http_method,
                method_source_kind=method_source_kind,
                endpoint=endpoint,
                path_interpolated=path_interp,
            )
        )
        if reason_ov:
            reason = reason_ov
        s_line = node.start_point[0] + 1
        e_line = node.end_point[0] + 1
        scope = _enclosing_scope(node, ("function_definition", "module"))
        resp_fields = _extract_python_response_fields(scope, src, s_line)
        excerpt = "\n".join(lines[s_line - 1 : e_line])
        rid = hashlib.sha256(
            f"{file_path}:{s_line}:{endpoint}:{final_method}".encode()
        ).hexdigest()[:12]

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
            )
        )
    return refs


def _parse_js_ts_calls(
    tree: tree_sitter.Tree,
    src: bytes,
    file_path: str,
    language: str,
) -> list[ConsumerReference]:
    lines = src.decode("utf-8", errors="replace").splitlines()
    var_env = _collect_js_var_strings(tree.root_node, src)
    refs: list[ConsumerReference] = []
    out_lang: Any = "typescript" if language in ("typescript", "tsx") else "javascript"

    for node in _walk_nodes(tree.root_node):
        if node.type != "call_expression":
            continue
        fn_node = node.child_by_field_name("function")
        args_node = node.child_by_field_name("arguments")
        if fn_node is None or args_node is None:
            continue

        fn_text = _node_text(fn_node, src)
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
        root_name = parts[0].lower()
        method_attr = parts[-1].lower()
        is_fetch = fn_text == "fetch" or method_attr == "fetch"
        is_direct_request_cfg = fn_text in ("axios", "ky", "got")
        is_http = (
            is_fetch
            or is_direct_request_cfg
            or method_attr in _HTTP_VERBS
            or (method_attr == "request" and root_name in _HTTP_CLIENT_NAMES)
        )
        is_sdk = root_name in _SDK_NAMES and len(parts) >= 2
        if not (is_http or is_sdk):
            continue

        pos_args = [c for c in args_node.children if c.type not in ("(", ")", ",")]
        if method_attr in _HTTP_VERBS:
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

        if is_sdk and method_attr not in _HTTP_VERBS and method_attr != "request":
            endpoint = f"sdk://{'.'.join(parts)}"
            http_method = "SDK_CALL"
            reason = f"Direct {root_name} SDK call"
        else:
            # Handle axios({ url: ..., method: ... }) / axios.request({ url: ..., method: ... })
            if (
                (is_direct_request_cfg or method_attr == "request")
                and pos_args
                and pos_args[0].type == "object"
            ):
                url_arg_node = None
                for child in pos_args[0].children:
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
                        if method_source_kind == "MISSING":
                            method_source_kind = "DYNAMIC"

            if url_arg_node is not None:
                raw_tpl, pvars, interp = _extract_js_string_template(url_arg_node, src)
                if not raw_tpl and url_arg_node.type == "identifier":
                    vname = _node_text(url_arg_node, src)
                    if vname in var_env:
                        raw_tpl, pvars, interp = var_env[vname]

                if raw_tpl:
                    parts_space = raw_tpl.strip().split(" ", 1)
                    if (
                        len(parts_space) == 2
                        and not parts_space[0].startswith("/")
                        and (
                            parts_space[0].upper()
                            in {
                                "GET",
                                "POST",
                                "PUT",
                                "DELETE",
                                "PATCH",
                                "HEAD",
                                "OPTIONS",
                                "TRACE",
                            }
                            or parts_space[0].isalpha()
                        )
                    ):
                        http_method = parts_space[0].upper()
                        method_source_kind = "EXACT"
                        raw_tpl = parts_space[1]
                    _, stripped_vars = _strip_leading_base_var(raw_tpl.strip().strip("\"'`"))
                    endpoint, qkeys = _normalize_endpoint_from_url(raw_tpl)
                    filtered_pvars = [v for v in pvars if v not in stripped_vars]
                    all_pvars = filtered_pvars + _PATH_PLACEHOLDER_RE.findall(endpoint)
                    path_params = sorted(set(all_pvars))
                    query_params.extend(qkeys)
                    path_interp = interp
                    reason = (
                        "Literal or template URL resolved statically"
                        if not interp
                        else "Template literal endpoint resolved statically"
                    )
                else:
                    endpoint = "<dynamic>"
                    reason = "Dynamic URL argument could not be resolved statically"
            else:
                endpoint = "<dynamic>"
                reason = "Missing or dynamic URL argument could not be resolved statically"

        # Inspect options/payload arguments (2nd/3rd arg objects or dynamic init expressions)
        if is_fetch and len(pos_args) >= 2 and pos_args[1].type != "object":
            http_method = ""
            method_source_kind = "DYNAMIC"
        elif (
            len(pos_args) >= 2
            and method_attr == "request"
            and pos_args[1].type != "object"
            and method_source_kind == "MISSING"
        ):
            method_source_kind = "DYNAMIC"

        for arg in pos_args[1:]:
            if arg.type == "object":
                obj_keys = _extract_object_keys_js(arg, src)
                for child in arg.children:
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
                        if k == "method" and v is not None:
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
                elif is_sdk:
                    body_fields.extend(obj_keys)

        final_method, op_id, m_conf, p_conf, is_ambig, status, reason_ov = (
            _build_http_operation_fields(
                is_sdk=(is_sdk and method_attr not in _HTTP_VERBS and method_attr != "request"),
                raw_method=http_method,
                method_source_kind=method_source_kind,
                endpoint=endpoint,
                path_interpolated=path_interp,
            )
        )
        if reason_ov:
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
            )
        )
    return refs


def extract_references_from_source(
    source_text: str,
    *,
    file_path: str,
    language: str,
) -> list[ConsumerReference]:
    """Parse source text with Tree-sitter (zero execution) and extract client references."""
    if language not in _LANG_PARSERS:
        return []
    parser = _LANG_PARSERS[language]
    src_bytes = source_text.encode("utf-8", errors="replace")
    tree = parser.parse(src_bytes)
    if language == "python":
        return _parse_python_calls(tree, src_bytes, file_path)
    return _parse_js_ts_calls(tree, src_bytes, file_path, language)
