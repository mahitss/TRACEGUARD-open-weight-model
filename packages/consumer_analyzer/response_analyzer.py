"""Bounded static response-property usage analyzer for Python, TypeScript, and JavaScript (H-02)."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass

from tree_sitter import Node

from packages.consumer_analyzer.ast_utils import (
    LANG_PARSERS,
    LanguageName,
    enclosing_scope,
    node_text,
    unquote_string_literal,
    walk_bounded_nodes,
)
from packages.domain.models import (
    ResponseAccessKind,
    ResponsePropertyUsage,
    SemanticConfidenceLevel,
)

_SKIP_PROP_NAMES = frozenset(
    {
        "json",
        "text",
        "content",
        "status",
        "status_code",
        "ok",
        "headers",
        "raise_for_status",
        "then",
        "catch",
        "finally",
        "get",
        "items",
        "keys",
        "values",
        "hasOwnProperty",
        "hasOwn",
    }
)


@dataclass
class ResponseBinding:
    """Tracked provenance of a response or parsed JSON variable."""

    var_name: str
    origin_kind: str  # "http_response" | "json_payload" | "alias"
    provenance_chain: str
    operation_key: str
    def_line: int
    scope: Node


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _usage_id(file_path: str, line: int, var_name: str, prop: str, kind: str) -> str:
    raw = f"{file_path}:{line}:{var_name}:{prop}:{kind}"
    return f"resp-{hashlib.sha256(raw.encode('utf-8')).hexdigest()[:12]}"


def _find_http_line_for_expr(node: Node, op_by_line: dict[int, str]) -> tuple[bool, bool, str]:
    """Check whether an expression embeds an HTTP client call mapped in op_by_line."""
    text_call = False
    is_json_call = False
    op_key = ""
    nodes, _, _ = walk_bounded_nodes(node, max_nodes=250, max_depth=32)
    for n in nodes:
        if n.type in ("call", "call_expression"):
            ln = n.start_point[0] + 1
            if ln in op_by_line:
                text_call = True
                op_key = op_by_line[ln]
            fn_n = n.child_by_field_name("function")
            if fn_n is not None and fn_n.type in ("attribute", "member_expression"):
                attr_n = fn_n.child_by_field_name("attribute") or fn_n.child_by_field_name(
                    "property"
                )
                if attr_n is not None and node_text(attr_n, b"").strip() == "":
                    pass
    return text_call, is_json_call, op_key


def _expr_has_json_call(node: Node, src: bytes) -> bool:
    nodes, _, _ = walk_bounded_nodes(node, max_nodes=250, max_depth=32)
    for n in nodes:
        if n.type in ("call", "call_expression"):
            fn_n = n.child_by_field_name("function")
            if fn_n is not None and fn_n.type in ("attribute", "member_expression"):
                attr_n = fn_n.child_by_field_name("attribute") or fn_n.child_by_field_name(
                    "property"
                )
                if attr_n is not None and node_text(attr_n, src) == "json":
                    return True
    return False


def _expr_references_op(node: Node, src: bytes, op_by_line: dict[int, str]) -> str:
    nodes, _, _ = walk_bounded_nodes(node, max_nodes=250, max_depth=32)
    for n in nodes:
        if n.type in ("call", "call_expression"):
            ln = n.start_point[0] + 1
            if ln in op_by_line:
                return op_by_line[ln]
    return ""


def _resolve_root_binding(
    expr: Node,
    src: bytes,
    bindings: dict[str, ResponseBinding],
) -> ResponseBinding | None:
    if expr.type == "identifier":
        return bindings.get(node_text(expr, src))
    if expr.type == "await":
        named = [c for c in expr.children if c.is_named]
        if named:
            return _resolve_root_binding(named[0], src, bindings)
    if expr.type == "await_expression":
        named = [c for c in expr.children if c.is_named]
        if named:
            return _resolve_root_binding(named[0], src, bindings)
    if expr.type in ("parenthesized_expression",):
        named = [c for c in expr.children if c.is_named]
        if named:
            return _resolve_root_binding(named[0], src, bindings)
    return None


def _python_dotted_chain(node: Node, src: bytes) -> tuple[str, list[str], bool]:
    """Unwind a.b.c or a['b']['c'] returning (root_ident, property_parts, has_dynamic_key)."""
    parts: list[str] = []
    cur: Node | None = node
    has_dyn = False
    while cur is not None:
        if cur.type == "attribute":
            attr = cur.child_by_field_name("attribute")
            obj = cur.child_by_field_name("object")
            if attr is None or obj is None:
                break
            aname = node_text(attr, src)
            if aname not in _SKIP_PROP_NAMES:
                parts.append(aname)
            cur = obj
        elif cur.type == "subscript":
            val = cur.child_by_field_name("value")
            sub = cur.child_by_field_name("subscript")
            if val is None or sub is None:
                break
            if sub.type == "string":
                key = unquote_string_literal(node_text(sub, src))
                if key:
                    parts.append(key)
            else:
                has_dyn = True
                parts.append(f"[{node_text(sub, src)}]")
            cur = val
        elif cur.type == "identifier":
            return node_text(cur, src), list(reversed(parts)), has_dyn
        elif cur.type in ("parenthesized_expression", "await"):
            named = [c for c in cur.children if c.is_named]
            cur = named[0] if named else None
        else:
            break
    return "", [], has_dyn


def _analyze_python_responses(
    root: Node,
    src: bytes,
    *,
    file_path: str,
    op_by_line: dict[int, str],
    max_nodes: int,
    max_depth: int,
    max_resolution_depth: int,
) -> list[ResponsePropertyUsage]:
    lines = src.decode("utf-8", errors="replace").splitlines()
    content_sha = _sha256_text(src.decode("utf-8", errors="replace"))
    nodes, _, _ = walk_bounded_nodes(root, max_nodes=max_nodes, max_depth=max_depth)

    bindings: dict[str, ResponseBinding] = {}
    type_only_lines: set[int] = set()
    # Mark TypedDict / dataclass / type annotation lines so static type definitions stay TYPE_ONLY
    for n in nodes:
        if n.type == "class_definition":
            supers = node_text(n.child_by_field_name("superclasses"), src)
            if "TypedDict" in supers or "Protocol" in supers or "BaseModel" in supers:
                for ln in range(n.start_point[0] + 1, n.end_point[0] + 2):
                    type_only_lines.add(ln)

    # First pass (bounded alias depth): collect HTTP response & JSON bindings + aliases
    for _ in range(min(max_resolution_depth, 4)):
        changed = False
        for n in nodes:
            if n.type != "assignment":
                continue
            left = n.child_by_field_name("left")
            right = n.child_by_field_name("right")
            if left is None or right is None or left.type != "identifier":
                continue
            vname = node_text(left, src)
            if vname in bindings:
                continue
            scope = enclosing_scope(n, ("function_definition", "module"))
            op_key = _expr_references_op(right, src, op_by_line)
            has_json = _expr_has_json_call(right, src)
            if op_key:
                bindings[vname] = ResponseBinding(
                    var_name=vname,
                    origin_kind="json_payload" if has_json else "http_response",
                    provenance_chain=f"{op_key}->{vname}",
                    operation_key=op_key,
                    def_line=n.start_point[0] + 1,
                    scope=scope,
                )
                changed = True
                continue
            # Check resp.json() where resp is already tracked
            if right.type == "call":
                fn = right.child_by_field_name("function")
                if fn is not None and fn.type == "attribute":
                    attr = node_text(fn.child_by_field_name("attribute"), src)
                    obj = fn.child_by_field_name("object")
                    if attr == "json" and obj is not None:
                        base_b = _resolve_root_binding(obj, src, bindings)
                        if base_b is not None:
                            bindings[vname] = ResponseBinding(
                                var_name=vname,
                                origin_kind="json_payload",
                                provenance_chain=f"{base_b.provenance_chain}->json()->{vname}",
                                operation_key=base_b.operation_key,
                                def_line=n.start_point[0] + 1,
                                scope=scope,
                            )
                            changed = True
                            continue
            # Alias propagation: alias = payload
            alias_b = _resolve_root_binding(right, src, bindings)
            if alias_b is not None and right.type in (
                "identifier",
                "await",
                "parenthesized_expression",
            ):
                bindings[vname] = ResponseBinding(
                    var_name=vname,
                    origin_kind="alias",
                    provenance_chain=f"alias:{alias_b.provenance_chain}->{vname}",
                    operation_key=alias_b.operation_key,
                    def_line=n.start_point[0] + 1,
                    scope=scope,
                )
                changed = True
        if not changed:
            break

    # Pre-collect existence checks (`"prop" in var` / `hasattr(var, "prop")`)
    existence_guarded: dict[tuple[str, str], int] = {}
    usages: list[ResponsePropertyUsage] = []
    consumed_vars: set[str] = set()
    seen_keys: set[tuple[int, str, str, str]] = set()

    def _record(
        *,
        line_start: int,
        line_end: int,
        var_name: str,
        provenance: str,
        op_key: str,
        prop_path: str,
        kind: ResponseAccessKind,
        null_ok: bool,
        parent_ok: bool,
        consumed: bool,
        conf: SemanticConfidenceLevel,
        limitations: list[str] | None = None,
    ) -> None:
        dedup = (line_start, var_name, prop_path, kind.value)
        if dedup in seen_keys:
            return
        seen_keys.add(dedup)
        excerpt = "\n".join(lines[max(0, line_start - 1) : max(line_start, line_end)])
        usages.append(
            ResponsePropertyUsage(
                usage_id=_usage_id(file_path, line_start, var_name, prop_path, kind.value),
                file_path=file_path,
                start_line=line_start,
                end_line=line_end,
                language="python",
                response_variable=var_name,
                variable_provenance=provenance,
                operation_key=op_key,
                property_path=prop_path,
                access_kind=kind,
                nullability_handled=null_ok,
                optional_parent_handled=parent_ok,
                actually_consumed=consumed,
                confidence=conf,
                supporting_excerpt=excerpt,
                content_sha256=content_sha,
                resolution_limitations=limitations or [],
            )
        )

    for n in nodes:
        ln = n.start_point[0] + 1
        if ln in type_only_lines:
            continue
        if n.type == "comparison_operator":
            c_children = list(n.children)
            text_all = node_text(n, src)
            if " in " in text_all and len(c_children) >= 3:
                left_c = c_children[0]
                right_c = c_children[-1]
                if left_c.type == "string":
                    prop = unquote_string_literal(node_text(left_c, src))
                    b = _resolve_root_binding(right_c, src, bindings)
                    if b is not None and prop:
                        consumed_vars.add(b.var_name)
                        existence_guarded[(b.var_name, prop)] = ln
                        _record(
                            line_start=ln,
                            line_end=n.end_point[0] + 1,
                            var_name=b.var_name,
                            provenance=b.provenance_chain,
                            op_key=b.operation_key,
                            prop_path=prop,
                            kind=ResponseAccessKind.EXISTENCE_CHECK,
                            null_ok=True,
                            parent_ok=True,
                            consumed=True,
                            conf=SemanticConfidenceLevel.CONFIRMED,
                        )
        elif n.type == "call":
            fn_n = n.child_by_field_name("function")
            args_n = n.child_by_field_name("arguments")
            if fn_n is not None and node_text(fn_n, src) == "hasattr" and args_n is not None:
                pargs = [c for c in args_n.children if c.type not in ("(", ")", ",")]
                if len(pargs) >= 2 and pargs[1].type == "string":
                    b = _resolve_root_binding(pargs[0], src, bindings)
                    prop = unquote_string_literal(node_text(pargs[1], src))
                    if b is not None and prop:
                        consumed_vars.add(b.var_name)
                        existence_guarded[(b.var_name, prop)] = ln
                        _record(
                            line_start=ln,
                            line_end=n.end_point[0] + 1,
                            var_name=b.var_name,
                            provenance=b.provenance_chain,
                            op_key=b.operation_key,
                            prop_path=prop,
                            kind=ResponseAccessKind.EXISTENCE_CHECK,
                            null_ok=True,
                            parent_ok=True,
                            consumed=True,
                            conf=SemanticConfidenceLevel.CONFIRMED,
                        )

    # Walk read accesses (only outermost subscript/attribute chains to avoid double counting)
    for n in nodes:
        ln = n.start_point[0] + 1
        if ln in type_only_lines:
            continue
        if n.type == "call":
            fn_n = n.child_by_field_name("function")
            args_n = n.child_by_field_name("arguments")
            if fn_n is not None and fn_n.type == "attribute" and args_n is not None:
                attr_n = fn_n.child_by_field_name("attribute")
                obj_n = fn_n.child_by_field_name("object")
                if attr_n is not None and obj_n is not None and node_text(attr_n, src) == "get":
                    b = _resolve_root_binding(obj_n, src, bindings)
                    if b is not None:
                        pargs = [c for c in args_n.children if c.type not in ("(", ")", ",")]
                        if pargs and pargs[0].type == "string":
                            prop = unquote_string_literal(node_text(pargs[0], src))
                            if prop:
                                consumed_vars.add(b.var_name)
                                _record(
                                    line_start=ln,
                                    line_end=n.end_point[0] + 1,
                                    var_name=b.var_name,
                                    provenance=b.provenance_chain,
                                    op_key=b.operation_key,
                                    prop_path=prop,
                                    kind=ResponseAccessKind.DICT_GET,
                                    null_ok=True,
                                    parent_ok=True,
                                    consumed=True,
                                    conf=SemanticConfidenceLevel.CONFIRMED,
                                )
        if n.type in ("subscript", "attribute"):
            # Skip non-outermost members of a chained expression like a["b"]["c"] or a.b.c
            if n.parent is not None and n.parent.type in ("subscript", "attribute"):
                p_obj = n.parent.child_by_field_name("value") or n.parent.child_by_field_name(
                    "object"
                )
                if p_obj == n:
                    continue
            # Skip LHS of assignment or .get(...) callee (already handled)
            if (
                n.parent is not None
                and n.parent.type == "call"
                and n.parent.child_by_field_name("function") == n
            ):
                if (
                    n.type == "attribute"
                    and node_text(n.child_by_field_name("attribute"), src) in _SKIP_PROP_NAMES
                ):
                    continue
            root_var, parts, has_dyn = _python_dotted_chain(n, src)
            if not parts:
                continue
            b = bindings.get(root_var)
            inline_op = ""
            prov_str = ""
            if b is None:
                # Inline chained call: requests.get("/v1/rates").json()["carrier_code"]
                cur_base: Node | None = n
                while cur_base is not None and cur_base.type in ("subscript", "attribute"):
                    cur_base = cur_base.child_by_field_name(
                        "value"
                    ) or cur_base.child_by_field_name("object")
                if (
                    cur_base is not None
                    and cur_base.type == "call"
                    and _expr_has_json_call(cur_base, src)
                ):
                    inline_op = _expr_references_op(cur_base, src, op_by_line)
                    if inline_op:
                        prov_str = f"{inline_op}->inline_json"
                        root_var = "<inline_json>"
            else:
                if ln <= b.def_line:
                    continue
                consumed_vars.add(b.var_name)
                inline_op = b.operation_key
                prov_str = b.provenance_chain

            if not inline_op and not prov_str:
                continue

            prop_path = ".".join(parts)
            is_guarded = (root_var, parts[0]) in existence_guarded or (
                root_var,
                prop_path,
            ) in existence_guarded
            if has_dyn:
                _record(
                    line_start=ln,
                    line_end=n.end_point[0] + 1,
                    var_name=root_var,
                    provenance=prov_str,
                    op_key=inline_op,
                    prop_path=prop_path,
                    kind=ResponseAccessKind.DYNAMIC_INDEX,
                    null_ok=False,
                    parent_ok=False,
                    consumed=True,
                    conf=SemanticConfidenceLevel.UNCERTAIN,
                    limitations=["Dynamic dictionary subscript key cannot be statically resolved"],
                )
            elif len(parts) > 1:
                kind = (
                    ResponseAccessKind.ALIASED_ACCESS
                    if (b is not None and b.origin_kind == "alias" and n.type == "attribute")
                    else ResponseAccessKind.NESTED_ACCESS
                )
                _record(
                    line_start=ln,
                    line_end=n.end_point[0] + 1,
                    var_name=root_var,
                    provenance=prov_str,
                    op_key=inline_op,
                    prop_path=prop_path,
                    kind=kind,
                    null_ok=is_guarded,
                    parent_ok=is_guarded,
                    consumed=True,
                    conf=SemanticConfidenceLevel.CONFIRMED,
                )
            else:
                kind = (
                    ResponseAccessKind.DICT_INDEX
                    if n.type == "subscript"
                    else ResponseAccessKind.DIRECT_ACCESS
                )
                _record(
                    line_start=ln,
                    line_end=n.end_point[0] + 1,
                    var_name=root_var,
                    provenance=prov_str,
                    op_key=inline_op,
                    prop_path=prop_path,
                    kind=kind,
                    null_ok=is_guarded,
                    parent_ok=is_guarded,
                    consumed=True,
                    conf=SemanticConfidenceLevel.CONFIRMED,
                )

    # Record unused response bindings explicitly with actually_consumed=False
    for vname, b in sorted(bindings.items(), key=lambda kv: kv[1].def_line):
        if vname not in consumed_vars and b.origin_kind in ("json_payload", "http_response"):
            _record(
                line_start=b.def_line,
                line_end=b.def_line,
                var_name=vname,
                provenance=b.provenance_chain,
                op_key=b.operation_key,
                prop_path="<none>",
                kind=ResponseAccessKind.UNUSED_VARIABLE,
                null_ok=True,
                parent_ok=True,
                consumed=False,
                conf=SemanticConfidenceLevel.NO_IMPACT,
                limitations=["Response variable assigned but no properties consumed in scope"],
            )

    # Also detect TypedDict fields explicitly as TYPE_ONLY (actually_consumed=False)
    if op_by_line:
        for n in nodes:
            if n.type == "class_definition":
                supers = node_text(n.child_by_field_name("superclasses"), src)
                if "TypedDict" in supers:
                    body = n.child_by_field_name("body")
                    if body is not None:
                        for st in body.children:
                            if st.type == "expression_statement":
                                sub = st.children[0] if st.children else None
                                if sub is not None and sub.type == "assignment":
                                    left_id = sub.child_by_field_name("left")
                                    if left_id is not None and left_id.type == "identifier":
                                        _record(
                                            line_start=st.start_point[0] + 1,
                                            line_end=st.end_point[0] + 1,
                                            var_name=node_text(n.child_by_field_name("name"), src),
                                            provenance="type_declaration",
                                            op_key="",
                                            prop_path=node_text(left_id, src),
                                            kind=ResponseAccessKind.TYPE_ONLY,
                                            null_ok=True,
                                            parent_ok=True,
                                            consumed=False,
                                            conf=SemanticConfidenceLevel.NO_IMPACT,
                                            limitations=[
                                                "Type-only declaration is not runtime consumption"
                                            ],
                                        )

    return usages


def _js_extract_destructured_paths(
    pattern_node: Node,
    src: bytes,
    prefix: tuple[str, ...] = (),
) -> list[tuple[str, bool, bool]]:
    """Return list of (dotted_property_path, has_default_fallback, is_computed_dynamic)."""
    out: list[tuple[str, bool, bool]] = []
    if pattern_node.type != "object_pattern":
        return out
    for ch in pattern_node.children:
        if ch.type == "shorthand_property_identifier_pattern":
            name = node_text(ch, src)
            if name:
                out.append((".".join((*prefix, name)), False, False))
        elif ch.type == "object_assignment_pattern":
            left = ch.child_by_field_name("left")
            if left is not None and left.type == "shorthand_property_identifier_pattern":
                name = node_text(left, src)
                if name:
                    out.append((".".join((*prefix, name)), True, False))
        elif ch.type == "pair_pattern":
            k_n = ch.child_by_field_name("key")
            v_n = ch.child_by_field_name("value")
            if k_n is not None and v_n is not None:
                if k_n.type == "computed_property_name":
                    out.append((".".join((*prefix, node_text(k_n, src))), False, True))
                else:
                    k_name = unquote_string_literal(node_text(k_n, src))
                    if v_n.type == "object_pattern":
                        out.extend(_js_extract_destructured_paths(v_n, src, (*prefix, k_name)))
                    elif v_n.type == "assignment_pattern":
                        inner_v = v_n.child_by_field_name("left")
                        if inner_v is not None and inner_v.type == "object_pattern":
                            sub = _js_extract_destructured_paths(inner_v, src, (*prefix, k_name))
                            out.extend([(p, True, dyn) for p, _, dyn in sub])
                        else:
                            out.append((".".join((*prefix, k_name)), True, False))
                    else:
                        out.append((".".join((*prefix, k_name)), False, False))
    return out


def _js_dotted_chain(node: Node, src: bytes) -> tuple[str, list[str], bool, bool, bool]:
    """Unwind a.b?.c or a['b'] -> (root_ident, parts, any_opt, all_opt_or_safe, has_dyn)."""
    parts: list[str] = []
    optional_flags: list[bool] = []
    has_dyn = False
    cur: Node | None = node
    while cur is not None:
        if cur.type == "member_expression":
            prop = cur.child_by_field_name("property")
            obj = cur.child_by_field_name("object")
            if prop is None or obj is None:
                break
            is_opt = (
                "?." in node_text(cur, src)[len(node_text(obj, src)) : len(node_text(obj, src)) + 3]
            )
            pname = node_text(prop, src)
            if pname not in _SKIP_PROP_NAMES:
                parts.append(pname)
                optional_flags.append(is_opt)
            cur = obj
        elif cur.type == "subscript_expression":
            obj = cur.child_by_field_name("object")
            idx = cur.child_by_field_name("index")
            if obj is None or idx is None:
                break
            is_opt = (
                "?." in node_text(cur, src)[len(node_text(obj, src)) : len(node_text(obj, src)) + 3]
            )
            if idx.type == "string":
                key = unquote_string_literal(node_text(idx, src))
                if key:
                    parts.append(key)
                    optional_flags.append(is_opt)
            else:
                has_dyn = True
                parts.append(f"[{node_text(idx, src)}]")
                optional_flags.append(is_opt)
            cur = obj
        elif cur.type == "identifier":
            rev_parts = list(reversed(parts))
            rev_opts = list(reversed(optional_flags))
            any_opt = any(rev_opts)
            all_opt = bool(rev_opts) and all(rev_opts)
            return node_text(cur, src), rev_parts, any_opt, all_opt, has_dyn
        elif cur.type in ("parenthesized_expression", "await_expression", "non_null_expression"):
            named = [c for c in cur.children if c.is_named]
            cur = named[0] if named else None
        else:
            break
    return "", [], False, False, has_dyn


def _analyze_js_ts_responses(
    root: Node,
    src: bytes,
    *,
    file_path: str,
    language: LanguageName,
    op_by_line: dict[int, str],
    max_nodes: int,
    max_depth: int,
    max_resolution_depth: int,
) -> list[ResponsePropertyUsage]:
    lines = src.decode("utf-8", errors="replace").splitlines()
    content_sha = _sha256_text(src.decode("utf-8", errors="replace"))
    nodes, _, _ = walk_bounded_nodes(root, max_nodes=max_nodes, max_depth=max_depth)

    bindings: dict[str, ResponseBinding] = {}
    for _ in range(min(max_resolution_depth, 4)):
        changed = False
        for n in nodes:
            if n.type != "variable_declarator":
                continue
            name_n = n.child_by_field_name("name")
            val_n = n.child_by_field_name("value")
            if name_n is None or val_n is None:
                continue
            scope = enclosing_scope(
                n, ("function_declaration", "arrow_function", "method_definition", "program")
            )
            op_key = _expr_references_op(val_n, src, op_by_line)
            has_json = _expr_has_json_call(val_n, src)
            if name_n.type == "identifier":
                vname = node_text(name_n, src)
                if vname in bindings:
                    continue
                if op_key:
                    bindings[vname] = ResponseBinding(
                        var_name=vname,
                        origin_kind="json_payload" if has_json else "http_response",
                        provenance_chain=f"{op_key}->{vname}",
                        operation_key=op_key,
                        def_line=n.start_point[0] + 1,
                        scope=scope,
                    )
                    changed = True
                    continue
                # await res.json()
                base_candidate: Node | None = val_n
                if base_candidate is not None and base_candidate.type == "await_expression":
                    named = [c for c in base_candidate.children if c.is_named]
                    base_candidate = named[0] if named else None
                if base_candidate is not None and base_candidate.type == "call_expression":
                    fn_n = base_candidate.child_by_field_name("function")
                    if fn_n is not None and fn_n.type == "member_expression":
                        p_n = fn_n.child_by_field_name("property")
                        o_n = fn_n.child_by_field_name("object")
                        if p_n is not None and o_n is not None and node_text(p_n, src) == "json":
                            b = _resolve_root_binding(o_n, src, bindings)
                            if b is not None:
                                bindings[vname] = ResponseBinding(
                                    var_name=vname,
                                    origin_kind="json_payload",
                                    provenance_chain=f"{b.provenance_chain}->json()->{vname}",
                                    operation_key=b.operation_key,
                                    def_line=n.start_point[0] + 1,
                                    scope=scope,
                                )
                                changed = True
                                continue
                alias_b = _resolve_root_binding(val_n, src, bindings)
                if alias_b is not None:
                    bindings[vname] = ResponseBinding(
                        var_name=vname,
                        origin_kind="alias",
                        provenance_chain=f"alias:{alias_b.provenance_chain}->{vname}",
                        operation_key=alias_b.operation_key,
                        def_line=n.start_point[0] + 1,
                        scope=scope,
                    )
                    changed = True
            elif name_n.type == "object_pattern" and op_key and "axios" in node_text(val_n, src):
                # const { data } = await axios.get(...) -> bind 'data'
                for sub in _js_extract_destructured_paths(name_n, src):
                    if sub[0] == "data":
                        bindings["data"] = ResponseBinding(
                            var_name="data",
                            origin_kind="json_payload",
                            provenance_chain=f"{op_key}->axios.data",
                            operation_key=op_key,
                            def_line=n.start_point[0] + 1,
                            scope=scope,
                        )
                        changed = True
        if not changed:
            break

    usages: list[ResponsePropertyUsage] = []
    consumed_vars: set[str] = set()
    existence_guarded: dict[tuple[str, str], int] = {}
    seen_keys: set[tuple[int, str, str, str]] = set()

    def _record(
        *,
        line_start: int,
        line_end: int,
        var_name: str,
        provenance: str,
        op_key: str,
        prop_path: str,
        kind: ResponseAccessKind,
        null_ok: bool,
        parent_ok: bool,
        consumed: bool,
        conf: SemanticConfidenceLevel,
        limitations: list[str] | None = None,
    ) -> None:
        dedup = (line_start, var_name, prop_path, kind.value)
        if dedup in seen_keys:
            return
        seen_keys.add(dedup)
        excerpt = "\n".join(lines[max(0, line_start - 1) : max(line_start, line_end)])
        usages.append(
            ResponsePropertyUsage(
                usage_id=_usage_id(file_path, line_start, var_name, prop_path, kind.value),
                file_path=file_path,
                start_line=line_start,
                end_line=line_end,
                language=language,
                response_variable=var_name,
                variable_provenance=provenance,
                operation_key=op_key,
                property_path=prop_path,
                access_kind=kind,
                nullability_handled=null_ok,
                optional_parent_handled=parent_ok,
                actually_consumed=consumed,
                confidence=conf,
                supporting_excerpt=excerpt,
                content_sha256=content_sha,
                resolution_limitations=limitations or [],
            )
        )

    # Detect TS type declarations & interface properties as TYPE_ONLY (non-consumed)
    type_lines: set[int] = set()
    for n in nodes:
        if n.type in ("interface_declaration", "type_alias_declaration"):
            for ln in range(n.start_point[0] + 1, n.end_point[0] + 2):
                type_lines.add(ln)
            tname = node_text(n.child_by_field_name("name"), src)
            body = n.child_by_field_name("body") or n.child_by_field_name("value")
            if body is not None:
                sub_nodes, _, _ = walk_bounded_nodes(body, max_nodes=250, max_depth=32)
                for sn in sub_nodes:
                    if sn.type == "property_signature":
                        pname = node_text(sn.child_by_field_name("name"), src).strip("\"'")
                        if pname:
                            _record(
                                line_start=sn.start_point[0] + 1,
                                line_end=sn.end_point[0] + 1,
                                var_name=tname,
                                provenance="type_declaration",
                                op_key="",
                                prop_path=pname,
                                kind=ResponseAccessKind.TYPE_ONLY,
                                null_ok=True,
                                parent_ok=True,
                                consumed=False,
                                conf=SemanticConfidenceLevel.NO_IMPACT,
                                limitations=[
                                    "Type-only declaration does not establish runtime consumption"
                                ],
                            )

    # Existence checks (`"id" in response` / `Object.hasOwn(response, "id")` / `data && data.id`)
    for n in nodes:
        ln = n.start_point[0] + 1
        if ln in type_lines:
            continue
        if n.type == "binary_expression":
            left_n = n.child_by_field_name("left")
            right_n = n.child_by_field_name("right")
            op_txt = node_text(n, src)
            if (
                left_n is not None
                and right_n is not None
                and " in " in op_txt
                and left_n.type == "string"
            ):
                prop = unquote_string_literal(node_text(left_n, src))
                b = _resolve_root_binding(right_n, src, bindings)
                if b is not None and prop:
                    consumed_vars.add(b.var_name)
                    existence_guarded[(b.var_name, prop)] = ln
                    _record(
                        line_start=ln,
                        line_end=n.end_point[0] + 1,
                        var_name=b.var_name,
                        provenance=b.provenance_chain,
                        op_key=b.operation_key,
                        prop_path=prop,
                        kind=ResponseAccessKind.EXISTENCE_CHECK,
                        null_ok=True,
                        parent_ok=True,
                        consumed=True,
                        conf=SemanticConfidenceLevel.CONFIRMED,
                    )
        elif n.type == "call_expression":
            fn_txt = node_text(n.child_by_field_name("function"), src)
            args_n = n.child_by_field_name("arguments")
            if fn_txt == "Object.hasOwn" and args_n is not None:
                pargs = [c for c in args_n.children if c.type not in ("(", ")", ",")]
                if len(pargs) >= 2 and pargs[1].type == "string":
                    b = _resolve_root_binding(pargs[0], src, bindings)
                    prop = unquote_string_literal(node_text(pargs[1], src))
                    if b is not None and prop:
                        consumed_vars.add(b.var_name)
                        existence_guarded[(b.var_name, prop)] = ln
                        _record(
                            line_start=ln,
                            line_end=n.end_point[0] + 1,
                            var_name=b.var_name,
                            provenance=b.provenance_chain,
                            op_key=b.operation_key,
                            prop_path=prop,
                            kind=ResponseAccessKind.EXISTENCE_CHECK,
                            null_ok=True,
                            parent_ok=True,
                            consumed=True,
                            conf=SemanticConfidenceLevel.CONFIRMED,
                        )

    # Destructuring & member/subscript access
    for n in nodes:
        ln = n.start_point[0] + 1
        if ln in type_lines:
            continue
        if n.type == "variable_declarator":
            name_n = n.child_by_field_name("name")
            val_n = n.child_by_field_name("value")
            if name_n is not None and val_n is not None and name_n.type == "object_pattern":
                b = _resolve_root_binding(val_n, src, bindings)
                if b is None:
                    op_k = _expr_references_op(val_n, src, op_by_line)
                    if op_k and "axios" not in node_text(val_n, src):
                        b = ResponseBinding(
                            var_name="<inline_json>",
                            origin_kind="json_payload",
                            provenance_chain=f"{op_k}->destructure",
                            operation_key=op_k,
                            def_line=ln,
                            scope=n,
                        )
                elif "axios" in node_text(val_n, src):
                    continue
                if b is not None:
                    consumed_vars.add(b.var_name)
                    for path_str, has_default, is_dyn in _js_extract_destructured_paths(
                        name_n, src
                    ):
                        if is_dyn:
                            _record(
                                line_start=ln,
                                line_end=n.end_point[0] + 1,
                                var_name=b.var_name,
                                provenance=b.provenance_chain,
                                op_key=b.operation_key,
                                prop_path=path_str,
                                kind=ResponseAccessKind.DYNAMIC_INDEX,
                                null_ok=False,
                                parent_ok=False,
                                consumed=True,
                                conf=SemanticConfidenceLevel.UNCERTAIN,
                                limitations=[
                                    "Computed destructured property key cannot resolve statically"
                                ],
                            )
                        else:
                            _record(
                                line_start=ln,
                                line_end=n.end_point[0] + 1,
                                var_name=b.var_name,
                                provenance=b.provenance_chain,
                                op_key=b.operation_key,
                                prop_path=path_str,
                                kind=ResponseAccessKind.DESTRUCTURED,
                                null_ok=has_default,
                                parent_ok=False if "." in path_str else has_default,
                                consumed=True,
                                conf=SemanticConfidenceLevel.CONFIRMED,
                            )

        if n.type in ("member_expression", "subscript_expression"):
            if n.parent is not None and n.parent.type in (
                "member_expression",
                "subscript_expression",
            ):
                if n.parent.child_by_field_name("object") == n:
                    continue
            if (
                n.parent is not None
                and n.parent.type == "call_expression"
                and n.parent.child_by_field_name("function") == n
            ):
                if (
                    n.type == "member_expression"
                    and node_text(n.child_by_field_name("property"), src) in _SKIP_PROP_NAMES
                ):
                    continue
            root_var, parts, any_opt, all_opt, has_dyn = _js_dotted_chain(n, src)
            if not parts:
                continue
            b = bindings.get(root_var)
            if b is None or ln <= b.def_line:
                continue
            consumed_vars.add(b.var_name)
            prop_path = ".".join(parts)
            is_guarded = (root_var, parts[0]) in existence_guarded or (
                root_var,
                prop_path,
            ) in existence_guarded
            if has_dyn:
                _record(
                    line_start=ln,
                    line_end=n.end_point[0] + 1,
                    var_name=root_var,
                    provenance=b.provenance_chain,
                    op_key=b.operation_key,
                    prop_path=prop_path,
                    kind=ResponseAccessKind.DYNAMIC_INDEX,
                    null_ok=False,
                    parent_ok=False,
                    consumed=True,
                    conf=SemanticConfidenceLevel.UNCERTAIN,
                    limitations=["Dynamic bracket property key cannot be statically resolved"],
                )
            elif any_opt:
                _record(
                    line_start=ln,
                    line_end=n.end_point[0] + 1,
                    var_name=root_var,
                    provenance=b.provenance_chain,
                    op_key=b.operation_key,
                    prop_path=prop_path,
                    kind=ResponseAccessKind.OPTIONAL_CHAIN,
                    null_ok=all_opt or is_guarded or len(parts) == 1,
                    parent_ok=all_opt or len(parts) == 1,
                    consumed=True,
                    conf=SemanticConfidenceLevel.CONFIRMED,
                )
            elif len(parts) > 1:
                kind = (
                    ResponseAccessKind.ALIASED_ACCESS
                    if b.origin_kind == "alias"
                    else ResponseAccessKind.NESTED_ACCESS
                )
                _record(
                    line_start=ln,
                    line_end=n.end_point[0] + 1,
                    var_name=root_var,
                    provenance=b.provenance_chain,
                    op_key=b.operation_key,
                    prop_path=prop_path,
                    kind=kind,
                    null_ok=is_guarded,
                    parent_ok=is_guarded,
                    consumed=True,
                    conf=SemanticConfidenceLevel.CONFIRMED,
                )
            else:
                kind = (
                    ResponseAccessKind.DICT_INDEX
                    if n.type == "subscript_expression"
                    else ResponseAccessKind.DIRECT_ACCESS
                )
                _record(
                    line_start=ln,
                    line_end=n.end_point[0] + 1,
                    var_name=root_var,
                    provenance=b.provenance_chain,
                    op_key=b.operation_key,
                    prop_path=prop_path,
                    kind=kind,
                    null_ok=is_guarded,
                    parent_ok=is_guarded,
                    consumed=True,
                    conf=SemanticConfidenceLevel.CONFIRMED,
                )

    for vname, b in sorted(bindings.items(), key=lambda kv: kv[1].def_line):
        if vname not in consumed_vars and b.origin_kind in ("json_payload", "http_response"):
            _record(
                line_start=b.def_line,
                line_end=b.def_line,
                var_name=vname,
                provenance=b.provenance_chain,
                op_key=b.operation_key,
                prop_path="<none>",
                kind=ResponseAccessKind.UNUSED_VARIABLE,
                null_ok=True,
                parent_ok=True,
                consumed=False,
                conf=SemanticConfidenceLevel.NO_IMPACT,
                limitations=["Response variable assigned but no properties consumed in scope"],
            )

    return usages


def extract_response_usages_from_source(
    source_text: str,
    *,
    file_path: str,
    language: LanguageName,
    operation_by_line: dict[int, str] | None = None,
    max_ast_nodes: int = 25_000,
    max_ast_depth: int = 128,
    max_resolution_depth: int = 8,
) -> list[ResponsePropertyUsage]:
    """Extract typed, bounded ResponsePropertyUsage items from Python/TS/JS source text."""
    if language not in LANG_PARSERS:
        return []
    parser = LANG_PARSERS[language]
    src_bytes = source_text.encode("utf-8", errors="replace")
    tree = parser.parse(src_bytes)
    op_map = operation_by_line or {}
    if language == "python":
        return _analyze_python_responses(
            tree.root_node,
            src_bytes,
            file_path=file_path,
            op_by_line=op_map,
            max_nodes=max_ast_nodes,
            max_depth=max_ast_depth,
            max_resolution_depth=max_resolution_depth,
        )
    return _analyze_js_ts_responses(
        tree.root_node,
        src_bytes,
        file_path=file_path,
        language=language,
        op_by_line=op_map,
        max_nodes=max_ast_nodes,
        max_depth=max_ast_depth,
        max_resolution_depth=max_resolution_depth,
    )
