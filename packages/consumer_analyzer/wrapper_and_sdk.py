"""Deterministic M003.5 intra-file HTTP wrapper and SDK call normalization helpers."""

from __future__ import annotations

import re
from dataclasses import dataclass

from tree_sitter import Node

from packages.consumer_analyzer.ast_utils import (
    LanguageName,
    node_text,
    unquote_string_literal,
    walk_bounded_nodes,
)


@dataclass(frozen=True)
class IntraFileHttpWrapper:
    """Verified single-hop intra-file wrapper forwarding path + method to an HTTP call."""

    fn_name: str
    url_base_prefix: str
    path_param_index: int
    method_param_index: int | None
    default_method: str
    declaration_line: int


def unwrap_js_member_chain(fn_node: Node, src: bytes) -> str:
    """Extract clean dotted identifier chain even across TS `as` / parenthesized casts.

    Example: ``(stripe.subscriptionItems as unknown as {...}).createUsageRecord`` ->
    ``stripe.subscriptionItems.createUsageRecord``.
    """
    cur: Node | None = fn_node
    parts: list[str] = []
    depth = 0
    while cur is not None and depth < 16:
        depth += 1
        if cur.type == "identifier":
            parts.append(node_text(cur, src).strip())
            break
        if cur.type == "member_expression":
            prop = cur.child_by_field_name("property")
            obj = cur.child_by_field_name("object")
            if prop is None or obj is None:
                return node_text(fn_node, src).strip()
            parts.append(node_text(prop, src).strip())
            cur = obj
            continue
        if cur.type in (
            "parenthesized_expression",
            "as_expression",
            "type_assertion",
            "non_null_expression",
        ):
            # Unwrap first meaningful child expression
            inner = cur.child_by_field_name("expression")
            if inner is None:
                named = [
                    c
                    for c in cur.children
                    if c.is_named and c.type not in ("type_annotation", "object_type")
                ]
                inner = named[0] if named else None
            cur = inner
            continue
        return node_text(fn_node, src).strip()
    if not parts:
        return node_text(fn_node, src).strip()
    return ".".join(reversed(parts))


def extract_sdk_constructor_bindings(
    root: Node,
    src: bytes,
    language: LanguageName,
    *,
    max_nodes: int = 25_000,
    max_depth: int = 128,
) -> dict[str, str]:
    """Map local client variable names initialized via known SDK constructors to package root."""
    ctor_to_pkg = {
        "stripe": "stripe",
        "resend": "resend",
        "octokit": "octokit",
        "twilio": "twilio",
        "slacker": "slacker",
    }
    bindings: dict[str, str] = {}
    nodes, _, _ = walk_bounded_nodes(root, max_nodes=max_nodes, max_depth=max_depth)
    if language == "python":
        for node in nodes:
            if node.type != "assignment":
                continue
            left = node.child_by_field_name("left")
            right = node.child_by_field_name("right")
            if left is None or right is None or left.type != "identifier" or right.type != "call":
                continue
            fn_t = (
                node_text(right.child_by_field_name("function"), src).strip().split(".")[-1].lower()
            )
            if fn_t in ctor_to_pkg:
                bindings[node_text(left, src).strip()] = ctor_to_pkg[fn_t]
    else:
        for node in nodes:
            if node.type != "variable_declarator":
                continue
            name_n = node.child_by_field_name("name")
            val_n = node.child_by_field_name("value")
            if name_n is None or val_n is None or name_n.type != "identifier":
                continue
            if val_n.type in ("new_expression", "call_expression"):
                fn_n = val_n.child_by_field_name("constructor") or val_n.child_by_field_name(
                    "function"
                )
                fn_t = node_text(fn_n, src).strip().split(".")[-1].lower()
                if fn_t in ctor_to_pkg:
                    bindings[node_text(name_n, src).strip()] = ctor_to_pkg[fn_t]
    return bindings


def _parse_js_params(params_node: Node | None, src: bytes) -> list[tuple[str, str]]:
    if params_node is None:
        return []
    out: list[tuple[str, str]] = []
    for ch in params_node.children:
        if ch.type == "identifier":
            out.append((node_text(ch, src).strip(), ""))
        elif ch.type in ("assignment_pattern", "required_parameter", "optional_parameter"):
            left = ch.child_by_field_name("left") or ch.child_by_field_name("pattern")
            right = ch.child_by_field_name("right") or ch.child_by_field_name("value")
            if left is not None and left.type == "identifier":
                def_val = unquote_string_literal(node_text(right, src)) if right is not None else ""
                out.append((node_text(left, src).strip(), def_val))
    return out


def _extract_prefix_plus_param(
    url_node: Node,
    src: bytes,
    param_names: list[str],
) -> tuple[str, int] | None:
    r"""Match bounded template or concatenation URL forwarding one wrapper path param."""
    raw = node_text(url_node, src).strip()
    if url_node.type == "template_string":
        inner = unquote_string_literal(raw)
        # Require static scheme/host prefix and single parameter interpolation
        m = re.match(r"^(https?://[^\s$]+)\$\{([A-Za-z_][A-Za-z0-9_]*)\}$", inner)
        if m and m.group(2) in param_names:
            return m.group(1), param_names.index(m.group(2))
    elif url_node.type == "binary_expression":
        left = url_node.child_by_field_name("left")
        right = url_node.child_by_field_name("right")
        if left is not None and right is not None and right.type == "identifier":
            l_txt = unquote_string_literal(node_text(left, src))
            r_txt = node_text(right, src).strip()
            if l_txt.startswith(("http://", "https://")) and r_txt in param_names:
                return l_txt, param_names.index(r_txt)
    return None


def extract_intrafile_http_wrappers(
    root: Node,
    src: bytes,
    language: LanguageName,
    *,
    max_nodes: int = 25_000,
    max_depth: int = 128,
) -> dict[str, IntraFileHttpWrapper]:
    """Extract deterministic single-hop HTTP wrapper functions defined inside the same file."""
    wrappers: dict[str, IntraFileHttpWrapper] = {}
    nodes, _, _ = walk_bounded_nodes(root, max_nodes=max_nodes, max_depth=max_depth)

    if language in ("typescript", "javascript"):
        for node in nodes:
            if node.type != "function_declaration":
                continue
            name_n = node.child_by_field_name("name")
            params_n = node.child_by_field_name("parameters")
            body_n = node.child_by_field_name("body")
            if name_n is None or body_n is None:
                continue
            fn_name = node_text(name_n, src).strip()
            params = _parse_js_params(params_n, src)
            pnames = [p[0] for p in params]
            body_nodes, _, _ = walk_bounded_nodes(body_n, max_nodes=500, max_depth=32)
            fetch_calls: list[Node] = [
                bn
                for bn in body_nodes
                if bn.type == "call_expression"
                and node_text(bn.child_by_field_name("function"), src).strip() == "fetch"
            ]
            if len(fetch_calls) != 1:
                continue
            fc = fetch_calls[0]
            args_n = fc.child_by_field_name("arguments")
            if args_n is None:
                continue
            f_args = [c for c in args_n.children if c.type not in ("(", ")", ",")]
            if not f_args:
                continue
            pref_match = _extract_prefix_plus_param(f_args[0], src, pnames)
            if pref_match is None:
                continue
            base_prefix, path_idx = pref_match

            method_idx: int | None = None
            default_method = "GET"
            if len(f_args) >= 2 and f_args[1].type == "object":
                for prop in f_args[1].children:
                    if prop.type == "shorthand_property_identifier":
                        if node_text(prop, src).strip() in pnames:
                            sname = node_text(prop, src).strip()
                            if sname == "method":
                                method_idx = pnames.index(sname)
                                default_method = params[method_idx][1].upper() or ""
                    elif prop.type == "pair":
                        pk = node_text(prop.child_by_field_name("key"), src).strip("\"'")
                        pv = prop.child_by_field_name("value")
                        if pk == "method" and pv is not None:
                            if pv.type == "identifier" and node_text(pv, src).strip() in pnames:
                                method_idx = pnames.index(node_text(pv, src).strip())
                                default_method = params[method_idx][1].upper() or ""
                            elif pv.type == "string":
                                default_method = unquote_string_literal(node_text(pv, src)).upper()

            wrappers[fn_name] = IntraFileHttpWrapper(
                fn_name=fn_name,
                url_base_prefix=base_prefix,
                path_param_index=path_idx,
                method_param_index=method_idx,
                default_method=default_method,
                declaration_line=node.start_point[0] + 1,
            )
    return wrappers
