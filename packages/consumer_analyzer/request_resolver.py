"""Bounded static request-construction resolver for Python, TypeScript, and JavaScript (H-01)."""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from urllib.parse import parse_qs, urljoin, urlparse

from tree_sitter import Node

from packages.consumer_analyzer.ast_utils import (
    LanguageName,
    enclosing_scope,
    node_text,
    unquote_string_literal,
    walk_bounded_nodes,
)
from packages.contracts.normalizer import (
    is_placeholder_only_path,
    try_build_operation_identity,
)
from packages.domain.models import OperationIdentity, ResolvedRequestExpression

_PATH_PLACEHOLDER_RE = re.compile(r"\{([^}]+)\}")
_LEADING_BASE_VAR_RE = re.compile(
    r"^\{([A-Za-z0-9_]*(?:base|url|host|origin|root)[A-Za-z0-9_]*)\}(?=/|$)",
    re.IGNORECASE,
)

UNSUPPORTED_CLIENT_NAMES = frozenset({"superagent", "undici", "pycurl", "httpclient"})


@dataclass
class _BindingState:
    nodes: list[Node]
    conditional: bool = False
    client_base_url_node: Node | None = None
    client_base_url_line: int = 0


@dataclass
class _ResolvedUrlTrace:
    resolved_url: str
    resolved_path: str
    path_vars: list[str]
    query_keys: list[str]
    interpolated: bool
    base_url_provenance: str
    ambiguity_status: str
    variable_chain: list[str]
    resolution_depth: int
    limitations: list[str]
    evidence_refs: list[str]


def strip_leading_base_var(path_str: str) -> tuple[str, set[str]]:
    """Strip a template leading base placeholder such as '{BASE_URL}/v1/items'."""
    removed: set[str] = set()
    match = _LEADING_BASE_VAR_RE.match(path_str)
    if match:
        removed.add(match.group(1))
        path_str = path_str[match.end() :] or "/"
    return path_str, removed


def normalize_endpoint_from_url(raw_url: str) -> tuple[str, list[str]]:
    """Extract normalized path and query keys from a static URL or path string."""
    cleaned = unquote_string_literal(raw_url.strip())
    cleaned, _ = strip_leading_base_var(cleaned)
    if cleaned.startswith(("http://", "https://")):
        parsed = urlparse(cleaned)
        path = parsed.path or "/"
        query_keys = sorted(parse_qs(parsed.query, keep_blank_values=True).keys())
        return path, query_keys
    if "?" in cleaned:
        path_part, query_part = cleaned.split("?", 1)
        path_part, _ = strip_leading_base_var(path_part)
        query_keys = sorted(parse_qs(query_part, keep_blank_values=True).keys())
        return path_part or "/", query_keys
    return cleaned, []


def _looks_like_env_expr(text: str) -> bool:
    lowered = text.lower()
    return (
        "os.environ" in lowered
        or "os.getenv" in lowered
        or "process.env" in lowered
        or "environ.get" in lowered
    )


def collect_python_bindings(
    scope: Node,
    src: bytes,
    *,
    max_nodes: int = 25_000,
    max_depth: int = 128,
) -> tuple[dict[str, _BindingState], dict[str, Node]]:
    """Collect intra-scope variable and HTTP client base_url bindings in Python."""
    bindings: dict[str, _BindingState] = {}
    client_bases: dict[str, Node] = {}
    scope_types = ("function_definition", "module")
    nodes, _, _ = walk_bounded_nodes(scope, max_nodes=max_nodes, max_depth=max_depth)
    for node in nodes:
        if node.type != "assignment":
            continue
        if enclosing_scope(node, scope_types) != scope:
            continue
        left = node.child_by_field_name("left")
        right = node.child_by_field_name("right")
        if left is None or right is None or left.type != "identifier":
            continue
        var_name = node_text(left, src)
        entry = bindings.setdefault(var_name, _BindingState(nodes=[]))
        entry.nodes.append(right)
        if len(entry.nodes) > 1 or right.type == "conditional_expression":
            entry.conditional = True

        # Detect httpx.Client(base_url=...) / requests wrapper patterns
        if right.type == "call":
            args = right.child_by_field_name("arguments")
            if args is not None:
                for ch in args.children:
                    if ch.type == "keyword_argument":
                        k = node_text(ch.child_by_field_name("name"), src)
                        v = ch.child_by_field_name("value")
                        if k == "base_url" and v is not None:
                            client_bases[var_name] = v
    return bindings, client_bases


def collect_js_bindings(
    scope: Node,
    src: bytes,
    *,
    max_nodes: int = 25_000,
    max_depth: int = 128,
) -> tuple[dict[str, _BindingState], dict[str, Node]]:
    """Collect intra-scope variable and axios.create({ baseURL }) bindings in JS/TS."""
    bindings: dict[str, _BindingState] = {}
    client_bases: dict[str, Node] = {}
    scope_types = ("function_declaration", "arrow_function", "method_definition", "program")
    nodes, _, _ = walk_bounded_nodes(scope, max_nodes=max_nodes, max_depth=max_depth)
    for node in nodes:
        if enclosing_scope(node, scope_types) != scope:
            continue
        if node.type == "variable_declarator":
            name_node = node.child_by_field_name("name")
            val_node = node.child_by_field_name("value")
            if name_node is not None and val_node is not None and name_node.type == "identifier":
                vname = node_text(name_node, src)
                entry = bindings.setdefault(vname, _BindingState(nodes=[]))
                entry.nodes.append(val_node)
                if len(entry.nodes) > 1 or val_node.type == "ternary_expression":
                    entry.conditional = True
                if val_node.type == "call_expression":
                    fn_txt = node_text(val_node.child_by_field_name("function"), src)
                    args = val_node.child_by_field_name("arguments")
                    if "create" in fn_txt and args is not None:
                        for ch in args.children:
                            if ch.type == "object":
                                for prop in ch.children:
                                    if prop.type == "pair":
                                        pk = node_text(prop.child_by_field_name("key"), src).strip(
                                            "\"'"
                                        )
                                        pv = prop.child_by_field_name("value")
                                        if (
                                            pk in ("baseURL", "baseUrl", "prefixUrl")
                                            and pv is not None
                                        ):
                                            client_bases[vname] = pv
        elif node.type == "assignment_expression":
            left = node.child_by_field_name("left")
            right = node.child_by_field_name("right")
            if left is not None and right is not None and left.type == "identifier":
                vname = node_text(left, src)
                entry = bindings.setdefault(vname, _BindingState(nodes=[]))
                entry.nodes.append(right)
                if len(entry.nodes) > 1 or right.type == "ternary_expression":
                    entry.conditional = True
    return bindings, client_bases


def _compose_url(base: str, tail: str) -> str:
    b = base.strip()
    t = tail.strip()
    if not b:
        return t
    if not t:
        return b
    if t.startswith(("http://", "https://")):
        return t
    if b.startswith(("http://", "https://")) and t.startswith("/"):
        parsed = urlparse(b)
        base_path = parsed.path.rstrip("/")
        if base_path and not t.startswith(base_path + "/") and t != base_path:
            return f"{parsed.scheme}://{parsed.netloc}{base_path}{t}"
        return urljoin(f"{parsed.scheme}://{parsed.netloc}", t)
    return f"{b.rstrip('/')}/{t.lstrip('/')}" if t.startswith("/") else f"{b}{t}"


def resolve_python_url_expr(
    expr: Node,
    src: bytes,
    bindings: dict[str, _BindingState],
    *,
    max_depth: int = 8,
    _depth: int = 0,
    _visiting: frozenset[str] = frozenset(),
) -> _ResolvedUrlTrace:
    """Resolve a Python URL AST expression within depth and cycle bounds."""
    if _depth > max_depth:
        return _ResolvedUrlTrace(
            resolved_url="",
            resolved_path="<dynamic>",
            path_vars=[],
            query_keys=[],
            interpolated=False,
            base_url_provenance="CYCLE_OR_DEPTH_EXCEEDED",
            ambiguity_status="DEPTH_EXCEEDED",
            variable_chain=[],
            resolution_depth=_depth,
            limitations=[
                f"Variable/expression resolution depth exceeded max_resolution_depth={max_depth}"
            ],
            evidence_refs=[],
        )

    raw_text = node_text(expr, src)
    if _looks_like_env_expr(raw_text) and expr.type in ("call", "subscript", "attribute"):
        if expr.type == "call":
            fn_txt = node_text(expr.child_by_field_name("function"), src)
            args_n = expr.child_by_field_name("arguments")
            if fn_txt in ("os.environ.get", "os.getenv", "environ.get") and args_n is not None:
                pargs = [c for c in args_n.children if c.type not in ("(", ")", ",")]
                kw_def = None
                for ch in args_n.children:
                    if (
                        ch.type == "keyword_argument"
                        and node_text(ch.child_by_field_name("name"), src) == "default"
                    ):
                        kw_def = ch.child_by_field_name("value")
                default_node = pargs[1] if len(pargs) >= 2 else kw_def
                if default_node is not None and default_node.type == "string":
                    lit_def = unquote_string_literal(node_text(default_node, src))
                    if lit_def.startswith(("http://", "https://", "/")):
                        norm_p, qkeys = normalize_endpoint_from_url(lit_def)
                        return _ResolvedUrlTrace(
                            resolved_url=lit_def,
                            resolved_path=norm_p,
                            path_vars=sorted(_PATH_PLACEHOLDER_RE.findall(norm_p)),
                            query_keys=qkeys,
                            interpolated=False,
                            base_url_provenance="STATIC_CONSTANT",
                            ambiguity_status="EXACT",
                            variable_chain=[],
                            resolution_depth=_depth,
                            limitations=[],
                            evidence_refs=[f"L{expr.start_point[0] + 1}"],
                        )
        return _ResolvedUrlTrace(
            resolved_url="",
            resolved_path="<dynamic>",
            path_vars=[],
            query_keys=[],
            interpolated=False,
            base_url_provenance="ENV_VAR",
            ambiguity_status="ENV_DEPENDENT",
            variable_chain=[],
            resolution_depth=_depth,
            limitations=[
                f"Environment-dependent URL expression '{raw_text[:80]}' cannot be confirmed"
            ],
            evidence_refs=[f"L{expr.start_point[0] + 1}"],
        )

    if expr.type == "string":
        has_interp = any(ch.type == "interpolation" for ch in expr.children)
        if not has_interp:
            lit = unquote_string_literal(raw_text)
            norm_path, qkeys = normalize_endpoint_from_url(lit)
            prov = "LITERAL_URL" if lit.startswith(("http://", "https://")) else "NONE"
            return _ResolvedUrlTrace(
                resolved_url=lit,
                resolved_path=norm_path,
                path_vars=sorted(_PATH_PLACEHOLDER_RE.findall(norm_path)),
                query_keys=qkeys,
                interpolated=False,
                base_url_provenance=prov,
                ambiguity_status="EXACT",
                variable_chain=[],
                resolution_depth=_depth,
                limitations=[],
                evidence_refs=[f"L{expr.start_point[0] + 1}"],
            )
        # F-string resolution
        parts: list[str] = []
        pvars: list[str] = []
        chain: list[str] = []
        lims: list[str] = []
        max_seen_depth = _depth
        base_prov = "NONE"
        ambig = "TEMPLATE"
        for child in expr.children:
            if child.type == "string_content":
                parts.append(node_text(child, src))
            elif child.type == "interpolation":
                inner = child.child_by_field_name("expression")
                if inner is None:
                    named = [c for c in child.children if c.is_named]
                    inner = named[0] if named else None
                if (
                    inner is not None
                    and inner.type == "identifier"
                    and node_text(inner, src) in bindings
                ):
                    sub = resolve_python_url_expr(
                        inner,
                        src,
                        bindings,
                        max_depth=max_depth,
                        _depth=_depth + 1,
                        _visiting=_visiting,
                    )
                    max_seen_depth = max(max_seen_depth, sub.resolution_depth)
                    chain.extend(sub.variable_chain)
                    lims.extend(sub.limitations)
                    if sub.ambiguity_status in (
                        "ENV_DEPENDENT",
                        "UNKNOWN_HELPER",
                        "CONDITIONAL_BRANCH",
                        "CYCLE_DETECTED",
                        "DEPTH_EXCEEDED",
                    ):
                        ambig = sub.ambiguity_status
                        base_prov = sub.base_url_provenance
                        parts.append(f"{{{node_text(inner, src)}}}")
                        pvars.append(node_text(inner, src))
                    elif sub.resolved_url:
                        parts.append(sub.resolved_url)
                        pvars.extend(sub.path_vars)
                        if sub.resolved_url.startswith(("http://", "https://")) and len(parts) == 1:
                            base_prov = "STATIC_CONSTANT"
                    else:
                        parts.append(f"{{{node_text(inner, src)}}}")
                        pvars.append(node_text(inner, src))
                elif inner is not None and _looks_like_env_expr(node_text(inner, src)):
                    ambig = "ENV_DEPENDENT"
                    base_prov = "ENV_VAR"
                    lims.append("F-string contains environment-dependent expression")
                    parts.append(f"{{{node_text(inner, src)}}}")
                elif inner is not None and inner.type == "call":
                    inner_fn = node_text(inner.child_by_field_name("function"), src)
                    if inner_fn in ("str", "quote", "urllib.parse.quote"):
                        iname = re.sub(r"[^A-Za-z0-9_]", "_", node_text(inner, src) or "param")
                        parts.append(f"{{{iname}}}")
                        pvars.append(iname)
                    else:
                        ambig = "UNKNOWN_HELPER"
                        base_prov = "UNKNOWN_HELPER"
                        lims.append("F-string calls unresolved helper function")
                        parts.append("{dynamic}")
                else:
                    iname = re.sub(r"[^A-Za-z0-9_]", "_", node_text(inner, src) or "param")
                    parts.append(f"{{{iname}}}")
                    pvars.append(iname)

        joined = "".join(parts)
        cleaned, stripped_vars = strip_leading_base_var(joined)
        if ambig in (
            "ENV_DEPENDENT",
            "UNKNOWN_HELPER",
            "CONDITIONAL_BRANCH",
            "CYCLE_DETECTED",
            "DEPTH_EXCEEDED",
        ):
            norm_p, qkeys = normalize_endpoint_from_url(cleaned)
            return _ResolvedUrlTrace(
                resolved_url="",
                resolved_path=norm_p if norm_p.startswith("/") else "<dynamic>",
                path_vars=sorted(set(pvars) - stripped_vars),
                query_keys=qkeys,
                interpolated=True,
                base_url_provenance=base_prov,
                ambiguity_status=ambig,
                variable_chain=chain,
                resolution_depth=max_seen_depth,
                limitations=lims,
                evidence_refs=[f"L{expr.start_point[0] + 1}"],
            )
        norm_p, qkeys = normalize_endpoint_from_url(cleaned)
        filtered_vars = sorted(set(pvars + _PATH_PLACEHOLDER_RE.findall(norm_p)) - stripped_vars)
        if not norm_p.startswith("/") or is_placeholder_only_path(norm_p):
            final_ambig = "DYNAMIC_URL"
        elif filtered_vars:
            final_ambig = "TEMPLATE"
        else:
            final_ambig = "EXACT"
        return _ResolvedUrlTrace(
            resolved_url=joined,
            resolved_path=norm_p,
            path_vars=filtered_vars,
            query_keys=qkeys,
            interpolated=bool(filtered_vars),
            base_url_provenance=base_prov
            if base_prov != "NONE"
            else ("STATIC_CONSTANT" if chain else "NONE"),
            ambiguity_status=final_ambig,
            variable_chain=chain,
            resolution_depth=max_seen_depth,
            limitations=lims,
            evidence_refs=[f"L{expr.start_point[0] + 1}"],
        )

    if expr.type == "binary_operator":
        op_children = [node_text(c, src) for c in expr.children if not c.is_named]
        if "+" in op_children:
            left_n = expr.child_by_field_name("left")
            right_n = expr.child_by_field_name("right")
            if left_n is not None and right_n is not None:
                l_res = resolve_python_url_expr(
                    left_n,
                    src,
                    bindings,
                    max_depth=max_depth,
                    _depth=_depth + 1,
                    _visiting=_visiting,
                )
                r_res = resolve_python_url_expr(
                    right_n,
                    src,
                    bindings,
                    max_depth=max_depth,
                    _depth=_depth + 1,
                    _visiting=_visiting,
                )
                combined_chain = l_res.variable_chain + r_res.variable_chain
                combined_lims = l_res.limitations + r_res.limitations
                m_depth = max(l_res.resolution_depth, r_res.resolution_depth)
                # Reject immediately on cycle/depth/conditional
                for st in (l_res.ambiguity_status, r_res.ambiguity_status):
                    if st in (
                        "CYCLE_DETECTED",
                        "DEPTH_EXCEEDED",
                        "CONDITIONAL_BRANCH",
                        "UNKNOWN_HELPER",
                        "ENV_DEPENDENT",
                    ):
                        suffix = (
                            r_res.resolved_path
                            if r_res.resolved_path.startswith("/")
                            else "<dynamic>"
                        )
                        return _ResolvedUrlTrace(
                            resolved_url="",
                            resolved_path=suffix,
                            path_vars=sorted(set(l_res.path_vars + r_res.path_vars)),
                            query_keys=sorted(set(l_res.query_keys + r_res.query_keys)),
                            interpolated=l_res.interpolated or r_res.interpolated,
                            base_url_provenance=l_res.base_url_provenance
                            if l_res.ambiguity_status == st
                            else r_res.base_url_provenance,
                            ambiguity_status=st,
                            variable_chain=combined_chain,
                            resolution_depth=m_depth,
                            limitations=combined_lims,
                            evidence_refs=l_res.evidence_refs + r_res.evidence_refs,
                        )
                if l_res.resolved_url and r_res.resolved_url:
                    joined = _compose_url(l_res.resolved_url, r_res.resolved_url)
                    norm_p, qkeys = normalize_endpoint_from_url(joined)
                    pvars = sorted(
                        set(
                            l_res.path_vars + r_res.path_vars + _PATH_PLACEHOLDER_RE.findall(norm_p)
                        )
                    )
                    return _ResolvedUrlTrace(
                        resolved_url=joined,
                        resolved_path=norm_p,
                        path_vars=pvars,
                        query_keys=qkeys,
                        interpolated=bool(pvars),
                        base_url_provenance=(
                            l_res.base_url_provenance
                            if l_res.base_url_provenance != "NONE"
                            else r_res.base_url_provenance
                        ),
                        ambiguity_status="TEMPLATE" if pvars else "EXACT",
                        variable_chain=combined_chain,
                        resolution_depth=m_depth,
                        limitations=combined_lims,
                        evidence_refs=l_res.evidence_refs + r_res.evidence_refs,
                    )

    if expr.type == "identifier":
        vname = node_text(expr, src)
        if vname in _visiting:
            return _ResolvedUrlTrace(
                resolved_url="",
                resolved_path="<dynamic>",
                path_vars=[],
                query_keys=[],
                interpolated=False,
                base_url_provenance="CYCLE_OR_DEPTH_EXCEEDED",
                ambiguity_status="CYCLE_DETECTED",
                variable_chain=[vname],
                resolution_depth=_depth,
                limitations=[f"Cyclic variable reference detected for '{vname}'"],
                evidence_refs=[f"L{expr.start_point[0] + 1}"],
            )
        state = bindings.get(vname)
        if state is None or not state.nodes:
            return _ResolvedUrlTrace(
                resolved_url="",
                resolved_path="<dynamic>",
                path_vars=[],
                query_keys=[],
                interpolated=False,
                base_url_provenance="DYNAMIC",
                ambiguity_status="DYNAMIC_URL",
                variable_chain=[vname],
                resolution_depth=_depth,
                limitations=[f"Identifier '{vname}' has no statically resolvable constant binding"],
                evidence_refs=[f"L{expr.start_point[0] + 1}"],
            )
        if state.conditional or len(state.nodes) > 1:
            branch_paths: set[str] = set()
            for bnode in state.nodes:
                sub_b = resolve_python_url_expr(
                    bnode,
                    src,
                    bindings,
                    max_depth=max_depth,
                    _depth=_depth + 1,
                    _visiting=_visiting | {vname},
                )
                branch_paths.add(sub_b.resolved_path or sub_b.resolved_url or "<dynamic>")
            if len(branch_paths) > 1 or state.conditional:
                return _ResolvedUrlTrace(
                    resolved_url="",
                    resolved_path="<dynamic>",
                    path_vars=[],
                    query_keys=[],
                    interpolated=False,
                    base_url_provenance="CONDITIONAL_BRANCH",
                    ambiguity_status="CONDITIONAL_BRANCH",
                    variable_chain=[vname],
                    resolution_depth=_depth + 1,
                    limitations=[
                        f"Conditional branches assign '{vname}' across {sorted(branch_paths)}"
                    ],
                    evidence_refs=[f"L{state.nodes[0].start_point[0] + 1}"],
                )
        sub = resolve_python_url_expr(
            state.nodes[-1],
            src,
            bindings,
            max_depth=max_depth,
            _depth=_depth + 1,
            _visiting=_visiting | {vname},
        )
        return _ResolvedUrlTrace(
            resolved_url=sub.resolved_url,
            resolved_path=sub.resolved_path,
            path_vars=sub.path_vars,
            query_keys=sub.query_keys,
            interpolated=sub.interpolated,
            base_url_provenance=(
                "STATIC_CONSTANT"
                if sub.base_url_provenance in ("NONE", "LITERAL_URL") and sub.resolved_url
                else sub.base_url_provenance
            ),
            ambiguity_status=sub.ambiguity_status,
            variable_chain=[vname, *sub.variable_chain],
            resolution_depth=max(_depth + 1, sub.resolution_depth),
            limitations=sub.limitations,
            evidence_refs=[f"{vname}@L{state.nodes[-1].start_point[0] + 1}", *sub.evidence_refs],
        )

    if expr.type == "conditional_expression":
        return _ResolvedUrlTrace(
            resolved_url="",
            resolved_path="<dynamic>",
            path_vars=[],
            query_keys=[],
            interpolated=False,
            base_url_provenance="CONDITIONAL_BRANCH",
            ambiguity_status="CONDITIONAL_BRANCH",
            variable_chain=[],
            resolution_depth=_depth,
            limitations=["Conditional ternary URL expression requires abstention"],
            evidence_refs=[f"L{expr.start_point[0] + 1}"],
        )

    if expr.type == "call":
        fn_txt = node_text(expr.child_by_field_name("function"), src)
        args_n = expr.child_by_field_name("arguments")
        if fn_txt in ("urljoin", "urllib.parse.urljoin") and args_n is not None:
            pargs = [c for c in args_n.children if c.type not in ("(", ")", ",")]
            if len(pargs) >= 2:
                b_res = resolve_python_url_expr(
                    pargs[0],
                    src,
                    bindings,
                    max_depth=max_depth,
                    _depth=_depth + 1,
                    _visiting=_visiting,
                )
                t_res = resolve_python_url_expr(
                    pargs[1],
                    src,
                    bindings,
                    max_depth=max_depth,
                    _depth=_depth + 1,
                    _visiting=_visiting,
                )
                if b_res.resolved_url and t_res.resolved_url:
                    joined = _compose_url(b_res.resolved_url, t_res.resolved_url)
                    norm_p, qkeys = normalize_endpoint_from_url(joined)
                    pvars = sorted(set(t_res.path_vars + _PATH_PLACEHOLDER_RE.findall(norm_p)))
                    return _ResolvedUrlTrace(
                        resolved_url=joined,
                        resolved_path=norm_p,
                        path_vars=pvars,
                        query_keys=qkeys,
                        interpolated=bool(pvars),
                        base_url_provenance="STATIC_CONSTANT",
                        ambiguity_status="TEMPLATE" if pvars else "EXACT",
                        variable_chain=b_res.variable_chain + t_res.variable_chain,
                        resolution_depth=max(b_res.resolution_depth, t_res.resolution_depth),
                        limitations=b_res.limitations + t_res.limitations,
                        evidence_refs=b_res.evidence_refs + t_res.evidence_refs,
                    )
        return _ResolvedUrlTrace(
            resolved_url="",
            resolved_path="<dynamic>",
            path_vars=[],
            query_keys=[],
            interpolated=False,
            base_url_provenance="UNKNOWN_HELPER",
            ambiguity_status="UNKNOWN_HELPER",
            variable_chain=[],
            resolution_depth=_depth,
            limitations=[f"Unknown helper call '{fn_txt}' cannot be statically evaluated"],
            evidence_refs=[f"L{expr.start_point[0] + 1}"],
        )

    return _ResolvedUrlTrace(
        resolved_url="",
        resolved_path="<dynamic>",
        path_vars=[],
        query_keys=[],
        interpolated=False,
        base_url_provenance="DYNAMIC",
        ambiguity_status="DYNAMIC_URL",
        variable_chain=[],
        resolution_depth=_depth,
        limitations=[f"Unsupported or runtime URL expression ({expr.type})"],
        evidence_refs=[f"L{expr.start_point[0] + 1}"],
    )


def resolve_js_url_expr(
    expr: Node,
    src: bytes,
    bindings: dict[str, _BindingState],
    *,
    max_depth: int = 8,
    _depth: int = 0,
    _visiting: frozenset[str] = frozenset(),
) -> _ResolvedUrlTrace:
    """Resolve a JS/TS URL AST expression within depth and cycle bounds."""
    if _depth > max_depth:
        return _ResolvedUrlTrace(
            resolved_url="",
            resolved_path="<dynamic>",
            path_vars=[],
            query_keys=[],
            interpolated=False,
            base_url_provenance="CYCLE_OR_DEPTH_EXCEEDED",
            ambiguity_status="DEPTH_EXCEEDED",
            variable_chain=[],
            resolution_depth=_depth,
            limitations=[
                f"Variable/expression resolution depth exceeded max_resolution_depth={max_depth}"
            ],
            evidence_refs=[],
        )

    raw_text = node_text(expr, src)
    if _looks_like_env_expr(raw_text) and expr.type in (
        "member_expression",
        "subscript_expression",
    ):
        return _ResolvedUrlTrace(
            resolved_url="",
            resolved_path="<dynamic>",
            path_vars=[],
            query_keys=[],
            interpolated=False,
            base_url_provenance="ENV_VAR",
            ambiguity_status="ENV_DEPENDENT",
            variable_chain=[],
            resolution_depth=_depth,
            limitations=[
                f"Environment-dependent URL expression '{raw_text[:80]}' cannot be confirmed"
            ],
            evidence_refs=[f"L{expr.start_point[0] + 1}"],
        )

    if expr.type == "string":
        lit = unquote_string_literal(raw_text)
        norm_p, qkeys = normalize_endpoint_from_url(lit)
        prov = "LITERAL_URL" if lit.startswith(("http://", "https://")) else "NONE"
        return _ResolvedUrlTrace(
            resolved_url=lit,
            resolved_path=norm_p,
            path_vars=sorted(_PATH_PLACEHOLDER_RE.findall(norm_p)),
            query_keys=qkeys,
            interpolated=False,
            base_url_provenance=prov,
            ambiguity_status="EXACT",
            variable_chain=[],
            resolution_depth=_depth,
            limitations=[],
            evidence_refs=[f"L{expr.start_point[0] + 1}"],
        )

    if expr.type == "template_string":
        parts: list[str] = []
        pvars: list[str] = []
        chain: list[str] = []
        lims: list[str] = []
        max_seen_depth = _depth
        base_prov = "NONE"
        ambig = "TEMPLATE"
        for child in expr.children:
            if child.type == "string_fragment":
                parts.append(node_text(child, src))
            elif child.type == "template_substitution":
                named = [c for c in child.children if c.is_named]
                inner = named[0] if named else None
                if (
                    inner is not None
                    and inner.type == "identifier"
                    and node_text(inner, src) in bindings
                ):
                    sub = resolve_js_url_expr(
                        inner,
                        src,
                        bindings,
                        max_depth=max_depth,
                        _depth=_depth + 1,
                        _visiting=_visiting,
                    )
                    max_seen_depth = max(max_seen_depth, sub.resolution_depth)
                    chain.extend(sub.variable_chain)
                    lims.extend(sub.limitations)
                    if sub.ambiguity_status in (
                        "ENV_DEPENDENT",
                        "UNKNOWN_HELPER",
                        "CONDITIONAL_BRANCH",
                        "CYCLE_DETECTED",
                        "DEPTH_EXCEEDED",
                    ):
                        ambig = sub.ambiguity_status
                        base_prov = sub.base_url_provenance
                        parts.append(f"{{{node_text(inner, src)}}}")
                        pvars.append(node_text(inner, src))
                    elif sub.resolved_url:
                        parts.append(sub.resolved_url)
                        pvars.extend(sub.path_vars)
                        if sub.resolved_url.startswith(("http://", "https://")) and len(parts) == 1:
                            base_prov = "STATIC_CONSTANT"
                    else:
                        parts.append(f"{{{node_text(inner, src)}}}")
                        pvars.append(node_text(inner, src))
                elif inner is not None and _looks_like_env_expr(node_text(inner, src)):
                    ambig = "ENV_DEPENDENT"
                    base_prov = "ENV_VAR"
                    lims.append("Template literal references process.env")
                    parts.append(f"{{{node_text(inner, src)}}}")
                elif inner is not None and inner.type == "call_expression":
                    inner_fn = node_text(inner.child_by_field_name("function"), src)
                    if inner_fn in ("encodeURIComponent", "encodeURI", "String", "Number"):
                        iargs = inner.child_by_field_name("arguments")
                        first_arg = None
                        if iargs is not None:
                            pargs = [c for c in iargs.children if c.type not in ("(", ")", ",")]
                            if pargs:
                                first_arg = pargs[0]
                        raw_p = node_text(first_arg, src) if first_arg is not None else "param"
                        iname = re.sub(r"[^A-Za-z0-9_]", "_", raw_p.strip()) or "param"
                        parts.append(f"{{{iname}}}")
                        pvars.append(iname)
                    else:
                        ambig = "UNKNOWN_HELPER"
                        base_prov = "UNKNOWN_HELPER"
                        lims.append("Template literal calls unresolved helper function")
                        parts.append("{dynamic}")
                else:
                    iname = re.sub(r"[^A-Za-z0-9_]", "_", node_text(inner, src) or "param")
                    parts.append(f"{{{iname}}}")
                    pvars.append(iname)

        joined = "".join(parts)
        cleaned, stripped_vars = strip_leading_base_var(joined)
        if ambig in (
            "ENV_DEPENDENT",
            "UNKNOWN_HELPER",
            "CONDITIONAL_BRANCH",
            "CYCLE_DETECTED",
            "DEPTH_EXCEEDED",
        ):
            norm_p, qkeys = normalize_endpoint_from_url(cleaned)
            return _ResolvedUrlTrace(
                resolved_url="",
                resolved_path=norm_p if norm_p.startswith("/") else "<dynamic>",
                path_vars=sorted(set(pvars) - stripped_vars),
                query_keys=qkeys,
                interpolated=True,
                base_url_provenance=base_prov,
                ambiguity_status=ambig,
                variable_chain=chain,
                resolution_depth=max_seen_depth,
                limitations=lims,
                evidence_refs=[f"L{expr.start_point[0] + 1}"],
            )
        norm_p, qkeys = normalize_endpoint_from_url(cleaned)
        filtered_vars = sorted(set(pvars + _PATH_PLACEHOLDER_RE.findall(norm_p)) - stripped_vars)
        if not norm_p.startswith("/") or is_placeholder_only_path(norm_p):
            final_ambig = "DYNAMIC_URL"
        elif filtered_vars:
            final_ambig = "TEMPLATE"
        else:
            final_ambig = "EXACT"
        return _ResolvedUrlTrace(
            resolved_url=joined,
            resolved_path=norm_p,
            path_vars=filtered_vars,
            query_keys=qkeys,
            interpolated=bool(filtered_vars),
            base_url_provenance=base_prov
            if base_prov != "NONE"
            else ("STATIC_CONSTANT" if chain else "NONE"),
            ambiguity_status=final_ambig,
            variable_chain=chain,
            resolution_depth=max_seen_depth,
            limitations=lims,
            evidence_refs=[f"L{expr.start_point[0] + 1}"],
        )

    if expr.type == "binary_expression":
        op_tokens = [node_text(c, src) for c in expr.children if not c.is_named]
        if "+" in op_tokens:
            left_n = expr.child_by_field_name("left")
            right_n = expr.child_by_field_name("right")
            if left_n is not None and right_n is not None:
                l_res = resolve_js_url_expr(
                    left_n,
                    src,
                    bindings,
                    max_depth=max_depth,
                    _depth=_depth + 1,
                    _visiting=_visiting,
                )
                r_res = resolve_js_url_expr(
                    right_n,
                    src,
                    bindings,
                    max_depth=max_depth,
                    _depth=_depth + 1,
                    _visiting=_visiting,
                )
                for st in (l_res.ambiguity_status, r_res.ambiguity_status):
                    if st in (
                        "CYCLE_DETECTED",
                        "DEPTH_EXCEEDED",
                        "CONDITIONAL_BRANCH",
                        "UNKNOWN_HELPER",
                        "ENV_DEPENDENT",
                    ):
                        suffix = (
                            r_res.resolved_path
                            if r_res.resolved_path.startswith("/")
                            else "<dynamic>"
                        )
                        return _ResolvedUrlTrace(
                            resolved_url="",
                            resolved_path=suffix,
                            path_vars=sorted(set(l_res.path_vars + r_res.path_vars)),
                            query_keys=sorted(set(l_res.query_keys + r_res.query_keys)),
                            interpolated=l_res.interpolated or r_res.interpolated,
                            base_url_provenance=l_res.base_url_provenance
                            if l_res.ambiguity_status == st
                            else r_res.base_url_provenance,
                            ambiguity_status=st,
                            variable_chain=l_res.variable_chain + r_res.variable_chain,
                            resolution_depth=max(l_res.resolution_depth, r_res.resolution_depth),
                            limitations=l_res.limitations + r_res.limitations,
                            evidence_refs=l_res.evidence_refs + r_res.evidence_refs,
                        )
                if l_res.resolved_url and r_res.resolved_url:
                    joined = _compose_url(l_res.resolved_url, r_res.resolved_url)
                    norm_p, qkeys = normalize_endpoint_from_url(joined)
                    pvars = sorted(
                        set(
                            l_res.path_vars + r_res.path_vars + _PATH_PLACEHOLDER_RE.findall(norm_p)
                        )
                    )
                    return _ResolvedUrlTrace(
                        resolved_url=joined,
                        resolved_path=norm_p,
                        path_vars=pvars,
                        query_keys=qkeys,
                        interpolated=bool(pvars),
                        base_url_provenance=(
                            l_res.base_url_provenance
                            if l_res.base_url_provenance != "NONE"
                            else r_res.base_url_provenance
                        ),
                        ambiguity_status="TEMPLATE" if pvars else "EXACT",
                        variable_chain=l_res.variable_chain + r_res.variable_chain,
                        resolution_depth=max(l_res.resolution_depth, r_res.resolution_depth),
                        limitations=l_res.limitations + r_res.limitations,
                        evidence_refs=l_res.evidence_refs + r_res.evidence_refs,
                    )

    if expr.type == "new_expression":
        ctor = node_text(expr.child_by_field_name("constructor"), src)
        args_n = expr.child_by_field_name("arguments")
        if ctor == "URL" and args_n is not None:
            pargs = [c for c in args_n.children if c.type not in ("(", ")", ",")]
            if len(pargs) == 1:
                return resolve_js_url_expr(
                    pargs[0],
                    src,
                    bindings,
                    max_depth=max_depth,
                    _depth=_depth + 1,
                    _visiting=_visiting,
                )
            if len(pargs) >= 2:
                p_res = resolve_js_url_expr(
                    pargs[0],
                    src,
                    bindings,
                    max_depth=max_depth,
                    _depth=_depth + 1,
                    _visiting=_visiting,
                )
                b_res = resolve_js_url_expr(
                    pargs[1],
                    src,
                    bindings,
                    max_depth=max_depth,
                    _depth=_depth + 1,
                    _visiting=_visiting,
                )
                if b_res.resolved_url and p_res.resolved_url:
                    joined = _compose_url(b_res.resolved_url, p_res.resolved_url)
                    norm_p, qkeys = normalize_endpoint_from_url(joined)
                    pvars = sorted(set(p_res.path_vars + _PATH_PLACEHOLDER_RE.findall(norm_p)))
                    return _ResolvedUrlTrace(
                        resolved_url=joined,
                        resolved_path=norm_p,
                        path_vars=pvars,
                        query_keys=qkeys,
                        interpolated=bool(pvars),
                        base_url_provenance="STATIC_CONSTANT",
                        ambiguity_status="TEMPLATE" if pvars else "EXACT",
                        variable_chain=b_res.variable_chain + p_res.variable_chain,
                        resolution_depth=max(b_res.resolution_depth, p_res.resolution_depth),
                        limitations=b_res.limitations + p_res.limitations,
                        evidence_refs=b_res.evidence_refs + p_res.evidence_refs,
                    )

    if expr.type == "identifier":
        vname = node_text(expr, src)
        if vname in _visiting:
            return _ResolvedUrlTrace(
                resolved_url="",
                resolved_path="<dynamic>",
                path_vars=[],
                query_keys=[],
                interpolated=False,
                base_url_provenance="CYCLE_OR_DEPTH_EXCEEDED",
                ambiguity_status="CYCLE_DETECTED",
                variable_chain=[vname],
                resolution_depth=_depth,
                limitations=[f"Cyclic variable reference detected for '{vname}'"],
                evidence_refs=[f"L{expr.start_point[0] + 1}"],
            )
        state = bindings.get(vname)
        if state is None or not state.nodes:
            return _ResolvedUrlTrace(
                resolved_url="",
                resolved_path="<dynamic>",
                path_vars=[],
                query_keys=[],
                interpolated=False,
                base_url_provenance="DYNAMIC",
                ambiguity_status="DYNAMIC_URL",
                variable_chain=[vname],
                resolution_depth=_depth,
                limitations=[f"Identifier '{vname}' has no statically resolvable constant binding"],
                evidence_refs=[f"L{expr.start_point[0] + 1}"],
            )
        if state.conditional or len(state.nodes) > 1:
            return _ResolvedUrlTrace(
                resolved_url="",
                resolved_path="<dynamic>",
                path_vars=[],
                query_keys=[],
                interpolated=False,
                base_url_provenance="CONDITIONAL_BRANCH",
                ambiguity_status="CONDITIONAL_BRANCH",
                variable_chain=[vname],
                resolution_depth=_depth + 1,
                limitations=[
                    f"Conditional branches for '{vname}' cannot resolve deterministically"
                ],
                evidence_refs=[f"L{state.nodes[0].start_point[0] + 1}"],
            )
        sub = resolve_js_url_expr(
            state.nodes[-1],
            src,
            bindings,
            max_depth=max_depth,
            _depth=_depth + 1,
            _visiting=_visiting | {vname},
        )
        return _ResolvedUrlTrace(
            resolved_url=sub.resolved_url,
            resolved_path=sub.resolved_path,
            path_vars=sub.path_vars,
            query_keys=sub.query_keys,
            interpolated=sub.interpolated,
            base_url_provenance=(
                "STATIC_CONSTANT"
                if sub.base_url_provenance in ("NONE", "LITERAL_URL") and sub.resolved_url
                else sub.base_url_provenance
            ),
            ambiguity_status=sub.ambiguity_status,
            variable_chain=[vname, *sub.variable_chain],
            resolution_depth=max(_depth + 1, sub.resolution_depth),
            limitations=sub.limitations,
            evidence_refs=[f"{vname}@L{state.nodes[-1].start_point[0] + 1}", *sub.evidence_refs],
        )

    if expr.type == "ternary_expression":
        return _ResolvedUrlTrace(
            resolved_url="",
            resolved_path="<dynamic>",
            path_vars=[],
            query_keys=[],
            interpolated=False,
            base_url_provenance="CONDITIONAL_BRANCH",
            ambiguity_status="CONDITIONAL_BRANCH",
            variable_chain=[],
            resolution_depth=_depth,
            limitations=["Ternary URL branch requires abstention"],
            evidence_refs=[f"L{expr.start_point[0] + 1}"],
        )

    if expr.type == "call_expression":
        fn_txt = node_text(expr.child_by_field_name("function"), src)
        return _ResolvedUrlTrace(
            resolved_url="",
            resolved_path="<dynamic>",
            path_vars=[],
            query_keys=[],
            interpolated=False,
            base_url_provenance="UNKNOWN_HELPER",
            ambiguity_status="UNKNOWN_HELPER",
            variable_chain=[],
            resolution_depth=_depth,
            limitations=[f"Unknown helper call '{fn_txt}' cannot be statically evaluated"],
            evidence_refs=[f"L{expr.start_point[0] + 1}"],
        )

    return _ResolvedUrlTrace(
        resolved_url="",
        resolved_path="<dynamic>",
        path_vars=[],
        query_keys=[],
        interpolated=False,
        base_url_provenance="DYNAMIC",
        ambiguity_status="DYNAMIC_URL",
        variable_chain=[],
        resolution_depth=_depth,
        limitations=[f"Unsupported or runtime URL expression ({expr.type})"],
        evidence_refs=[f"L{expr.start_point[0] + 1}"],
    )


def apply_client_base_url(
    url_trace: _ResolvedUrlTrace,
    client_var_name: str,
    client_bases: dict[str, Node],
    src: bytes,
    bindings: dict[str, _BindingState],
    *,
    language: LanguageName,
    max_depth: int,
) -> _ResolvedUrlTrace:
    """Compose client base_url/baseURL with resolved relative endpoint path if available."""
    base_node = client_bases.get(client_var_name)
    if base_node is None or not url_trace.resolved_url:
        return url_trace
    if url_trace.resolved_url.startswith(("http://", "https://")):
        return url_trace
    b_res = (
        resolve_python_url_expr(base_node, src, bindings, max_depth=max_depth)
        if language == "python"
        else resolve_js_url_expr(base_node, src, bindings, max_depth=max_depth)
    )
    if b_res.ambiguity_status in (
        "ENV_DEPENDENT",
        "UNKNOWN_HELPER",
        "CONDITIONAL_BRANCH",
        "CYCLE_DETECTED",
        "DEPTH_EXCEEDED",
    ):
        return _ResolvedUrlTrace(
            resolved_url="",
            resolved_path=url_trace.resolved_path
            if url_trace.resolved_path.startswith("/")
            else "<dynamic>",
            path_vars=url_trace.path_vars,
            query_keys=url_trace.query_keys,
            interpolated=url_trace.interpolated,
            base_url_provenance=b_res.base_url_provenance,
            ambiguity_status=b_res.ambiguity_status,
            variable_chain=b_res.variable_chain + url_trace.variable_chain,
            resolution_depth=max(b_res.resolution_depth, url_trace.resolution_depth),
            limitations=b_res.limitations + url_trace.limitations,
            evidence_refs=b_res.evidence_refs + url_trace.evidence_refs,
        )
    if not b_res.resolved_url:
        return url_trace
    joined = _compose_url(b_res.resolved_url, url_trace.resolved_url)
    norm_p, qkeys = normalize_endpoint_from_url(joined)
    pvars = sorted(set(url_trace.path_vars + _PATH_PLACEHOLDER_RE.findall(norm_p)))
    return _ResolvedUrlTrace(
        resolved_url=joined,
        resolved_path=norm_p,
        path_vars=pvars,
        query_keys=sorted(set(url_trace.query_keys + qkeys)),
        interpolated=bool(pvars),
        base_url_provenance="CLIENT_BASE_URL",
        ambiguity_status="TEMPLATE" if pvars else "EXACT",
        variable_chain=[
            f"{client_var_name}.base_url",
            *b_res.variable_chain,
            *url_trace.variable_chain,
        ],
        resolution_depth=max(b_res.resolution_depth, url_trace.resolution_depth),
        limitations=b_res.limitations + url_trace.limitations,
        evidence_refs=b_res.evidence_refs + url_trace.evidence_refs,
    )


def build_resolved_request_model(
    *,
    language: LanguageName,
    file_path: str,
    start_line: int,
    end_line: int,
    http_method: str,
    method_confidence: str,
    url_expression: str,
    trace: _ResolvedUrlTrace | None,
    client_library: str,
    excerpt: str,
    operation_identity: OperationIdentity | None,
) -> ResolvedRequestExpression:
    """Construct immutable ResolvedRequestExpression from a trace."""
    rid_raw = f"{file_path}:{start_line}:{end_line}:{http_method}:{url_expression}"
    rid = f"req-{hashlib.sha256(rid_raw.encode('utf-8')).hexdigest()[:12]}"
    if trace is None:
        return ResolvedRequestExpression(
            request_id=rid,
            language=language,
            file_path=file_path,
            start_line=start_line,
            end_line=end_line,
            http_method=http_method,
            method_confidence=method_confidence,  # type: ignore[arg-type]
            url_expression=url_expression,
            resolved_url="",
            resolved_path="<dynamic>",
            path_confidence="DYNAMIC" if url_expression else "MISSING",
            base_url_provenance="DYNAMIC" if url_expression else "NONE",
            ambiguity_status="MISSING",
            client_library=client_library,
            excerpt=excerpt,
            operation_identity=operation_identity,
        )

    pconf = "MISSING"
    if not trace.resolved_path or trace.resolved_path == "<dynamic>":
        pconf = "DYNAMIC" if trace.ambiguity_status != "MISSING" else "MISSING"
    elif trace.ambiguity_status in (
        "ENV_DEPENDENT",
        "UNKNOWN_HELPER",
        "CONDITIONAL_BRANCH",
        "CYCLE_DETECTED",
        "DEPTH_EXCEEDED",
        "DYNAMIC_URL",
    ):
        pconf = "DYNAMIC"
    elif trace.interpolated or "{" in trace.resolved_path:
        pconf = "TEMPLATE"
    else:
        pconf = "EXACT"

    resolved_op = operation_identity
    ambig = trace.ambiguity_status
    if method_confidence in ("DYNAMIC", "MISSING"):
        ambig = "DYNAMIC_METHOD" if method_confidence == "DYNAMIC" else "MISSING"
        resolved_op = None
    elif method_confidence == "UNSUPPORTED":
        ambig = "UNSUPPORTED_CLIENT"
        resolved_op = None

    if (
        resolved_op is None
        and method_confidence in ("EXACT", "DEFAULTED")
        and pconf in ("EXACT", "TEMPLATE")
    ):
        if trace.resolved_path.startswith("/") and not is_placeholder_only_path(
            trace.resolved_path
        ):
            resolved_op = try_build_operation_identity(http_method, trace.resolved_path)

    return ResolvedRequestExpression(
        request_id=rid,
        language=language,
        file_path=file_path,
        start_line=start_line,
        end_line=end_line,
        http_method=http_method,
        method_confidence=method_confidence,  # type: ignore[arg-type]
        url_expression=url_expression,
        resolved_url=trace.resolved_url,
        resolved_path=trace.resolved_path,
        path_confidence=pconf,  # type: ignore[arg-type]
        base_url_provenance=trace.base_url_provenance,  # type: ignore[arg-type]
        variable_chain=trace.variable_chain,
        resolution_depth=trace.resolution_depth,
        resolution_limitations=trace.limitations,
        operation_identity=resolved_op,
        ambiguity_status=ambig,  # type: ignore[arg-type]
        client_library=client_library,
        excerpt=excerpt,
        evidence_references=trace.evidence_refs,
    )


def resolve_scope_bindings(
    call_node: Node,
    src: bytes,
    language: LanguageName,
    *,
    max_nodes: int = 25_000,
    max_depth: int = 128,
) -> tuple[dict[str, _BindingState], dict[str, Node]]:
    """Merge module/file bindings with enclosing function bindings (enclosing wins if safe)."""
    root = call_node
    while root.parent is not None:
        root = root.parent
    scope = (
        enclosing_scope(call_node, ("function_definition", "module"))
        if language == "python"
        else enclosing_scope(
            call_node, ("function_declaration", "arrow_function", "method_definition", "program")
        )
    )
    if language == "python":
        mod_b, mod_c = collect_python_bindings(root, src, max_nodes=max_nodes, max_depth=max_depth)
        if scope == root:
            return mod_b, mod_c
        loc_b, loc_c = collect_python_bindings(scope, src, max_nodes=max_nodes, max_depth=max_depth)
    else:
        mod_b, mod_c = collect_js_bindings(root, src, max_nodes=max_nodes, max_depth=max_depth)
        if scope == root:
            return mod_b, mod_c
        loc_b, loc_c = collect_js_bindings(scope, src, max_nodes=max_nodes, max_depth=max_depth)

    merged_b = dict(mod_b)
    for k, v in loc_b.items():
        merged_b[k] = v
    merged_c = dict(mod_c)
    merged_c.update(loc_c)
    return merged_b, merged_c
