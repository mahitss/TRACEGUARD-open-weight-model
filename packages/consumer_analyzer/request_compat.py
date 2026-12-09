"""Bounded request-parameter, body, header, content-type, enum, and auth analyzer (H-04)."""

from __future__ import annotations

import hashlib
from typing import Any

from tree_sitter import Node

from packages.consumer_analyzer.ast_utils import LanguageName, node_text, unquote_string_literal
from packages.domain.models import (
    OperationIdentity,
    RequestCompatibilityResult,
    RequestParameterUsage,
    SemanticConfidenceLevel,
)
from packages.security.secrets import scan_and_redact_secrets


def _scalar_literal(node: Node, src: bytes) -> str | None:
    if node.type == "string":
        if any(c.type == "interpolation" for c in node.children):
            return None
        return unquote_string_literal(node_text(node, src))
    if node.type in ("integer", "float", "number", "true", "false"):
        return node_text(node, src)
    return None


def _param_id(file_path: str, line: int, loc: str, name: str) -> str:
    raw = f"{file_path}:{line}:{loc}:{name}"
    return f"prm-{hashlib.sha256(raw.encode('utf-8')).hexdigest()[:12]}"


def extract_python_request_params(
    *,
    file_path: str,
    start_line: int,
    end_line: int,
    excerpt: str,
    src: bytes,
    kw_args: dict[str, Node],
    path_params: list[str],
    url_query_params: list[str],
    op_key: str,
) -> list[RequestParameterUsage]:
    """Extract typed consumer-supplied path/query/header/body/content-type/auth items in Python."""
    usages: list[RequestParameterUsage] = []
    redacted_excerpt = scan_and_redact_secrets(excerpt).redacted_text

    for p in path_params:
        usages.append(
            RequestParameterUsage(
                param_usage_id=_param_id(file_path, start_line, "path", p),
                location="path",
                name=p,
                consumer_supplied="SUPPLIED",
                file_path=file_path,
                start_line=start_line,
                end_line=end_line,
                supporting_excerpt=redacted_excerpt,
                operation_key=op_key,
            )
        )

    for q in url_query_params:
        usages.append(
            RequestParameterUsage(
                param_usage_id=_param_id(file_path, start_line, "query", q),
                location="query",
                name=q,
                consumer_supplied="SUPPLIED",
                file_path=file_path,
                start_line=start_line,
                end_line=end_line,
                supporting_excerpt=redacted_excerpt,
                operation_key=op_key,
            )
        )

    if "params" in kw_args:
        _collect_python_container(
            kw_args["params"],
            location="query",
            file_path=file_path,
            start_line=start_line,
            end_line=end_line,
            excerpt=redacted_excerpt,
            op_key=op_key,
            src=src,
            out=usages,
        )
    if "headers" in kw_args:
        _collect_python_container(
            kw_args["headers"],
            location="header",
            file_path=file_path,
            start_line=start_line,
            end_line=end_line,
            excerpt=redacted_excerpt,
            op_key=op_key,
            src=src,
            out=usages,
        )
    if "json" in kw_args:
        _collect_python_container(
            kw_args["json"],
            location="body",
            file_path=file_path,
            start_line=start_line,
            end_line=end_line,
            excerpt=redacted_excerpt,
            op_key=op_key,
            src=src,
            out=usages,
        )
        usages.append(
            RequestParameterUsage(
                param_usage_id=_param_id(file_path, start_line, "content_type", "application/json"),
                location="content_type",
                name="Content-Type",
                consumer_supplied="SUPPLIED",
                supplied_value_literal="application/json",
                file_path=file_path,
                start_line=start_line,
                end_line=end_line,
                supporting_excerpt=redacted_excerpt,
                operation_key=op_key,
            )
        )
    elif "data" in kw_args:
        _collect_python_container(
            kw_args["data"],
            location="body",
            file_path=file_path,
            start_line=start_line,
            end_line=end_line,
            excerpt=redacted_excerpt,
            op_key=op_key,
            src=src,
            out=usages,
        )
    if "auth" in kw_args:
        usages.append(
            RequestParameterUsage(
                param_usage_id=_param_id(file_path, start_line, "auth", "auth"),
                location="auth",
                name="auth",
                consumer_supplied="SUPPLIED",
                supplied_value_literal="<REDACTED_AUTH>",
                file_path=file_path,
                start_line=start_line,
                end_line=end_line,
                supporting_excerpt=redacted_excerpt,
                operation_key=op_key,
            )
        )
    return usages


def _collect_python_container(
    container_node: Node,
    *,
    location: Any,
    file_path: str,
    start_line: int,
    end_line: int,
    excerpt: str,
    op_key: str,
    src: bytes,
    out: list[RequestParameterUsage],
) -> None:
    if container_node.type == "dictionary":
        has_splat = False
        for ch in container_node.children:
            if ch.type == "dictionary_splat":
                has_splat = True
            elif ch.type == "pair":
                kn = ch.child_by_field_name("key")
                vn = ch.child_by_field_name("value")
                if kn is not None:
                    key_str = unquote_string_literal(node_text(kn, src))
                    if not key_str:
                        continue
                    lit = _scalar_literal(vn, src) if vn is not None else None
                    # Never emit secret header values unredacted
                    if location == "header" and key_str.lower() in {
                        "authorization",
                        "x-api-key",
                        "api-key",
                    }:
                        lit = "<REDACTED>"
                        out.append(
                            RequestParameterUsage(
                                param_usage_id=_param_id(
                                    file_path, start_line, "auth", key_str.lower()
                                ),
                                location="auth",
                                name=key_str.lower(),
                                consumer_supplied="SUPPLIED",
                                supplied_value_literal="<REDACTED>",
                                file_path=file_path,
                                start_line=start_line,
                                end_line=end_line,
                                supporting_excerpt=excerpt,
                                operation_key=op_key,
                            )
                        )
                    if location == "header" and key_str.lower() == "content-type" and lit:
                        out.append(
                            RequestParameterUsage(
                                param_usage_id=_param_id(
                                    file_path, start_line, "content_type", "Content-Type"
                                ),
                                location="content_type",
                                name="Content-Type",
                                consumer_supplied="SUPPLIED",
                                supplied_value_literal=lit,
                                file_path=file_path,
                                start_line=start_line,
                                end_line=end_line,
                                supporting_excerpt=excerpt,
                                operation_key=op_key,
                            )
                        )
                    out.append(
                        RequestParameterUsage(
                            param_usage_id=_param_id(file_path, start_line, location, key_str),
                            location=location,
                            name=key_str.lower() if location == "header" else key_str,
                            consumer_supplied="SUPPLIED",
                            supplied_value_literal=lit,
                            file_path=file_path,
                            start_line=start_line,
                            end_line=end_line,
                            supporting_excerpt=excerpt,
                            operation_key=op_key,
                        )
                    )
        if has_splat:
            out.append(
                RequestParameterUsage(
                    param_usage_id=_param_id(file_path, start_line, location, "<dynamic_splat>"),
                    location=location,
                    name="<dynamic_container>",
                    consumer_supplied="DYNAMIC",
                    is_dynamic_container=True,
                    file_path=file_path,
                    start_line=start_line,
                    end_line=end_line,
                    supporting_excerpt=excerpt,
                    operation_key=op_key,
                )
            )
    else:
        out.append(
            RequestParameterUsage(
                param_usage_id=_param_id(file_path, start_line, location, "<dynamic_expr>"),
                location=location,
                name="<dynamic_container>",
                consumer_supplied="DYNAMIC",
                is_dynamic_container=True,
                file_path=file_path,
                start_line=start_line,
                end_line=end_line,
                supporting_excerpt=excerpt,
                operation_key=op_key,
            )
        )


def extract_js_request_params(
    *,
    file_path: str,
    start_line: int,
    end_line: int,
    excerpt: str,
    src: bytes,
    options_node: Node | None,
    direct_data_node: Node | None,
    path_params: list[str],
    url_query_params: list[str],
    op_key: str,
) -> list[RequestParameterUsage]:
    """Extract typed consumer-supplied path/query/header/body/content-type/auth items in JS/TS."""
    usages: list[RequestParameterUsage] = []
    redacted_excerpt = scan_and_redact_secrets(excerpt).redacted_text

    for p in path_params:
        usages.append(
            RequestParameterUsage(
                param_usage_id=_param_id(file_path, start_line, "path", p),
                location="path",
                name=p,
                consumer_supplied="SUPPLIED",
                file_path=file_path,
                start_line=start_line,
                end_line=end_line,
                supporting_excerpt=redacted_excerpt,
                operation_key=op_key,
            )
        )
    for q in url_query_params:
        usages.append(
            RequestParameterUsage(
                param_usage_id=_param_id(file_path, start_line, "query", q),
                location="query",
                name=q,
                consumer_supplied="SUPPLIED",
                file_path=file_path,
                start_line=start_line,
                end_line=end_line,
                supporting_excerpt=redacted_excerpt,
                operation_key=op_key,
            )
        )

    def _collect_js_obj(obj: Node, loc: Any) -> None:
        if obj.type == "object":
            has_spread = False
            for ch in obj.children:
                if ch.type == "spread_element":
                    has_spread = True
                elif ch.type == "pair":
                    kn = ch.child_by_field_name("key")
                    vn = ch.child_by_field_name("value")
                    if kn is not None:
                        key_str = unquote_string_literal(node_text(kn, src))
                        lit = _scalar_literal(vn, src) if vn is not None else None
                        if loc == "header" and key_str.lower() in {
                            "authorization",
                            "x-api-key",
                            "api-key",
                        }:
                            lit = "<REDACTED>"
                            usages.append(
                                RequestParameterUsage(
                                    param_usage_id=_param_id(
                                        file_path, start_line, "auth", key_str.lower()
                                    ),
                                    location="auth",
                                    name=key_str.lower(),
                                    consumer_supplied="SUPPLIED",
                                    supplied_value_literal="<REDACTED>",
                                    file_path=file_path,
                                    start_line=start_line,
                                    end_line=end_line,
                                    supporting_excerpt=redacted_excerpt,
                                    operation_key=op_key,
                                )
                            )
                        if loc == "header" and key_str.lower() == "content-type" and lit:
                            usages.append(
                                RequestParameterUsage(
                                    param_usage_id=_param_id(
                                        file_path, start_line, "content_type", "Content-Type"
                                    ),
                                    location="content_type",
                                    name="Content-Type",
                                    consumer_supplied="SUPPLIED",
                                    supplied_value_literal=lit,
                                    file_path=file_path,
                                    start_line=start_line,
                                    end_line=end_line,
                                    supporting_excerpt=redacted_excerpt,
                                    operation_key=op_key,
                                )
                            )
                        if key_str:
                            usages.append(
                                RequestParameterUsage(
                                    param_usage_id=_param_id(file_path, start_line, loc, key_str),
                                    location=loc,
                                    name=key_str.lower() if loc == "header" else key_str,
                                    consumer_supplied="SUPPLIED",
                                    supplied_value_literal=lit,
                                    file_path=file_path,
                                    start_line=start_line,
                                    end_line=end_line,
                                    supporting_excerpt=redacted_excerpt,
                                    operation_key=op_key,
                                )
                            )
                elif ch.type == "shorthand_property_identifier":
                    k_str = node_text(ch, src)
                    if k_str:
                        usages.append(
                            RequestParameterUsage(
                                param_usage_id=_param_id(file_path, start_line, loc, k_str),
                                location=loc,
                                name=k_str,
                                consumer_supplied="SUPPLIED",
                                file_path=file_path,
                                start_line=start_line,
                                end_line=end_line,
                                supporting_excerpt=redacted_excerpt,
                                operation_key=op_key,
                            )
                        )
            if has_spread:
                usages.append(
                    RequestParameterUsage(
                        param_usage_id=_param_id(file_path, start_line, loc, "<dynamic_spread>"),
                        location=loc,
                        name="<dynamic_container>",
                        consumer_supplied="DYNAMIC",
                        is_dynamic_container=True,
                        file_path=file_path,
                        start_line=start_line,
                        end_line=end_line,
                        supporting_excerpt=redacted_excerpt,
                        operation_key=op_key,
                    )
                )
        else:
            usages.append(
                RequestParameterUsage(
                    param_usage_id=_param_id(file_path, start_line, loc, "<dynamic_expr>"),
                    location=loc,
                    name="<dynamic_container>",
                    consumer_supplied="DYNAMIC",
                    is_dynamic_container=True,
                    file_path=file_path,
                    start_line=start_line,
                    end_line=end_line,
                    supporting_excerpt=redacted_excerpt,
                    operation_key=op_key,
                )
            )

    if options_node is not None and options_node.type == "object":
        for ch in options_node.children:
            if ch.type == "pair":
                ck = unquote_string_literal(node_text(ch.child_by_field_name("key"), src))
                cv = ch.child_by_field_name("value")
                if cv is None:
                    continue
                if ck == "params":
                    _collect_js_obj(cv, "query")
                elif ck == "headers":
                    _collect_js_obj(cv, "header")
                elif ck == "data":
                    _collect_js_obj(cv, "body")
                elif ck == "body":
                    if cv.type == "call_expression" and "JSON.stringify" in node_text(cv, src):
                        inner_args = cv.child_by_field_name("arguments")
                        pargs = (
                            [c for c in inner_args.children if c.type not in ("(", ")", ",")]
                            if inner_args
                            else []
                        )
                        if pargs:
                            _collect_js_obj(pargs[0], "body")
                        usages.append(
                            RequestParameterUsage(
                                param_usage_id=_param_id(
                                    file_path, start_line, "content_type", "application/json"
                                ),
                                location="content_type",
                                name="Content-Type",
                                consumer_supplied="SUPPLIED",
                                supplied_value_literal="application/json",
                                file_path=file_path,
                                start_line=start_line,
                                end_line=end_line,
                                supporting_excerpt=redacted_excerpt,
                                operation_key=op_key,
                            )
                        )
                    else:
                        _collect_js_obj(cv, "body")
    if direct_data_node is not None:
        _collect_js_obj(direct_data_node, "body")
    return usages


def build_param_compatibility(
    *,
    op_identity: OperationIdentity | None,
    param_name: str,
    location: Any,
    old_constraint: str,
    new_constraint: str,
    consumer_usages: list[RequestParameterUsage],
    expected_allowed_values: list[str] | None = None,
    require_presence_in_new: bool = False,
    forbid_presence_in_new: bool = False,
    moved_from_location: str = "",
) -> RequestCompatibilityResult:
    """Derive a typed RequestCompatibilityResult cleanly from extracted consumer params."""
    matched_for_loc = [
        u
        for u in consumer_usages
        if u.location == location
        and (
            u.name == param_name or (location == "header" and u.name.lower() == param_name.lower())
        )
    ]
    dynamic_containers = [
        u for u in consumer_usages if u.location == location and u.is_dynamic_container
    ]
    all_evidence = [
        f"{u.file_path}:L{u.start_line} {u.location}:"
        f"{u.name}={u.supplied_value_literal or '<expr>'}"
        for u in matched_for_loc
    ]
    first_u = (
        matched_for_loc[0]
        if matched_for_loc
        else (dynamic_containers[0] if dynamic_containers else None)
    )

    if moved_from_location:
        old_loc_hits = [
            u
            for u in consumer_usages
            if u.location == moved_from_location
            and (
                u.name == param_name
                or (moved_from_location == "header" and u.name.lower() == param_name.lower())
            )
        ]
        if old_loc_hits and not matched_for_loc:
            return RequestCompatibilityResult(
                operation_identity=op_identity,
                parameter_identity=param_name,
                parameter_location=location,
                old_constraint=old_constraint,
                new_constraint=new_constraint,
                consumer_supplied_evidence=[
                    f"{u.file_path}:L{u.start_line} supplies '{u.name}' "
                    f"in old location '{moved_from_location}'"
                    for u in old_loc_hits
                ],
                compatibility_status="INCOMPATIBLE",
                confidence=SemanticConfidenceLevel.CONFIRMED,
                file_path=old_loc_hits[0].file_path,
                start_line=old_loc_hits[0].start_line,
                end_line=old_loc_hits[0].end_line,
            )

    if expected_allowed_values is not None and matched_for_loc:
        for u in matched_for_loc:
            if u.supplied_value_literal is not None:
                if u.supplied_value_literal not in expected_allowed_values:
                    return RequestCompatibilityResult(
                        operation_identity=op_identity,
                        parameter_identity=param_name,
                        parameter_location=location,
                        old_constraint=old_constraint,
                        new_constraint=new_constraint,
                        consumer_supplied_evidence=all_evidence,
                        compatibility_status="INCOMPATIBLE",
                        confidence=SemanticConfidenceLevel.CONFIRMED,
                        file_path=u.file_path,
                        start_line=u.start_line,
                        end_line=u.end_line,
                    )
                return RequestCompatibilityResult(
                    operation_identity=op_identity,
                    parameter_identity=param_name,
                    parameter_location=location,
                    old_constraint=old_constraint,
                    new_constraint=new_constraint,
                    consumer_supplied_evidence=all_evidence,
                    compatibility_status="COMPATIBLE",
                    confidence=SemanticConfidenceLevel.NO_IMPACT,
                    file_path=u.file_path,
                    start_line=u.start_line,
                    end_line=u.end_line,
                )
        return RequestCompatibilityResult(
            operation_identity=op_identity,
            parameter_identity=param_name,
            parameter_location=location,
            old_constraint=old_constraint,
            new_constraint=new_constraint,
            consumer_supplied_evidence=all_evidence,
            compatibility_status="UNCERTAIN",
            confidence=SemanticConfidenceLevel.UNCERTAIN,
            abstention_reason=(
                f"Value supplied for '{param_name}' is non-literal/dynamic; "
                "enum compatibility cannot be verified"
            ),
            file_path=matched_for_loc[0].file_path,
            start_line=matched_for_loc[0].start_line,
            end_line=matched_for_loc[0].end_line,
        )

    if forbid_presence_in_new and matched_for_loc:
        return RequestCompatibilityResult(
            operation_identity=op_identity,
            parameter_identity=param_name,
            parameter_location=location,
            old_constraint=old_constraint,
            new_constraint=new_constraint,
            consumer_supplied_evidence=all_evidence,
            compatibility_status="INCOMPATIBLE",
            confidence=SemanticConfidenceLevel.CONFIRMED,
            file_path=matched_for_loc[0].file_path,
            start_line=matched_for_loc[0].start_line,
            end_line=matched_for_loc[0].end_line,
        )

    if require_presence_in_new:
        if matched_for_loc:
            return RequestCompatibilityResult(
                operation_identity=op_identity,
                parameter_identity=param_name,
                parameter_location=location,
                old_constraint=old_constraint,
                new_constraint=new_constraint,
                consumer_supplied_evidence=all_evidence,
                compatibility_status="COMPATIBLE",
                confidence=SemanticConfidenceLevel.NO_IMPACT,
                file_path=matched_for_loc[0].file_path,
                start_line=matched_for_loc[0].start_line,
                end_line=matched_for_loc[0].end_line,
            )
        if dynamic_containers or not consumer_usages:
            return RequestCompatibilityResult(
                operation_identity=op_identity,
                parameter_identity=param_name,
                parameter_location=location,
                old_constraint=old_constraint,
                new_constraint=new_constraint,
                consumer_supplied_evidence=[],
                compatibility_status="UNCERTAIN",
                confidence=SemanticConfidenceLevel.UNCERTAIN,
                abstention_reason=(
                    f"Dynamic {location} container or wrapper prevents proving "
                    f"absence of '{param_name}'"
                ),
                file_path=first_u.file_path if first_u else "",
                start_line=first_u.start_line if first_u else None,
                end_line=first_u.end_line if first_u else None,
            )
        # Closed static dict/object for this operation omits param_name
        closed_same_op = [
            u
            for u in consumer_usages
            if u.location in ("query", "body", "header", "path") and not u.is_dynamic_container
        ]
        if closed_same_op:
            u0 = closed_same_op[0]
            return RequestCompatibilityResult(
                operation_identity=op_identity,
                parameter_identity=param_name,
                parameter_location=location,
                old_constraint=old_constraint,
                new_constraint=new_constraint,
                consumer_supplied_evidence=[
                    f"{u0.file_path}:L{u0.start_line} statically closed request "
                    f"arguments omit '{param_name}'"
                ],
                compatibility_status="INCOMPATIBLE",
                confidence=SemanticConfidenceLevel.CONFIRMED,
                file_path=u0.file_path,
                start_line=u0.start_line,
                end_line=u0.end_line,
            )

    return RequestCompatibilityResult(
        operation_identity=op_identity,
        parameter_identity=param_name,
        parameter_location=location,
        old_constraint=old_constraint,
        new_constraint=new_constraint,
        consumer_supplied_evidence=all_evidence,
        compatibility_status="UNCERTAIN",
        confidence=SemanticConfidenceLevel.UNCERTAIN,
        abstention_reason=f"Insufficient static evidence to verify '{param_name}' compatibility",
    )


def supported_language_name(lang: str) -> LanguageName:
    """Narrow AST language name safely."""
    if lang == "python":
        return "python"
    if lang in ("typescript", "tsx"):
        return "typescript"
    if lang == "javascript":
        return "javascript"
    return "unknown"
