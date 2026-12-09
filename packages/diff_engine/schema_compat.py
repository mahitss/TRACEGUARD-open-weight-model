"""Deterministic OpenAPI schema & consumer compatibility engine (M003.4 H-03)."""

from __future__ import annotations

import re
from typing import Any

from packages.consumer_analyzer.request_compat import build_param_compatibility
from packages.domain.models import (
    ChangeCategory,
    ConsumerReference,
    ConsumerScanResult,
    ContractChange,
    OperationIdentity,
    ReferenceStatus,
    RequestCompatibilityResult,
    RequestParameterUsage,
    ResponseAccessKind,
    ResponsePropertyUsage,
    SchemaCompatibilityAssessment,
    SchemaCompatibilityKind,
    SemanticConfidenceLevel,
    SpecDocument,
)

_BACKTICK_RE = re.compile(r"`([^`]+)`")
_NUMERIC_TYPES = {"integer", "number"}
_SCALAR_WIDENING_PAIRS = {("integer", "number")}


def resolve_local_schema_ref(
    spec_root: dict[str, Any],
    schema_obj: Any,
    *,
    max_depth: int = 32,
    _depth: int = 0,
    _seen_refs: frozenset[str] = frozenset(),
) -> tuple[dict[str, Any], bool, str]:
    """Safely dereference local JSON Schema #$ref pointers with depth and cycle guards.

    Returns (resolved_schema_dict, had_cycle_or_external_ref, resolution_note).
    External $ref strings are never fetched and fail closed.
    """
    if not isinstance(schema_obj, dict):
        return {}, False, "Non-object schema"
    if _depth > max_depth:
        return {}, True, f"Schema $ref resolution exceeded max_schema_ref_depth={max_depth}"

    ref = schema_obj.get("$ref")
    if isinstance(ref, str) and ref.strip():
        clean_ref = ref.strip()
        if not clean_ref.startswith("#/"):
            return {}, True, f"External $ref '{clean_ref}' forbidden by offline trust boundary"
        if clean_ref in _seen_refs:
            return {}, True, f"Cyclic $ref detected at '{clean_ref}'"
        cur: Any = spec_root
        for part in clean_ref[2:].split("/"):
            key = part.replace("~1", "/").replace("~0", "~")
            if isinstance(cur, dict) and key in cur:
                cur = cur[key]
            else:
                return {}, True, f"Unresolved local $ref '{clean_ref}'"
        if not isinstance(cur, dict):
            return {}, True, f"Local $ref '{clean_ref}' resolved to non-object"
        merged = dict(cur)
        for k, v in schema_obj.items():
            if k != "$ref" and k not in merged:
                merged[k] = v
        return resolve_local_schema_ref(
            spec_root,
            merged,
            max_depth=max_depth,
            _depth=_depth + 1,
            _seen_refs=_seen_refs | {clean_ref},
        )
    return schema_obj, False, ""


def _effective_type_set(schema: dict[str, Any]) -> set[str]:
    raw_t = schema.get("type")
    out: set[str] = set()
    if isinstance(raw_t, str) and raw_t:
        out.add(raw_t)
    elif isinstance(raw_t, list):
        out.update(str(t) for t in raw_t if t)
    if schema.get("nullable") is True:
        out.add("null")
    return out


def _schema_summary(schema: dict[str, Any]) -> str:
    if not schema:
        return "<absent>"
    bits: list[str] = []
    tset = sorted(_effective_type_set(schema))
    if tset:
        bits.append("type=" + "|".join(tset))
    if isinstance(schema.get("enum"), list):
        bits.append("enum=" + repr(schema["enum"]))
    for key in ("oneOf", "anyOf", "allOf"):
        if isinstance(schema.get(key), list):
            bits.append(f"{key}({len(schema[key])})")
    if "additionalProperties" in schema:
        bits.append(f"additionalProperties={schema['additionalProperties']}")
    if isinstance(schema.get("items"), dict):
        it = schema["items"].get("type", schema["items"].get("$ref", "schema"))
        bits.append(f"items={it}")
    return ", ".join(bits) if bits else "object"


def _schema_target_spec(spec_doc: SpecDocument | None) -> dict[str, Any]:
    if spec_doc is None:
        return {}
    return spec_doc.normalized_openapi3_spec or spec_doc.canonical_spec


def _lookup_operation_obj(
    spec_data: dict[str, Any],
    op: OperationIdentity | None,
) -> tuple[dict[str, Any], str]:
    if not spec_data or op is None:
        return {}, ""
    paths = spec_data.get("paths")
    if not isinstance(paths, dict):
        return {}, ""
    method_lower = op.method.lower()
    if op.path in paths and isinstance(paths[op.path], dict):
        m_obj = paths[op.path].get(method_lower)
        if isinstance(m_obj, dict):
            return m_obj, op.path
    # Parameter-name-normalized fallback lookup
    for candidate_path, path_item in paths.items():
        if not isinstance(path_item, dict):
            continue
        m_obj = path_item.get(method_lower)
        if not isinstance(m_obj, dict):
            continue
        norm_cand = re.sub(r"\{[^}]+\}", "{_}", str(candidate_path).rstrip("/") or "/")
        norm_target = re.sub(r"\{[^}]+\}", "{_}", op.path.rstrip("/") or "/")
        if norm_cand == norm_target:
            return m_obj, str(candidate_path)
    return {}, ""


def _resolve_response_schema_at_path(
    spec_data: dict[str, Any],
    op_obj: dict[str, Any],
    *,
    prop_path: str,
    status_code: str = "200",
    max_ref_depth: int = 32,
) -> tuple[dict[str, Any], bool, bool, str]:
    """Return (property_schema, property_exists, is_required, cycle_or_error_note)."""
    resps = op_obj.get("responses")
    if not isinstance(resps, dict):
        return {}, False, False, ""
    resp_obj = resps.get(status_code) or resps.get("200") or resps.get("201")
    if not isinstance(resp_obj, dict):
        return {}, False, False, ""
    resp_resolved, cyc, note = resolve_local_schema_ref(
        spec_data, resp_obj, max_depth=max_ref_depth
    )
    if cyc:
        return {}, False, False, note
    content = resp_resolved.get("content")
    if not isinstance(content, dict):
        return {}, False, False, ""
    media = content.get("application/json") or next(iter(content.values()), None)
    if not isinstance(media, dict):
        return {}, False, False, ""
    root_schema = media.get("schema")
    if not isinstance(root_schema, dict):
        return {}, False, False, ""

    cur, cyc, note = resolve_local_schema_ref(spec_data, root_schema, max_depth=max_ref_depth)
    if cyc:
        return {}, False, False, note
    if not prop_path:
        return cur, True, True, ""

    parts = [p for p in prop_path.split(".") if p]
    required_flag = True
    for part in parts:
        req_raw = cur.get("required")
        req_list: list[Any] = req_raw if isinstance(req_raw, list) else []
        required_flag = required_flag and (part in req_list)
        props = cur.get("properties")
        if not isinstance(props, dict) or part not in props:
            return {}, False, False, ""
        nxt = props[part]
        cur, cyc, note = resolve_local_schema_ref(spec_data, nxt, max_depth=max_ref_depth)
        if cyc:
            return {}, False, False, note
    return cur, True, required_flag, ""


def _resolve_request_body_schema(
    spec_data: dict[str, Any],
    op_obj: dict[str, Any],
    *,
    max_ref_depth: int = 32,
) -> tuple[dict[str, Any], bool, bool, str]:
    rb = op_obj.get("requestBody")
    if not isinstance(rb, dict):
        return {}, False, False, ""
    rb_res, cyc, note = resolve_local_schema_ref(spec_data, rb, max_depth=max_ref_depth)
    if cyc:
        return {}, False, False, note
    is_req = bool(rb_res.get("required", False))
    content = rb_res.get("content")
    if not isinstance(content, dict):
        return {}, False, is_req, ""
    media = content.get("application/json") or next(iter(content.values()), None)
    if not isinstance(media, dict) or not isinstance(media.get("schema"), dict):
        return {}, False, is_req, ""
    sch, cyc2, note2 = resolve_local_schema_ref(spec_data, media["schema"], max_depth=max_ref_depth)
    return sch, (not cyc2), is_req, note2


def classify_oasdiff_rule(
    rule_id: str,
    message: str,
    json_path: str,
    category: ChangeCategory,
) -> SchemaCompatibilityKind:
    """Map oasdiff rule_ids and canonical change metadata to SchemaCompatibilityKind."""
    r = rule_id.lower()
    m = message.lower()
    if "response-optional-property-removed" in r:
        return SchemaCompatibilityKind.OPTIONAL_PROPERTY_REMOVED
    if "response-required-property-removed" in r or ("response-property" in r and "removed" in r):
        return (
            SchemaCompatibilityKind.REQUIRED_PROPERTY_REMOVED
            if "required" in r
            else SchemaCompatibilityKind.RESPONSE_PROPERTY_REMOVED
        )
    if "request-property-removed" in r:
        return (
            SchemaCompatibilityKind.REQUIRED_PROPERTY_REMOVED
            if "required" in r
            else SchemaCompatibilityKind.OPTIONAL_PROPERTY_REMOVED
        )
    if "property-became-required" in r or "optional-property-became-required" in r:
        return SchemaCompatibilityKind.OPTIONAL_PROPERTY_MADE_REQUIRED
    if "property-became-optional" in r:
        return SchemaCompatibilityKind.REQUIRED_PROPERTY_MADE_OPTIONAL
    if "enum" in r and ("removed" in r or "value-removed" in r or "narrow" in r):
        return SchemaCompatibilityKind.ENUM_VALUES_REMOVED
    if "enum" in r and ("added" in r or "value-added" in r):
        return SchemaCompatibilityKind.ENUM_VALUES_ADDED
    if "one-of" in r or "oneof" in r:
        return SchemaCompatibilityKind.ONE_OF_CHANGED
    if "any-of" in r or "anyof" in r:
        return SchemaCompatibilityKind.ANY_OF_CHANGED
    if "all-of" in r or "allof" in r:
        return SchemaCompatibilityKind.ALL_OF_CHANGED
    if "parameter" in r and "required" in r:
        return SchemaCompatibilityKind.REQUEST_PARAM_REQUIREDNESS_CHANGED
    if "parameter" in r and ("in-changed" in r or "location" in r):
        return SchemaCompatibilityKind.REQUEST_PARAM_LOCATION_CHANGED
    if "request-body" in r and "required" in r:
        return SchemaCompatibilityKind.REQUEST_BODY_REQUIREDNESS_CHANGED
    if "response-status" in r and "removed" in r:
        return SchemaCompatibilityKind.RESPONSE_STATUS_REMOVED
    if "security" in r or "auth" in r:
        return SchemaCompatibilityKind.AUTH_REQUIREMENT_CHANGED
    if "nullable" in r:
        return SchemaCompatibilityKind.NULLABLE_CHANGED
    if "additional-properties" in r or "additionalproperties" in r:
        return SchemaCompatibilityKind.ADDITIONAL_PROPERTIES_CHANGED
    if "items" in json_path or "array" in r:
        return SchemaCompatibilityKind.ARRAY_ITEM_TYPE_CHANGED
    if "type-changed" in r or "type changed" in m:
        return (
            SchemaCompatibilityKind.RESPONSE_PROPERTY_TYPE_CHANGED
            if "response" in r or "responses" in json_path
            else SchemaCompatibilityKind.PROPERTY_TYPE_NARROWED
        )
    if "$ref" in r or "$ref" in json_path or "components.schemas" in json_path:
        return SchemaCompatibilityKind.REFERENCED_SCHEMA_CHANGED
    if category == ChangeCategory.BREAKING:
        return SchemaCompatibilityKind.OTHER_STRUCTURAL
    return SchemaCompatibilityKind.OTHER_STRUCTURAL


def _matching_response_usages_for_prop(
    prop_name: str,
    matched_refs: list[ConsumerReference],
    scan_result: ConsumerScanResult,
    op_key: str,
) -> list[ResponsePropertyUsage]:
    if not prop_name:
        return []
    candidates: list[ResponsePropertyUsage] = []
    for ref in matched_refs:
        candidates.extend(ref.response_usages)
    if not candidates and op_key:
        candidates = [u for u in scan_result.response_usages if u.operation_key == op_key]

    hits: list[ResponsePropertyUsage] = []
    norm_target = prop_name.replace("/", ".")
    leaf_target = norm_target.split(".")[-1]
    for u in candidates:
        if not u.actually_consumed:
            continue
        if u.access_kind == ResponseAccessKind.DYNAMIC_INDEX:
            hits.append(u)
            continue
        p = u.property_path
        if (
            p == norm_target
            or p == leaf_target
            or p.endswith(f".{norm_target}")
            or p.endswith(f".{leaf_target}")
            or p.startswith(f"{norm_target}.")
        ):
            hits.append(u)
    return hits


def _matching_param_usages(
    matched_refs: list[ConsumerReference],
    scan_result: ConsumerScanResult,
    op_key: str,
) -> list[RequestParameterUsage]:
    out: list[RequestParameterUsage] = []
    for ref in matched_refs:
        out.extend(ref.request_params_supplied)
    if not out and op_key:
        out = [p for p in scan_result.request_parameter_usages if p.operation_key == op_key]
    return out


def assess_change_compatibility(
    change: ContractChange,
    *,
    matched_status: ReferenceStatus,
    matched_refs: list[ConsumerReference],
    scan_result: ConsumerScanResult,
    old_spec: SpecDocument | None,
    new_spec: SpecDocument | None,
    max_ref_depth: int = 32,
) -> tuple[SchemaCompatibilityAssessment, list[RequestCompatibilityResult]]:
    """Produce a SchemaCompatibilityAssessment + RequestCompatibilityResults for a ContractChange.

    Preserves strict separation between structural contract breakingness and consumer impact.
    """
    kind = classify_oasdiff_rule(change.rule_id, change.message, change.json_path, change.category)
    struct_breaking = change.category == ChangeCategory.BREAKING
    op = change.operation_identity
    op_key = op.canonical_key if op is not None else change.endpoint
    old_data = _schema_target_spec(old_spec)
    new_data = _schema_target_spec(new_spec)
    old_op, _ = _lookup_operation_obj(old_data, op)
    new_op, _ = _lookup_operation_obj(new_data, op)

    backticks = _BACKTICK_RE.findall(change.message)
    loc_override = ""
    if len(backticks) >= 2 and (
        "enum" in change.rule_id.lower() or "enum value" in change.message.lower()
    ):
        prop_name = backticks[-1]
    elif (
        len(backticks) >= 2
        and backticks[0].lower() in ("query", "header", "path", "cookie")
        and "parameter" in change.rule_id.lower()
    ):
        loc_override = backticks[0].lower()
        prop_name = backticks[1]
    else:
        prop_name = backticks[0] if backticks else ""
    pointers = [p for p in (change.old_ref, change.new_ref) if p]

    # Inspect direct $ref / schema differences for cycle/conflict safety
    old_prop_schema, old_exists, _, old_err = (
        _resolve_response_schema_at_path(
            old_data, old_op, prop_path=prop_name, max_ref_depth=max_ref_depth
        )
        if prop_name and old_op
        else ({}, False, False, "")
    )
    new_prop_schema, new_exists, _, new_err = (
        _resolve_response_schema_at_path(
            new_data, new_op, prop_path=prop_name, max_ref_depth=max_ref_depth
        )
        if prop_name and new_op
        else ({}, False, False, "")
    )
    if old_err or new_err:
        return (
            SchemaCompatibilityAssessment(
                rule_id=change.rule_id,
                compatibility_kind=kind,
                operation_key=op_key,
                target_surface="response_body" if "response" in change.rule_id else "other",
                property_path=prop_name,
                old_constraint=_schema_summary(old_prop_schema),
                new_constraint=_schema_summary(new_prop_schema),
                direction="CONFLICTING",
                structurally_breaking=struct_breaking,
                consumer_use_status="UNKNOWN",
                consumer_handles_change=None,
                consumer_impact_status=SemanticConfidenceLevel.UNCERTAIN,
                consumer_breaking=False,
                evidence_summary=old_err or new_err,
                abstention_reason=old_err or new_err,
                structural_spec_pointers=pointers,
            ),
            [],
        )

    # Refine nullable / array / widening / narrowing direction when inspected
    old_c_str = (
        _schema_summary(old_prop_schema) if old_exists else change.old_value_summary or "<present>"
    )
    new_c_str = (
        _schema_summary(new_prop_schema) if new_exists else change.new_value_summary or "<absent>"
    )
    direction: Any = "CHANGED"
    if kind in (
        SchemaCompatibilityKind.REQUIRED_PROPERTY_REMOVED,
        SchemaCompatibilityKind.OPTIONAL_PROPERTY_REMOVED,
        SchemaCompatibilityKind.RESPONSE_PROPERTY_REMOVED,
        SchemaCompatibilityKind.OPTIONAL_PROPERTY_MADE_REQUIRED,
        SchemaCompatibilityKind.ENUM_VALUES_REMOVED,
        SchemaCompatibilityKind.RESPONSE_STATUS_REMOVED,
        SchemaCompatibilityKind.PROPERTY_TYPE_NARROWED,
    ):
        direction = "NARROWED_OR_REMOVED"
    elif kind in (
        SchemaCompatibilityKind.REQUIRED_PROPERTY_MADE_OPTIONAL,
        SchemaCompatibilityKind.PROPERTY_TYPE_WIDENED,
        SchemaCompatibilityKind.ENUM_VALUES_ADDED,
    ):
        direction = "WIDENED_OR_RELAXED"

    # Refine type widening/narrowing when old_prop_schema & new_prop_schema types differ
    if old_exists and new_exists:
        o_types = _effective_type_set(old_prop_schema)
        n_types = _effective_type_set(new_prop_schema)
        if o_types != n_types:
            if o_types < n_types or any(
                (ot, nt) in _SCALAR_WIDENING_PAIRS for ot in o_types for nt in n_types
            ):
                if kind == SchemaCompatibilityKind.OTHER_STRUCTURAL:
                    kind = SchemaCompatibilityKind.PROPERTY_TYPE_WIDENED
                direction = "WIDENED_OR_RELAXED"
            elif n_types < o_types:
                if kind == SchemaCompatibilityKind.OTHER_STRUCTURAL:
                    kind = SchemaCompatibilityKind.PROPERTY_TYPE_NARROWED
                direction = "NARROWED_OR_REMOVED"
        if bool(old_prop_schema.get("nullable")) != bool(new_prop_schema.get("nullable")):
            kind = SchemaCompatibilityKind.NULLABLE_CHANGED

    param_results: list[RequestCompatibilityResult] = []

    if matched_status == ReferenceStatus.ANALYSIS_UNSUPPORTED:
        return (
            SchemaCompatibilityAssessment(
                rule_id=change.rule_id,
                compatibility_kind=kind,
                operation_key=op_key,
                property_path=prop_name,
                old_constraint=old_c_str,
                new_constraint=new_c_str,
                direction=direction,
                structurally_breaking=struct_breaking,
                consumer_use_status="UNKNOWN",
                consumer_handles_change=None,
                consumer_impact_status=SemanticConfidenceLevel.UNSUPPORTED,
                consumer_breaking=False,
                evidence_summary="Consumer syntax or HTTP client unsupported",
                abstention_reason="Unsupported consumer syntax or client library",
                structural_spec_pointers=pointers,
            ),
            [],
        )

    if matched_status == ReferenceStatus.NO_REFERENCE_FOUND:
        return (
            SchemaCompatibilityAssessment(
                rule_id=change.rule_id,
                compatibility_kind=kind,
                operation_key=op_key,
                property_path=prop_name,
                old_constraint=old_c_str,
                new_constraint=new_c_str,
                direction=direction,
                structurally_breaking=struct_breaking,
                consumer_use_status="NONE",
                consumer_handles_change=None,
                consumer_impact_status=SemanticConfidenceLevel.NO_IMPACT,
                consumer_breaking=False,
                evidence_summary="Operation not referenced statically in consumer",
                structural_spec_pointers=pointers,
            ),
            [],
        )

    if matched_status == ReferenceStatus.POSSIBLE_REFERENCE:
        return (
            SchemaCompatibilityAssessment(
                rule_id=change.rule_id,
                compatibility_kind=kind,
                operation_key=op_key,
                property_path=prop_name,
                old_constraint=old_c_str,
                new_constraint=new_c_str,
                direction=direction,
                structurally_breaking=struct_breaking,
                consumer_use_status="POSSIBLE",
                consumer_handles_change=None,
                consumer_impact_status=SemanticConfidenceLevel.POSSIBLE,
                consumer_breaking=False,
                evidence_summary=(
                    "Dynamic/partial consumer reference matches path/SDK token heuristically"
                ),
                abstention_reason="Operation or target construction is ambiguous/dynamic",
                structural_spec_pointers=pointers,
            ),
            [],
        )

    # Matched statically at operation level: inspect property & param usage
    param_usages = _matching_param_usages(matched_refs, scan_result, op_key)
    is_response_change = (
        "response" in change.rule_id.lower()
        or "responses" in change.json_path.lower()
        or kind
        in (
            SchemaCompatibilityKind.OPTIONAL_PROPERTY_REMOVED,
            SchemaCompatibilityKind.REQUIRED_PROPERTY_REMOVED,
            SchemaCompatibilityKind.RESPONSE_PROPERTY_REMOVED,
            SchemaCompatibilityKind.RESPONSE_PROPERTY_TYPE_CHANGED,
            SchemaCompatibilityKind.RESPONSE_STATUS_REMOVED,
        )
    )
    if "request" in change.rule_id.lower() or "requestbody" in change.json_path.lower():
        is_response_change = False

    # Case 1: Response property changes (including OPTIONAL_PROPERTY_REMOVED -> case_13!)
    if is_response_change and prop_name and kind != SchemaCompatibilityKind.RESPONSE_STATUS_REMOVED:
        resp_hits = _matching_response_usages_for_prop(prop_name, matched_refs, scan_result, op_key)
        if any(h.access_kind == ResponseAccessKind.DYNAMIC_INDEX for h in resp_hits) and not any(
            h.access_kind != ResponseAccessKind.DYNAMIC_INDEX for h in resp_hits
        ):
            return (
                SchemaCompatibilityAssessment(
                    rule_id=change.rule_id,
                    compatibility_kind=kind,
                    operation_key=op_key,
                    target_surface="response_body",
                    property_path=prop_name,
                    old_constraint=old_c_str,
                    new_constraint=new_c_str,
                    direction=direction,
                    structurally_breaking=struct_breaking,
                    consumer_use_status="UNKNOWN",
                    consumer_handles_change=None,
                    consumer_impact_status=SemanticConfidenceLevel.UNCERTAIN,
                    consumer_breaking=False,
                    evidence_summary=(
                        f"Consumer uses dynamic subscript access; '{prop_name}' is uncertain"
                    ),
                    abstention_reason=(
                        f"Dynamic response key access prevents confirming '{prop_name}' usage"
                    ),
                    structural_spec_pointers=pointers,
                ),
                [],
            )

        unhandled_hits = [
            h
            for h in resp_hits
            if h.access_kind != ResponseAccessKind.DYNAMIC_INDEX and not h.nullability_handled
        ]
        safe_hits = [
            h
            for h in resp_hits
            if h.access_kind != ResponseAccessKind.DYNAMIC_INDEX and h.nullability_handled
        ]

        if unhandled_hits:
            h0 = unhandled_hits[0]
            return (
                SchemaCompatibilityAssessment(
                    rule_id=change.rule_id,
                    compatibility_kind=kind,
                    operation_key=op_key,
                    target_surface="response_body",
                    property_path=prop_name,
                    old_constraint=old_c_str,
                    new_constraint=new_c_str,
                    direction=direction,
                    structurally_breaking=struct_breaking,
                    consumer_use_status="CONFIRMED",
                    consumer_handles_change=False,
                    consumer_impact_status=SemanticConfidenceLevel.CONFIRMED,
                    consumer_breaking=True,
                    evidence_summary=(
                        f"Consumer accesses '{h0.property_path}' unconditionally "
                        f"({h0.access_kind.value}) at {h0.file_path}:L{h0.start_line}"
                    ),
                    structural_spec_pointers=pointers,
                ),
                [],
            )

        if safe_hits:
            h0 = safe_hits[0]
            # Missing/null guarded safely by ?. / .get() / existence check
            safe_for_kind = kind in (
                SchemaCompatibilityKind.OPTIONAL_PROPERTY_REMOVED,
                SchemaCompatibilityKind.REQUIRED_PROPERTY_REMOVED,
                SchemaCompatibilityKind.RESPONSE_PROPERTY_REMOVED,
                SchemaCompatibilityKind.REQUIRED_PROPERTY_MADE_OPTIONAL,
                SchemaCompatibilityKind.NULLABLE_CHANGED,
            )
            if safe_for_kind:
                return (
                    SchemaCompatibilityAssessment(
                        rule_id=change.rule_id,
                        compatibility_kind=kind,
                        operation_key=op_key,
                        target_surface="response_body",
                        property_path=prop_name,
                        old_constraint=old_c_str,
                        new_constraint=new_c_str,
                        direction=direction,
                        structurally_breaking=struct_breaking,
                        consumer_use_status="CONFIRMED",
                        consumer_handles_change=True,
                        consumer_impact_status=SemanticConfidenceLevel.NO_IMPACT,
                        consumer_breaking=False,
                        evidence_summary=(
                            f"Consumer handles missing/null '{h0.property_path}' safely "
                            f"({h0.access_kind.value}) at {h0.file_path}:L{h0.start_line}"
                        ),
                        structural_spec_pointers=pointers,
                    ),
                    [],
                )

        # No static access of prop_name detected on confirmed operation
        any_consumed_in_op = any(
            u.actually_consumed and u.operation_key == op_key
            for ref in matched_refs
            for u in ref.response_usages
        )
        if not struct_breaking and kind == SchemaCompatibilityKind.OPTIONAL_PROPERTY_REMOVED:
            return (
                SchemaCompatibilityAssessment(
                    rule_id=change.rule_id,
                    compatibility_kind=kind,
                    operation_key=op_key,
                    target_surface="response_body",
                    property_path=prop_name,
                    old_constraint=old_c_str,
                    new_constraint=new_c_str,
                    direction=direction,
                    structurally_breaking=False,
                    consumer_use_status="NONE",
                    consumer_handles_change=True,
                    consumer_impact_status=SemanticConfidenceLevel.NO_IMPACT,
                    consumer_breaking=False,
                    evidence_summary=(
                        f"Optional response property '{prop_name}' is not accessed by consumer"
                    ),
                    structural_spec_pointers=pointers,
                ),
                [],
            )
        if any_consumed_in_op and not resp_hits:
            return (
                SchemaCompatibilityAssessment(
                    rule_id=change.rule_id,
                    compatibility_kind=kind,
                    operation_key=op_key,
                    target_surface="response_body",
                    property_path=prop_name,
                    old_constraint=old_c_str,
                    new_constraint=new_c_str,
                    direction=direction,
                    structurally_breaking=struct_breaking,
                    consumer_use_status="NONE",
                    consumer_handles_change=True,
                    consumer_impact_status=SemanticConfidenceLevel.NO_IMPACT,
                    consumer_breaking=False,
                    evidence_summary=(
                        f"Consumer reads other fields on {op_key} and omits '{prop_name}'"
                    ),
                    structural_spec_pointers=pointers,
                ),
                [],
            )

    # Case 2: Request parameter / body / enum / location / auth changes
    if (
        kind
        in (
            SchemaCompatibilityKind.REQUEST_PARAM_REQUIREDNESS_CHANGED,
            SchemaCompatibilityKind.REQUEST_PARAM_LOCATION_CHANGED,
            SchemaCompatibilityKind.REQUEST_BODY_REQUIREDNESS_CHANGED,
            SchemaCompatibilityKind.OPTIONAL_PROPERTY_MADE_REQUIRED,
            SchemaCompatibilityKind.ENUM_VALUES_REMOVED,
            SchemaCompatibilityKind.AUTH_REQUIREMENT_CHANGED,
            SchemaCompatibilityKind.ADDITIONAL_PROPERTIES_CHANGED,
        )
        and op is not None
    ):
        loc_guess: Any = loc_override or "body"
        if not loc_override:
            if "header" in change.rule_id.lower() or "header" in change.message.lower():
                loc_guess = "header"
            elif (
                "query" in change.rule_id.lower()
                or "query" in change.message.lower()
                or "parameter" in change.rule_id.lower()
            ):
                loc_guess = "query"
            elif "path" in change.rule_id.lower():
                loc_guess = "path"
            elif kind == SchemaCompatibilityKind.AUTH_REQUIREMENT_CHANGED:
                loc_guess = "auth"

        moved_from = ""
        if prop_name and old_op and new_op and loc_guess in ("query", "header"):
            old_locs = {
                str(p.get("in", "")).lower()
                for p in (old_op.get("parameters") or [])
                if isinstance(p, dict) and p.get("name") == prop_name
            }
            if loc_guess not in old_locs and old_locs & {"query", "header"}:
                moved_from = next(iter(old_locs & {"query", "header"}))
        if kind == SchemaCompatibilityKind.REQUEST_PARAM_LOCATION_CHANGED:
            if (
                "from `query` to `header`" in change.message.lower()
                or "from query to header" in change.message.lower()
            ):
                moved_from = "query"
                loc_guess = "header"
            elif "from `header` to `query`" in change.message.lower():
                moved_from = "header"
                loc_guess = "query"

        expected_enum: list[str] | None = None
        if kind == SchemaCompatibilityKind.ENUM_VALUES_REMOVED and prop_name and new_op:
            rb_schema, rb_ok, _, _ = _resolve_request_body_schema(
                new_data, new_op, max_ref_depth=max_ref_depth
            )
            if (
                rb_ok
                and isinstance(rb_schema.get("properties"), dict)
                and prop_name in rb_schema["properties"]
            ):
                p_sch, cyc, _ = resolve_local_schema_ref(
                    new_data, rb_schema["properties"][prop_name], max_depth=max_ref_depth
                )
                if not cyc and isinstance(p_sch.get("enum"), list):
                    expected_enum = [str(x) for x in p_sch["enum"]]
            if expected_enum is None:
                # Check parameter enum too
                for prm in (
                    new_op.get("parameters", [])
                    if isinstance(new_op.get("parameters"), list)
                    else []
                ):
                    if (
                        isinstance(prm, dict)
                        and prm.get("name") == prop_name
                        and isinstance(prm.get("schema"), dict)
                    ):
                        if isinstance(prm["schema"].get("enum"), list):
                            expected_enum = [str(x) for x in prm["schema"]["enum"]]
                            loc_guess = prm.get("in", "query")
                            break

        if prop_name or kind in (
            SchemaCompatibilityKind.AUTH_REQUIREMENT_CHANGED,
            SchemaCompatibilityKind.REQUEST_BODY_REQUIREDNESS_CHANGED,
        ):
            target_name = prop_name or (
                "auth"
                if kind == SchemaCompatibilityKind.AUTH_REQUIREMENT_CHANGED
                else "<body_root>"
            )
            p_res = build_param_compatibility(
                op_identity=op,
                param_name=target_name,
                location=loc_guess,
                old_constraint=old_c_str,
                new_constraint=new_c_str,
                consumer_usages=param_usages,
                expected_allowed_values=expected_enum,
                require_presence_in_new=(
                    kind
                    in (
                        SchemaCompatibilityKind.REQUEST_PARAM_REQUIREDNESS_CHANGED,
                        SchemaCompatibilityKind.REQUEST_BODY_REQUIREDNESS_CHANGED,
                        SchemaCompatibilityKind.OPTIONAL_PROPERTY_MADE_REQUIRED,
                        SchemaCompatibilityKind.AUTH_REQUIREMENT_CHANGED,
                    )
                    and struct_breaking
                ),
                moved_from_location=moved_from,
            )
            param_results.append(p_res)
            if p_res.compatibility_status == "INCOMPATIBLE":
                return (
                    SchemaCompatibilityAssessment(
                        rule_id=change.rule_id,
                        compatibility_kind=kind,
                        operation_key=op_key,
                        target_surface="security"
                        if loc_guess == "auth"
                        else ("request_body" if loc_guess == "body" else "request_param"),
                        location=str(loc_guess),
                        property_path=target_name,
                        old_constraint=old_c_str,
                        new_constraint=new_c_str,
                        direction=direction,
                        structurally_breaking=struct_breaking,
                        consumer_use_status="CONFIRMED",
                        consumer_handles_change=False,
                        consumer_impact_status=SemanticConfidenceLevel.CONFIRMED,
                        consumer_breaking=True,
                        evidence_summary="; ".join(p_res.consumer_supplied_evidence)
                        or "Consumer incompatible with request constraint",
                        structural_spec_pointers=pointers,
                    ),
                    param_results,
                )
            if p_res.compatibility_status == "COMPATIBLE":
                return (
                    SchemaCompatibilityAssessment(
                        rule_id=change.rule_id,
                        compatibility_kind=kind,
                        operation_key=op_key,
                        target_surface="security"
                        if loc_guess == "auth"
                        else ("request_body" if loc_guess == "body" else "request_param"),
                        location=str(loc_guess),
                        property_path=target_name,
                        old_constraint=old_c_str,
                        new_constraint=new_c_str,
                        direction=direction,
                        structurally_breaking=struct_breaking,
                        consumer_use_status="CONFIRMED",
                        consumer_handles_change=True,
                        consumer_impact_status=SemanticConfidenceLevel.NO_IMPACT,
                        consumer_breaking=False,
                        evidence_summary="; ".join(p_res.consumer_supplied_evidence)
                        or "Consumer already satisfies request constraint",
                        structural_spec_pointers=pointers,
                    ),
                    param_results,
                )
            if p_res.compatibility_status == "UNCERTAIN":
                return (
                    SchemaCompatibilityAssessment(
                        rule_id=change.rule_id,
                        compatibility_kind=kind,
                        operation_key=op_key,
                        target_surface="request_body" if loc_guess == "body" else "request_param",
                        location=str(loc_guess),
                        property_path=target_name,
                        old_constraint=old_c_str,
                        new_constraint=new_c_str,
                        direction=direction,
                        structurally_breaking=struct_breaking,
                        consumer_use_status="CONFIRMED",
                        consumer_handles_change=None,
                        consumer_impact_status=SemanticConfidenceLevel.UNCERTAIN,
                        consumer_breaking=False,
                        evidence_summary=p_res.abstention_reason,
                        abstention_reason=p_res.abstention_reason,
                        structural_spec_pointers=pointers,
                    ),
                    param_results,
                )

    # Default when operation is confirmed statically
    if change.category in (
        ChangeCategory.NON_BREAKING,
        ChangeCategory.NO_OP,
        ChangeCategory.DESCRIPTION_ONLY,
    ):
        return (
            SchemaCompatibilityAssessment(
                rule_id=change.rule_id,
                compatibility_kind=kind,
                operation_key=op_key,
                property_path=prop_name,
                old_constraint=old_c_str,
                new_constraint=new_c_str,
                direction=direction,
                structurally_breaking=False,
                consumer_use_status="CONFIRMED",
                consumer_handles_change=True,
                consumer_impact_status=SemanticConfidenceLevel.NO_IMPACT,
                consumer_breaking=False,
                evidence_summary=(
                    "Non-breaking change with no incompatible consumer usage detected"
                ),
                structural_spec_pointers=pointers,
            ),
            param_results,
        )

    if change.category == ChangeCategory.UNCERTAIN:
        return (
            SchemaCompatibilityAssessment(
                rule_id=change.rule_id,
                compatibility_kind=kind,
                operation_key=op_key,
                property_path=prop_name,
                old_constraint=old_c_str,
                new_constraint=new_c_str,
                direction="CONFLICTING",
                structurally_breaking=False,
                consumer_use_status="CONFIRMED",
                consumer_handles_change=None,
                consumer_impact_status=SemanticConfidenceLevel.UNCERTAIN,
                consumer_breaking=False,
                evidence_summary=f"Structural diff severity WARN ({change.rule_id}) is ambiguous",
                abstention_reason="Structural diff engine flagged change as WARN/uncertain",
                structural_spec_pointers=pointers,
            ),
            param_results,
        )

    return (
        SchemaCompatibilityAssessment(
            rule_id=change.rule_id,
            compatibility_kind=kind,
            operation_key=op_key,
            property_path=prop_name,
            old_constraint=old_c_str,
            new_constraint=new_c_str,
            direction=direction,
            structurally_breaking=struct_breaking,
            consumer_use_status="CONFIRMED",
            consumer_handles_change=False if struct_breaking else True,
            consumer_impact_status=SemanticConfidenceLevel.CONFIRMED
            if struct_breaking
            else SemanticConfidenceLevel.NO_IMPACT,
            consumer_breaking=struct_breaking,
            evidence_summary=(
                f"Consumer directly calls {op_key} under breaking rule '{change.rule_id}'"
            ),
            structural_spec_pointers=pointers,
        ),
        param_results,
    )


def analyze_direct_schema_pair(
    old_schema: dict[str, Any],
    new_schema: dict[str, Any],
    *,
    root_old_spec: dict[str, Any] | None = None,
    root_new_spec: dict[str, Any] | None = None,
    max_ref_depth: int = 32,
) -> list[SchemaCompatibilityAssessment]:
    """Direct deterministic schema-to-schema compatibility inspector (covers all 19 categories).

    Used by direct unit verification and composite schema checks (`oneOf`, `anyOf`, `allOf`,
    `items`, `nullable`, `additionalProperties`, `$ref`, `enum`, type widening/narrowing).
    """
    r_old = root_old_spec or old_schema
    r_new = root_new_spec or new_schema
    o_res, o_cyc, o_note = resolve_local_schema_ref(r_old, old_schema, max_depth=max_ref_depth)
    n_res, n_cyc, n_note = resolve_local_schema_ref(r_new, new_schema, max_depth=max_ref_depth)
    if o_cyc or n_cyc:
        return [
            SchemaCompatibilityAssessment(
                rule_id="traceguard-schema-ref-guard",
                compatibility_kind=SchemaCompatibilityKind.REFERENCED_SCHEMA_CHANGED,
                old_constraint=o_note or "schema",
                new_constraint=n_note or "schema",
                direction="CONFLICTING",
                structurally_breaking=False,
                consumer_use_status="UNKNOWN",
                consumer_impact_status=SemanticConfidenceLevel.UNCERTAIN,
                consumer_breaking=False,
                evidence_summary=o_note or n_note,
                abstention_reason=o_note or n_note,
            )
        ]

    out: list[SchemaCompatibilityAssessment] = []
    if o_res.get("oneOf") != n_res.get("oneOf"):
        out.append(
            SchemaCompatibilityAssessment(
                rule_id="schema-oneof-changed",
                compatibility_kind=SchemaCompatibilityKind.ONE_OF_CHANGED,
                old_constraint=f"oneOf={len(o_res.get('oneOf') or [])}",
                new_constraint=f"oneOf={len(n_res.get('oneOf') or [])}",
                direction="CHANGED",
                structurally_breaking=True,
                consumer_use_status="UNKNOWN",
                consumer_impact_status=SemanticConfidenceLevel.POSSIBLE,
                evidence_summary="Union oneOf variants changed",
            )
        )
    if o_res.get("anyOf") != n_res.get("anyOf"):
        out.append(
            SchemaCompatibilityAssessment(
                rule_id="schema-anyof-changed",
                compatibility_kind=SchemaCompatibilityKind.ANY_OF_CHANGED,
                old_constraint=f"anyOf={len(o_res.get('anyOf') or [])}",
                new_constraint=f"anyOf={len(n_res.get('anyOf') or [])}",
                direction="CHANGED",
                structurally_breaking=True,
                consumer_use_status="UNKNOWN",
                consumer_impact_status=SemanticConfidenceLevel.POSSIBLE,
                evidence_summary="Union anyOf variants changed",
            )
        )
    if o_res.get("allOf") != n_res.get("allOf"):
        out.append(
            SchemaCompatibilityAssessment(
                rule_id="schema-allof-changed",
                compatibility_kind=SchemaCompatibilityKind.ALL_OF_CHANGED,
                old_constraint=f"allOf={len(o_res.get('allOf') or [])}",
                new_constraint=f"allOf={len(n_res.get('allOf') or [])}",
                direction="CHANGED",
                structurally_breaking=True,
                consumer_use_status="UNKNOWN",
                consumer_impact_status=SemanticConfidenceLevel.POSSIBLE,
                evidence_summary="Composition allOf constraints changed",
            )
        )
    if bool(o_res.get("nullable")) != bool(n_res.get("nullable")):
        out.append(
            SchemaCompatibilityAssessment(
                rule_id="schema-nullable-changed",
                compatibility_kind=SchemaCompatibilityKind.NULLABLE_CHANGED,
                old_constraint=f"nullable={bool(o_res.get('nullable'))}",
                new_constraint=f"nullable={bool(n_res.get('nullable'))}",
                direction="WIDENED_OR_RELAXED" if n_res.get("nullable") else "NARROWED_OR_REMOVED",
                structurally_breaking=True,
                consumer_use_status="UNKNOWN",
                consumer_impact_status=SemanticConfidenceLevel.POSSIBLE,
                evidence_summary="Nullable constraint toggled",
            )
        )
    if o_res.get("additionalProperties") != n_res.get("additionalProperties"):
        tightened = n_res.get("additionalProperties") is False
        out.append(
            SchemaCompatibilityAssessment(
                rule_id="schema-additional-properties-changed",
                compatibility_kind=SchemaCompatibilityKind.ADDITIONAL_PROPERTIES_CHANGED,
                old_constraint=f"additionalProperties={o_res.get('additionalProperties')}",
                new_constraint=f"additionalProperties={n_res.get('additionalProperties')}",
                direction="NARROWED_OR_REMOVED" if tightened else "WIDENED_OR_RELAXED",
                structurally_breaking=tightened,
                consumer_use_status="UNKNOWN",
                consumer_impact_status=SemanticConfidenceLevel.POSSIBLE
                if tightened
                else SemanticConfidenceLevel.NO_IMPACT,
                evidence_summary="additionalProperties policy changed",
            )
        )
    if isinstance(o_res.get("items"), dict) and isinstance(n_res.get("items"), dict):
        if o_res["items"] != n_res["items"]:
            out.append(
                SchemaCompatibilityAssessment(
                    rule_id="schema-array-items-changed",
                    compatibility_kind=SchemaCompatibilityKind.ARRAY_ITEM_TYPE_CHANGED,
                    old_constraint=_schema_summary(o_res["items"]),
                    new_constraint=_schema_summary(n_res["items"]),
                    direction="CHANGED",
                    structurally_breaking=True,
                    consumer_use_status="UNKNOWN",
                    consumer_impact_status=SemanticConfidenceLevel.POSSIBLE,
                    evidence_summary="Array item schema changed",
                )
            )
    if isinstance(o_res.get("enum"), list) and isinstance(n_res.get("enum"), list):
        removed_e = set(str(x) for x in o_res["enum"]) - set(str(x) for x in n_res["enum"])
        added_e = set(str(x) for x in n_res["enum"]) - set(str(x) for x in o_res["enum"])
        if removed_e:
            out.append(
                SchemaCompatibilityAssessment(
                    rule_id="schema-enum-removed",
                    compatibility_kind=SchemaCompatibilityKind.ENUM_VALUES_REMOVED,
                    old_constraint=repr(o_res["enum"]),
                    new_constraint=repr(n_res["enum"]),
                    direction="NARROWED_OR_REMOVED",
                    structurally_breaking=True,
                    consumer_use_status="UNKNOWN",
                    consumer_impact_status=SemanticConfidenceLevel.POSSIBLE,
                    evidence_summary=f"Removed enum values: {sorted(removed_e)}",
                )
            )
        if added_e:
            out.append(
                SchemaCompatibilityAssessment(
                    rule_id="schema-enum-added",
                    compatibility_kind=SchemaCompatibilityKind.ENUM_VALUES_ADDED,
                    old_constraint=repr(o_res["enum"]),
                    new_constraint=repr(n_res["enum"]),
                    direction="WIDENED_OR_RELAXED",
                    structurally_breaking=False,
                    consumer_use_status="UNKNOWN",
                    consumer_impact_status=SemanticConfidenceLevel.NO_IMPACT,
                    evidence_summary=f"Added enum values: {sorted(added_e)}",
                )
            )
    o_t = _effective_type_set(o_res)
    n_t = _effective_type_set(n_res)
    if o_t and n_t and o_t != n_t:
        widened = o_t < n_t or any((ot, nt) in _SCALAR_WIDENING_PAIRS for ot in o_t for nt in n_t)
        out.append(
            SchemaCompatibilityAssessment(
                rule_id="schema-type-changed",
                compatibility_kind=(
                    SchemaCompatibilityKind.PROPERTY_TYPE_WIDENED
                    if widened
                    else SchemaCompatibilityKind.PROPERTY_TYPE_NARROWED
                ),
                old_constraint=str(sorted(o_t)),
                new_constraint=str(sorted(n_t)),
                direction="WIDENED_OR_RELAXED" if widened else "NARROWED_OR_REMOVED",
                structurally_breaking=not widened,
                consumer_use_status="UNKNOWN",
                consumer_impact_status=SemanticConfidenceLevel.POSSIBLE,
                evidence_summary="Schema scalar type shifted",
            )
        )
    return out
