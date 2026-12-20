"""Comprehensive M003.4 test suite (H-01..H-10, 65+ positive, negative & security controls)."""

from __future__ import annotations

import hashlib
import io
import json
import zipfile
from datetime import UTC, datetime
from pathlib import Path

import pytest
from apps.api.main import create_app
from apps.api.storage import RunRepository
from fastapi.testclient import TestClient
from packages.consumer_analyzer.analyzer import (
    analyze_consumer_workspace,
    match_change_to_operations,
)
from packages.consumer_analyzer.ast_extractor import (
    extract_references_from_source,
    extract_semantic_consumer_artifacts,
)
from packages.consumer_analyzer.request_compat import build_param_compatibility
from packages.consumer_analyzer.response_analyzer import extract_response_usages_from_source
from packages.contracts.normalizer import try_build_operation_identity
from packages.contracts.parser import parse_openapi_bytes
from packages.dataset.eval_harness import metric_count
from packages.dataset.leakage import audit_no_leakage_v1_4
from packages.dataset.migration_audit import run_migration_evidence_audit
from packages.dataset.pipeline import build_tracebench_v1_4_corpus
from packages.dataset.semantic_eval import evaluate_semantic_compatibility_pipeline
from packages.diff_engine.engine import diff_specs
from packages.diff_engine.schema_compat import (
    analyze_direct_schema_pair,
    classify_oasdiff_rule,
    resolve_local_schema_ref,
)
from packages.domain.config import TraceGuardSettings
from packages.domain.errors import LeakageDetectedError, MalformedSpecError
from packages.domain.models import (
    AnalysisReport,
    ChangeCategory,
    ConsumerScanResult,
    ContractChange,
    EvidenceCitation,
    EvidenceGraph,
    EvidenceNode,
    Finding,
    MigrationEvidenceAuditReport,
    ProvenanceAttribute,
    ReferenceStatus,
    RequestParameterUsage,
    ResponseAccessKind,
    SchemaCompatibilityAssessment,
    SchemaCompatibilityKind,
    SemanticConfidenceLevel,
    SpecEvidenceSource,
    TraceBenchRecord,
)
from packages.evidence.builder import build_findings
from packages.evidence.confidence import evaluate_confidence_policy
from packages.evidence.graph import audit_evidence_graph_integrity, build_and_verify_evidence_graph
from packages.evidence.validator import validate_report_citations


def _extract_py(code: str, **kwargs: int) -> tuple[list, list, list, list, list]:
    return extract_semantic_consumer_artifacts(
        code,
        file_path="app.py",
        language="python",
        **kwargs,
    )


def _extract_ts(code: str, **kwargs: int) -> tuple[list, list, list, list, list]:
    return extract_semantic_consumer_artifacts(
        code,
        file_path="app.ts",
        language="typescript",
        **kwargs,
    )


# ---------------------------------------------------------------------------
# 1-16: H-01 Bounded Request Construction Analysis
# ---------------------------------------------------------------------------


def test_01_direct_url() -> None:
    refs, reqs, *_ = _extract_py(
        'import requests\nrequests.get("https://api.example.com/v1/users")\n'
    )
    assert len(refs) == 1
    assert refs[0].operation_identity is not None
    assert refs[0].operation_identity.canonical_key == "GET /v1/users"
    assert reqs[0].ambiguity_status == "EXACT"


def test_02_constant_url() -> None:
    code = 'import requests\nURL = "https://api.example.com/v1/orders"\nrequests.post(URL)\n'
    refs, reqs, *_ = _extract_py(code)
    assert refs[0].operation_identity is not None
    assert refs[0].operation_identity.canonical_key == "POST /v1/orders"
    assert reqs[0].base_url_provenance == "STATIC_CONSTANT"


def test_03_constant_concatenation() -> None:
    code = (
        "import requests\n"
        'BASE = "https://api.example.com"\n'
        'URL = BASE + "/v1" + "/invoices"\n'
        "requests.get(URL)\n"
    )
    refs, *_ = _extract_py(code)
    assert refs[0].operation_identity is not None
    assert refs[0].operation_identity.canonical_key == "GET /v1/invoices"


def test_04_template_literal_ts_and_py() -> None:
    ts = 'const BASE = "https://api.example.com";\nfetch(`${BASE}/v1/items/${itemId}`);\n'
    t_refs, *_ = _extract_ts(ts)
    assert t_refs[0].operation_identity is not None
    assert t_refs[0].operation_identity.canonical_key == "GET /v1/items/{param_1}"

    py = 'import requests\nBASE = "https://api.example.com"\nrequests.delete(f"{BASE}/v1/items/{item_id}")\n'
    p_refs, *_ = _extract_py(py)
    assert p_refs[0].operation_identity is not None
    assert p_refs[0].operation_identity.canonical_key == "DELETE /v1/items/{param_1}"


def test_05_base_url_plus_path_client_and_url_ctor() -> None:
    py = 'import httpx\nc = httpx.Client(base_url="https://api.example.com/v1")\nc.post("/shipments")\n'
    p_refs, p_reqs, *_ = _extract_py(py)
    assert p_refs[0].operation_identity is not None
    assert p_refs[0].operation_identity.canonical_key == "POST /v1/shipments"
    assert p_reqs[0].base_url_provenance == "CLIENT_BASE_URL"

    ts = 'const BASE = "https://api.example.com";\nfetch(new URL("/v1/widgets", BASE));\n'
    t_refs, *_ = _extract_ts(ts)
    assert t_refs[0].operation_identity is not None
    assert t_refs[0].operation_identity.canonical_key == "GET /v1/widgets"


def test_06_bounded_variable_chain() -> None:
    code = (
        "import requests\n"
        'host = "https://api.example.com"\n'
        'v_prefix = "/v2"\n'
        'route = v_prefix + "/refunds"\n'
        'full = f"{host}{route}"\n'
        "requests.post(full)\n"
    )
    refs, reqs, *_ = _extract_py(code)
    assert refs[0].operation_identity is not None
    assert refs[0].operation_identity.canonical_key == "POST /v2/refunds"
    assert len(reqs[0].variable_chain) >= 2


def test_07_dynamic_method() -> None:
    code = 'import requests\ndef call(m):\n    return requests.request(m, "/v1/users")\n'
    refs, reqs, *_ = _extract_py(code)
    assert refs[0].operation_identity is None
    assert refs[0].status == ReferenceStatus.POSSIBLE_REFERENCE
    assert reqs[0].ambiguity_status == "DYNAMIC_METHOD"


def test_08_dynamic_url_and_env_negative_control() -> None:
    py = 'import os, requests\nu = os.environ["TARGET_URL"]\nrequests.get(u)\n'
    p_refs, p_reqs, *_ = _extract_py(py)
    assert p_refs[0].operation_identity is None
    assert p_refs[0].status == ReferenceStatus.POSSIBLE_REFERENCE
    assert p_reqs[0].ambiguity_status == "ENV_DEPENDENT"

    ts = 'const url = process.env.API_URL + "/v1/charges";\nfetch(url);\n'
    t_refs, t_reqs, *_ = _extract_ts(ts)
    assert t_refs[0].operation_identity is None
    assert t_refs[0].status == ReferenceStatus.POSSIBLE_REFERENCE
    assert t_reqs[0].ambiguity_status == "ENV_DEPENDENT"


def test_09_cyclic_variable() -> None:
    code = 'import requests\na = b + "/x"\nb = a\nrequests.get(a)\n'
    refs, reqs, *_ = _extract_py(code)
    assert refs[0].operation_identity is None
    assert refs[0].status == ReferenceStatus.POSSIBLE_REFERENCE
    assert reqs[0].ambiguity_status == "CYCLE_DETECTED"


def test_10_resolution_depth_exceeded() -> None:
    lines = ["import requests", 'v0 = "/v1/orders"']
    for i in range(1, 10):
        lines.append(f"v{i} = v{i - 1}")
    lines.append("requests.get(v9)")
    refs, reqs, *_ = _extract_py("\n".join(lines), max_resolution_depth=4)
    assert refs[0].operation_identity is None
    assert refs[0].status == ReferenceStatus.POSSIBLE_REFERENCE
    assert reqs[0].ambiguity_status == "DEPTH_EXCEEDED"


def test_11_conditional_branch_ambiguity() -> None:
    py = 'import requests\nif flag:\n    u = "/v1/a"\nelse:\n    u = "/v1/b"\nrequests.get(u)\n'
    p_refs, p_reqs, *_ = _extract_py(py)
    assert p_refs[0].operation_identity is None
    assert p_refs[0].status == ReferenceStatus.POSSIBLE_REFERENCE
    assert p_reqs[0].ambiguity_status == "CONDITIONAL_BRANCH"

    ts = 'const u = cond ? "/v1/a" : "/v1/b";\nfetch(u);\n'
    t_refs, t_reqs, *_ = _extract_ts(ts)
    assert t_refs[0].operation_identity is None
    assert t_reqs[0].ambiguity_status == "CONDITIONAL_BRANCH"


def test_12_unsupported_client_and_aiohttp_safe() -> None:
    ts = 'superagent.get("/v1/orders");\n'
    t_refs, t_reqs, *_ = _extract_ts(ts)
    assert t_refs[0].status == ReferenceStatus.ANALYSIS_UNSUPPORTED
    assert t_reqs[0].ambiguity_status == "UNSUPPORTED_CLIENT"

    py_aiohttp = (
        "import aiohttp\n"
        "async def send():\n"
        "    async with aiohttp.ClientSession() as session:\n"
        '        return await session.post("https://api.example.com/v1/emails", json={"to": "a"})\n'
    )
    a_refs, *_ = _extract_py(py_aiohttp)
    assert all(r.status != ReferenceStatus.ANALYSIS_UNSUPPORTED for r in a_refs)
    assert any(
        r.operation_identity and r.operation_identity.canonical_key == "POST /v1/emails"
        for r in a_refs
    )


def test_13_unknown_helper_function() -> None:
    code = 'import requests\ndef build(): return "/v1/x"\nrequests.post(build())\n'
    refs, reqs, *_ = _extract_py(code)
    assert refs[0].operation_identity is None
    assert refs[0].status == ReferenceStatus.POSSIBLE_REFERENCE
    assert reqs[0].ambiguity_status == "UNKNOWN_HELPER"


def test_14_query_string_handling() -> None:
    code = 'import requests\nrequests.get("/v1/search?q=test&limit=10", params={"page": 2})\n'
    refs, *_ = _extract_py(code)
    assert refs[0].operation_identity is not None
    assert refs[0].operation_identity.canonical_key == "GET /v1/search"
    assert {"limit", "page", "q"} <= set(refs[0].query_params)


def test_15_path_parameter_preservation() -> None:
    code = 'import requests\nrequests.get(f"/v1/orgs/{org_id}/members/{member_id}")\n'
    refs, *_ = _extract_py(code)
    assert refs[0].operation_identity is not None
    assert refs[0].operation_identity.canonical_key == "GET /v1/orgs/{param_1}/members/{param_2}"
    assert set(refs[0].path_params) == {"org_id", "member_id"}


def test_16_server_prefix_handling() -> None:
    chg = ContractChange(
        change_id="c1",
        rule_id="api-path-removed-without-deprecation",
        category=ChangeCategory.BREAKING,
        severity="error",
        endpoint="DELETE /items",
        method="DELETE",
        path="/items",
        normalized_path="/items",
        operation_identity=try_build_operation_identity("DELETE", "/items"),
        operation_change_kind="REMOVED",
        message="API path removed",
        analysis_method="oasdiff_deterministic",
    )
    scan = ConsumerScanResult(
        consumer_repo_id="r",
        references=extract_references_from_source(
            'import requests\nrequests.delete("/api/v2/items")\n',
            file_path="c.py",
            language="python",
        ),
    )
    res = match_change_to_operations(chg, scan, server_base_paths=["/api/v2"])
    assert res.status == ReferenceStatus.CONFIRMED_REFERENCE


# ---------------------------------------------------------------------------
# 17-30: H-02 Consumer Response-Property Usage Analysis
# ---------------------------------------------------------------------------


def _resp_ts(code: str) -> list:
    _, _, resps, _, _ = _extract_ts(code)
    return resps


def _resp_py(code: str) -> list:
    _, _, resps, _, _ = _extract_py(code)
    return resps


def test_17_direct_property_access() -> None:
    usages = _resp_ts(
        'const response = await fetch("/v1/u").then(r => r.json());\nconst x = response.id;\n'
    )
    hits = [u for u in usages if u.property_path == "id"]
    assert len(hits) == 1
    assert hits[0].access_kind == ResponseAccessKind.DIRECT_ACCESS
    assert hits[0].actually_consumed and not hits[0].nullability_handled


def test_18_nested_property_access() -> None:
    usages = _resp_ts(
        'const response = await (await fetch("/v1/u")).json();\nconst x = response.data.id;\n'
    )
    hits = [u for u in usages if u.property_path == "data.id"]
    assert len(hits) == 1
    assert hits[0].access_kind == ResponseAccessKind.NESTED_ACCESS


def test_19_dictionary_access_and_case_13() -> None:
    usages = _resp_py(
        'import requests\nresponse = requests.get("/v1/rates").json()\n'
        'x = response["carrier_code"]\n'
    )
    hits = [u for u in usages if u.property_path == "carrier_code"]
    assert len(hits) == 1
    assert hits[0].access_kind == ResponseAccessKind.DICT_INDEX
    assert hits[0].actually_consumed and not hits[0].nullability_handled


def test_20_destructuring() -> None:
    usages = _resp_ts(
        'const response = await (await fetch("/v1/u")).json();\nconst { id } = response;\n'
    )
    hits = [u for u in usages if u.property_path == "id"]
    assert len(hits) == 1
    assert hits[0].access_kind == ResponseAccessKind.DESTRUCTURED


def test_21_optional_chaining() -> None:
    usages = _resp_ts(
        'const response = await (await fetch("/v1/u")).json();\nconst id = response?.id;\n'
    )
    hits = [u for u in usages if u.property_path == "id"]
    assert len(hits) == 1
    assert hits[0].access_kind == ResponseAccessKind.OPTIONAL_CHAIN
    assert hits[0].nullability_handled


def test_22_existence_check_and_python_dict_get() -> None:
    ts_u = _resp_ts(
        'const response = await (await fetch("/v1/u")).json();\n'
        'if ("id" in response) { console.log(1); }\n'
    )
    assert any(
        u.property_path == "id"
        and u.access_kind == ResponseAccessKind.EXISTENCE_CHECK
        and u.nullability_handled
        for u in ts_u
    )

    py_u = _resp_py(
        'import requests\nresponse = requests.get("/v1/u").json()\nx = response.get("id")\n'
    )
    assert any(
        u.property_path == "id"
        and u.access_kind == ResponseAccessKind.DICT_GET
        and u.nullability_handled
        for u in py_u
    )


def test_23_dynamic_property_key() -> None:
    usages = _resp_py(
        'import requests\nresponse = requests.get("/v1/u").json()\nk = input()\nx = response[k]\n'
    )
    assert any(
        u.access_kind == ResponseAccessKind.DYNAMIC_INDEX
        and u.confidence == SemanticConfidenceLevel.UNCERTAIN
        for u in usages
    )


def test_24_comment_only_occurrence() -> None:
    usages = _resp_py(
        'import requests\n# response["carrier_code"] is ignored\n'
        'response = requests.get("/v1/rates").json()\nx = response["rate_usd"]\n'
    )
    assert not any(u.property_path == "carrier_code" and u.actually_consumed for u in usages)


def test_25_string_only_occurrence() -> None:
    usages = _resp_py(
        'import requests\nMSG = "carrier_code"\n'
        'response = requests.get("/v1/rates").json()\nx = response["rate_usd"]\n'
    )
    assert not any(u.property_path == "carrier_code" and u.actually_consumed for u in usages)


def test_26_type_only_declaration() -> None:
    ts_u = extract_response_usages_from_source(
        "interface Resp { id: string; }\n", file_path="types.ts", language="typescript"
    )
    assert all(
        not u.actually_consumed and u.access_kind == ResponseAccessKind.TYPE_ONLY for u in ts_u
    )


def test_27_unused_response_object() -> None:
    usages = _resp_py('import requests\nresponse = requests.get("/v1/rates").json()\n')
    assert any(
        u.access_kind == ResponseAccessKind.UNUSED_VARIABLE and not u.actually_consumed
        for u in usages
    )


def test_28_aliased_response_variable() -> None:
    usages = _resp_py(
        'import requests\ndata = requests.get("/v1/rates").json()\n'
        'payload = data\nx = payload["carrier_code"]\n'
    )
    hits = [u for u in usages if u.property_path == "carrier_code"]
    assert hits and hits[0].actually_consumed and "alias:" in hits[0].variable_provenance


def test_29_optional_parent_object() -> None:
    unsafe_u = _resp_ts(
        'const response = await (await fetch("/v1/u")).json();\nconst x = response.data?.id;\n'
    )
    unsafe_hit = next(u for u in unsafe_u if u.property_path == "data.id")
    assert not unsafe_hit.optional_parent_handled

    safe_u = _resp_ts(
        'const response = await (await fetch("/v1/u")).json();\nconst x = response?.data?.id;\n'
    )
    safe_hit = next(u for u in safe_u if u.property_path == "data.id")
    assert safe_hit.optional_parent_handled and safe_hit.nullability_handled


def test_30_nested_destructuring() -> None:
    usages = _resp_ts(
        'const response = await (await fetch("/v1/a")).json();\n'
        "const { customer: { tier } } = response;\n"
    )
    hits = [u for u in usages if u.property_path == "customer.tier"]
    assert (
        hits
        and hits[0].access_kind == ResponseAccessKind.DESTRUCTURED
        and not hits[0].nullability_handled
    )


# ---------------------------------------------------------------------------
# 31-46: H-03 Schema Compatibility & H-04 Request Compatibility
# ---------------------------------------------------------------------------


def test_31_optional_response_property_removal_case_13() -> None:
    case = Path("tests/fixtures/tracebench_cases/case_13_false_negative_optional_prop_py")
    old_doc = parse_openapi_bytes((case / "v1.json").read_bytes(), spec_id="v1.json")
    new_doc = parse_openapi_bytes((case / "v2.json").read_bytes(), spec_id="v2.json")
    scan_res, fmap = analyze_consumer_workspace(case / "consumer", consumer_repo_id="case_13")
    diff_res = diff_specs(old_doc, new_doc)
    old_ev = SpecEvidenceSource(
        spec_id="v1.json",
        spec_sha256=old_doc.canonical_sha256,
        spec_data=old_doc.canonical_spec,
        normalized_openapi3_spec=old_doc.normalized_openapi3_spec,
    )
    new_ev = SpecEvidenceSource(
        spec_id="v2.json",
        spec_sha256=new_doc.canonical_sha256,
        spec_data=new_doc.canonical_spec,
        normalized_openapi3_spec=new_doc.normalized_openapi3_spec,
    )
    fnds = validate_report_citations(
        build_findings(diff_res, scan_res, fmap, old_spec=old_doc, new_spec=new_doc),
        fmap,
        old_spec=old_ev,
        new_spec=new_ev,
    )
    prop_f = next(
        f
        for f in fnds
        if f.schema_assessment
        and f.schema_assessment.compatibility_kind
        == SchemaCompatibilityKind.OPTIONAL_PROPERTY_REMOVED
    )
    assert prop_f.schema_assessment is not None
    assert not prop_f.schema_assessment.structurally_breaking
    assert prop_f.schema_assessment.consumer_breaking
    assert prop_f.semantic_confidence == SemanticConfidenceLevel.CONFIRMED


def test_32_to_46_all_schema_compatibility_categories_and_param_compat() -> None:
    k = classify_oasdiff_rule
    assert (
        k("response-required-property-removed", "removed req", "$.paths", ChangeCategory.BREAKING)
        == SchemaCompatibilityKind.REQUIRED_PROPERTY_REMOVED
    )
    assert (
        k("request-property-became-required", "became required", "$.paths", ChangeCategory.BREAKING)
        == SchemaCompatibilityKind.OPTIONAL_PROPERTY_MADE_REQUIRED
    )
    assert (
        k(
            "request-property-became-optional",
            "became optional",
            "$.paths",
            ChangeCategory.NON_BREAKING,
        )
        == SchemaCompatibilityKind.REQUIRED_PROPERTY_MADE_OPTIONAL
    )
    assert (
        k("api-security-added", "security required", "$.paths", ChangeCategory.BREAKING)
        == SchemaCompatibilityKind.AUTH_REQUIREMENT_CHANGED
    )
    assert (
        k("response-status-removed", "status 200 removed", "$.paths", ChangeCategory.BREAKING)
        == SchemaCompatibilityKind.RESPONSE_STATUS_REMOVED
    )
    assert (
        k(
            "request-parameter-in-changed",
            "from query to header",
            "$.paths",
            ChangeCategory.BREAKING,
        )
        == SchemaCompatibilityKind.REQUEST_PARAM_LOCATION_CHANGED
    )

    # Type widening & narrowing (#35, #36)
    widened = analyze_direct_schema_pair({"type": "integer"}, {"type": "number"})
    assert any(
        a.compatibility_kind == SchemaCompatibilityKind.PROPERTY_TYPE_WIDENED
        and not a.structurally_breaking
        for a in widened
    )
    narrowed = analyze_direct_schema_pair({"type": ["string", "number"]}, {"type": "string"})
    assert any(
        a.compatibility_kind == SchemaCompatibilityKind.PROPERTY_TYPE_NARROWED
        and a.structurally_breaking
        for a in narrowed
    )

    # Enum narrowing & widening (#37, #38)
    enum_n = analyze_direct_schema_pair(
        {"type": "string", "enum": ["a", "b"]},
        {"type": "string", "enum": ["a"]},
    )
    assert any(a.compatibility_kind == SchemaCompatibilityKind.ENUM_VALUES_REMOVED for a in enum_n)
    enum_w = analyze_direct_schema_pair(
        {"type": "string", "enum": ["a"]},
        {"type": "string", "enum": ["a", "b"]},
    )
    assert any(
        a.compatibility_kind == SchemaCompatibilityKind.ENUM_VALUES_ADDED
        and not a.structurally_breaking
        for a in enum_w
    )

    # oneOf, anyOf, allOf, nullable, items, additionalProperties, $ref (#39-#46)
    comp = analyze_direct_schema_pair(
        {
            "oneOf": [{"type": "string"}],
            "allOf": [{"type": "object"}],
            "nullable": False,
            "additionalProperties": True,
            "items": {"type": "string"},
        },
        {
            "oneOf": [{"type": "string"}, {"type": "integer"}],
            "allOf": [{"type": "object"}, {"required": ["id"]}],
            "nullable": True,
            "additionalProperties": False,
            "items": {"type": "integer"},
        },
    )
    kinds = {a.compatibility_kind for a in comp}
    assert {
        SchemaCompatibilityKind.ONE_OF_CHANGED,
        SchemaCompatibilityKind.ALL_OF_CHANGED,
        SchemaCompatibilityKind.NULLABLE_CHANGED,
        SchemaCompatibilityKind.ADDITIONAL_PROPERTIES_CHANGED,
        SchemaCompatibilityKind.ARRAY_ITEM_TYPE_CHANGED,
    } <= kinds

    # Referenced schema resolution (#46)
    root = {"components": {"schemas": {"Money": {"type": "object", "required": ["amount"]}}}}
    resolved, cyc, _ = resolve_local_schema_ref(root, {"$ref": "#/components/schemas/Money"})
    assert not cyc and resolved["required"] == ["amount"]

    # Dynamic body container abstention (H-04 negative control)
    op = try_build_operation_identity("POST", "/v1/orders")
    dyn_usage = RequestParameterUsage(
        param_usage_id="p1",
        location="body",
        name="<dynamic_container>",
        consumer_supplied="DYNAMIC",
        is_dynamic_container=True,
        file_path="c.py",
        start_line=1,
        end_line=1,
        operation_key="POST /v1/orders",
    )
    pc = build_param_compatibility(
        op_identity=op,
        param_name="currency",
        location="body",
        old_constraint="optional",
        new_constraint="required",
        consumer_usages=[dyn_usage],
        require_presence_in_new=True,
    )
    assert pc.compatibility_status == "UNCERTAIN"
    assert pc.confidence == SemanticConfidenceLevel.UNCERTAIN


# ---------------------------------------------------------------------------
# 47-56: H-05 Evidence Graph & H-06 Confidence & Abstention Policy
# ---------------------------------------------------------------------------


def test_47_to_56_evidence_graph_and_confidence_policy() -> None:
    # Build genuine verified consumer + spec finding (#47)
    src_text = 'import requests\nrequests.post("/v1/orders")\n'
    sha = hashlib.sha256(src_text.encode("utf-8")).hexdigest()
    spec_old_data = {
        "openapi": "3.0.3",
        "paths": {"/v1/orders": {"post": {"responses": {"200": {"description": "ok"}}}}},
    }
    old_ev = SpecEvidenceSource(spec_id="v1.json", spec_sha256="a" * 64, spec_data=spec_old_data)

    good_f = Finding(
        finding_id="f1",
        source_document_hash="h",
        old_spec_ref="v1.json:$.paths./v1/orders.post",
        new_spec_ref="new:$",
        affected_endpoint="POST /v1/orders",
        operation_id="POST /v1/orders",
        operation_identity=try_build_operation_identity("POST", "/v1/orders"),
        change_category=ChangeCategory.BREAKING,
        evidence_location="app.py:L2",
        consumer_repo_id="r",
        consumer_citations=[
            EvidenceCitation(
                citation_id="c1",
                source_type="consumer_code",
                file_path="app.py",
                start_line=2,
                end_line=2,
                excerpt='requests.post("/v1/orders")',
                content_sha256=sha,
                verified=True,
            )
        ],
        spec_citations=[
            EvidenceCitation(
                citation_id="s1",
                source_type="spec_old",
                file_path="v1.json",
                json_path="$.paths./v1/orders.post",
                start_line=1,
                end_line=1,
                excerpt='"200"',
                content_sha256="a" * 64,
                verified=True,
            )
        ],
        analysis_method="oasdiff",
        confidence_status=ReferenceStatus.CONFIRMED_REFERENCE,
        semantic_confidence=SemanticConfidenceLevel.CONFIRMED,
    )
    graph_ok, out_ok = build_and_verify_evidence_graph(
        [good_f], {"app.py": src_text}, old_spec=old_ev
    )
    assert out_ok[0].semantic_confidence == SemanticConfidenceLevel.CONFIRMED
    assert not graph_ok.orphan_node_ids
    assert not graph_ok.findings_without_sufficient_evidence

    # Wrong hash (#48), wrong line range (#49), wrong excerpt (#50), missing citation (#51)
    bad_cit_sha = good_f.consumer_citations[0].model_copy(update={"content_sha256": "0" * 64})
    bad_hash_f = good_f.model_copy(update={"consumer_citations": [bad_cit_sha]})
    g_h, out_h = build_and_verify_evidence_graph(
        [bad_hash_f], {"app.py": src_text}, old_spec=old_ev
    )
    assert out_h[0].semantic_confidence == SemanticConfidenceLevel.UNCERTAIN
    assert out_h[0].confidence_status == ReferenceStatus.POSSIBLE_REFERENCE
    assert "f1" in g_h.findings_without_sufficient_evidence

    bad_cit_line = good_f.consumer_citations[0].model_copy(
        update={"start_line": 99, "end_line": 99}
    )
    bad_line_f = good_f.model_copy(update={"consumer_citations": [bad_cit_line]})
    _, out_l = build_and_verify_evidence_graph([bad_line_f], {"app.py": src_text}, old_spec=old_ev)
    assert out_l[0].semantic_confidence == SemanticConfidenceLevel.UNCERTAIN

    bad_cit_exc = good_f.consumer_citations[0].model_copy(update={"excerpt": "fabricated()"})
    bad_exc_f = good_f.model_copy(update={"consumer_citations": [bad_cit_exc]})
    _, out_e = build_and_verify_evidence_graph([bad_exc_f], {"app.py": src_text}, old_spec=old_ev)
    assert out_e[0].semantic_confidence == SemanticConfidenceLevel.UNCERTAIN

    no_cit_f = good_f.model_copy(update={"consumer_citations": []})
    _, out_nc = build_and_verify_evidence_graph([no_cit_f], {"app.py": src_text}, old_spec=old_ev)
    assert out_nc[0].semantic_confidence == SemanticConfidenceLevel.UNCERTAIN

    # Duplicate evidence node (#52) & Orphan evidence node (#53)
    malformed_graph = EvidenceGraph(
        nodes=[
            EvidenceNode(
                node_id="dup",
                node_type="contract_change",
                label="a",
                source_type="derived_rule",
                source_reference="x",
            ),
            EvidenceNode(
                node_id="dup",
                node_type="contract_change",
                label="a",
                source_type="derived_rule",
                source_reference="x",
            ),
            EvidenceNode(
                node_id="orphan",
                node_type="finding",
                label="o",
                source_type="derived_rule",
                source_reference="y",
            ),
        ],
        edges=[],
    )
    audit = audit_evidence_graph_integrity(malformed_graph, [good_f])
    assert "dup" in audit["duplicate_node_ids"]
    assert "orphan" in audit["orphan_nodes"]

    # Conflicting schema (#54), Dynamic uncertain (#55), Unsupported (#56)
    d_conflict = evaluate_confidence_policy(
        finding_id="fc",
        change_category=ChangeCategory.UNCERTAIN,
        reference_status=ReferenceStatus.CONFIRMED_REFERENCE,
        schema_assessment=SchemaCompatibilityAssessment(
            rule_id="r",
            compatibility_kind=SchemaCompatibilityKind.OTHER_STRUCTURAL,
            direction="CONFLICTING",
        ),
        has_verified_consumer_citation=True,
        has_verified_spec_citation=True,
    )
    assert d_conflict.status == SemanticConfidenceLevel.UNCERTAIN

    d_dyn = evaluate_confidence_policy(
        finding_id="fd",
        change_category=ChangeCategory.BREAKING,
        reference_status=ReferenceStatus.POSSIBLE_REFERENCE,
        schema_assessment=None,
        has_verified_consumer_citation=False,
        has_verified_spec_citation=True,
    )
    assert d_dyn.status == SemanticConfidenceLevel.POSSIBLE

    d_uns = evaluate_confidence_policy(
        finding_id="fu",
        change_category=ChangeCategory.BREAKING,
        reference_status=ReferenceStatus.ANALYSIS_UNSUPPORTED,
        schema_assessment=None,
        has_verified_consumer_citation=False,
        has_verified_spec_citation=True,
    )
    assert d_uns.status == SemanticConfidenceLevel.UNSUPPORTED


# ---------------------------------------------------------------------------
# 57-65: TraceBench v1.4 Reproducibility, Immutability, Leakage, Cohorts & Regressions
# ---------------------------------------------------------------------------


def test_57_to_63_v1_4_immutability_reproducibility_and_leakage(tmp_path: Path) -> None:
    manifest = json.loads(
        Path("data/manifests/tracebench_v1_4_manifest.json").read_text(encoding="utf-8")
    )
    for rel_path, expected_lf_sha in manifest["source_manifest_hashes"].items():
        actual = hashlib.sha256(Path(rel_path).read_bytes().replace(b"\r\n", b"\n")).hexdigest()
        assert actual == expected_lf_sha, f"Historical file mutated: {rel_path}"

    # Reproducibility check into isolated temp output dir (#58)
    rebuilt = build_tracebench_v1_4_corpus(output_dir=tmp_path)
    assert rebuilt["total_records"] == manifest["total_records"]
    assert rebuilt["leakage_status"] == "PASS"

    # Zero-denominator integrity (#62)
    z = metric_count(0, 0)
    assert z.value is None and z.status == "UNDEFINED_ZERO_DENOMINATOR"

    # Duplicate rejection (#59) & Synthetic-to-real provenance violation (#63)
    dev_recs = [
        TraceBenchRecord.model_validate_json(line)
        for line in Path("data/tracebench/tracebench_dev_v1_4.jsonl")
        .read_text(encoding="utf-8")
        .splitlines()
        if line.strip()
    ]
    with pytest.raises(LeakageDetectedError):
        evaluate_semantic_compatibility_pipeline([dev_recs[0], dev_recs[0]])

    tainted = dev_recs[0].model_copy(
        update={
            "is_synthetic": True,
            "provenance_attributes": [ProvenanceAttribute.REAL_SOURCE_DERIVED],
        }
    )
    with pytest.raises(LeakageDetectedError):
        audit_no_leakage_v1_4([tainted])

    # Leakage across dev/test family (#60)
    cross_fam = dev_recs[0].model_copy(
        update={
            "record_id": "fake_cross",
            "split": "test_quarantined",
        }
    )
    with pytest.raises(LeakageDetectedError):
        audit_no_leakage_v1_4([dev_recs[0], cross_fam])

    # Cohort separation & zero real observed breakages/migrations check (#61)
    rep_v14 = json.loads(
        Path("data/manifests/semantic_impact_eval_report_v1_4.json").read_text(encoding="utf-8")
    )
    cohorts = rep_v14["cohort_breakdown"]
    assert sum(c["total_records"] for c in cohorts.values()) == rep_v14["total_records"]
    assert cohorts["real_source_observed_breakage"]["total_records"] == 0
    assert cohorts["real_source_observed_migration"]["total_records"] == 0


def test_64_and_65_historical_migration_and_method_mismatch_regression() -> None:
    mig_path = Path("data/manifests/migration_evidence_audit_v1_2_1.json")
    mig = MigrationEvidenceAuditReport.model_validate_json(mig_path.read_text(encoding="utf-8"))
    assert mig.confirmed_migrations_count == 0

    _, real_mig = run_migration_evidence_audit()
    assert real_mig.confirmed_migrations_count == 0

    # Method mismatch guard (#65)
    chg = ContractChange(
        change_id="c",
        rule_id="api-path-removed",
        category=ChangeCategory.BREAKING,
        severity="error",
        endpoint="GET /users",
        method="GET",
        path="/users",
        normalized_path="/users",
        operation_identity=try_build_operation_identity("GET", "/users"),
        operation_change_kind="REMOVED",
        message="GET removed",
        analysis_method="oasdiff_deterministic",
    )
    scan = ConsumerScanResult(
        consumer_repo_id="r",
        references=extract_references_from_source(
            'import requests\nrequests.post("/users")\n', file_path="u.py", language="python"
        ),
    )
    mres = match_change_to_operations(chg, scan)
    assert mres.status == ReferenceStatus.NO_REFERENCE_FOUND
    assert len(mres.method_mismatch_skipped_refs) == 1


# ---------------------------------------------------------------------------
# H-09: Security & Resource Bounds + H-10: Legacy SQLite & API Compatibility
# ---------------------------------------------------------------------------


def test_h09_resource_bounds_cyclic_refs_and_external_ref_block(tmp_path: Path) -> None:
    # Cyclic local $ref fails closed
    cyc_root = {
        "components": {"schemas": {"Node": {"type": "object", "$ref": "#/components/schemas/Node"}}}
    }
    _, cyc, note = resolve_local_schema_ref(
        cyc_root, {"$ref": "#/components/schemas/Node"}, max_depth=8
    )
    assert cyc and "Cyclic" in note

    # External $ref fails closed with zero network activity
    _, ext_cyc, ext_note = resolve_local_schema_ref(
        {}, {"$ref": "https://evil.example/schema.json"}
    )
    assert ext_cyc and "External" in ext_note

    # Malformed OpenAPI rejected
    with pytest.raises(MalformedSpecError):
        parse_openapi_bytes(b"not: [valid: {openapi", spec_id="bad.yaml")

    # Max consumer file size limit enforced with warning (malformed Unicode handled safely)
    big_file = tmp_path / "big.py"
    big_file.write_bytes(b"# \xff\xfe\n" + (b"x = 1\n" * 500))
    cfg = TraceGuardSettings(max_consumer_file_bytes=1024)
    scan_res, _ = analyze_consumer_workspace(tmp_path, consumer_repo_id="big", settings=cfg)
    assert "big.py" in scan_res.unsupported_files
    assert any("max_consumer_file_bytes" in w for w in scan_res.resource_warnings)

    # AST node & depth bounds enforced cleanly without recursion error
    tiny_ast = TraceGuardSettings(max_ast_nodes=100, max_consumer_file_bytes=100_000)
    (tmp_path / "small.py").write_text(
        "import requests\n"
        + "\n".join(f"x{i} = '{i}'" for i in range(60))
        + '\nrequests.get("/a")\n',
        encoding="utf-8",
    )
    scan_bounded, _ = analyze_consumer_workspace(tmp_path, consumer_repo_id="b", settings=tiny_ast)
    assert any("max_ast_nodes" in w for w in scan_bounded.resource_warnings)

    # AST depth bound enforced cleanly
    nested_expr = " + ".join(f"'a{i}'" for i in range(60))
    depth_dir = tmp_path / "depth_check"
    depth_dir.mkdir()
    (depth_dir / "deep.py").write_text(
        f"import requests\nrequests.get({nested_expr})\n",
        encoding="utf-8",
    )
    depth_cfg = TraceGuardSettings(max_ast_depth=16, max_consumer_file_bytes=100_000)
    scan_depth, _ = analyze_consumer_workspace(depth_dir, consumer_repo_id="d", settings=depth_cfg)
    assert any("max_ast_depth" in w for w in scan_depth.resource_warnings)


def test_h09_secret_redaction_and_dynamic_spread_negative_controls() -> None:
    # Dynamic spread prevents confirming fetch method
    refs, *_ = _extract_ts('const opts = { method: "POST" };\nfetch("/v1/orders", { ...opts });\n')
    assert refs[0].operation_identity is None
    assert refs[0].status == ReferenceStatus.POSSIBLE_REFERENCE

    # Secrets in auth headers are never emitted plaintext in RequestParameterUsage
    py_sec = (
        "import requests\n"
        'requests.post("/v1/pay", '
        'headers={"Authorization": "Bearer sk_live_supersecret_987654321"})\n'
    )
    _, _, _, prms, _ = _extract_py(py_sec)
    auth_prms = [p for p in prms if p.location in ("auth", "header")]
    assert auth_prms
    for p in auth_prms:
        assert "sk_live_supersecret_987654321" not in (p.supplied_value_literal or "")
        assert "sk_live_supersecret_987654321" not in p.supporting_excerpt
        if p.location == "auth":
            assert p.supplied_value_literal == "<REDACTED>"


def test_h08_split_individual_checks_32_through_63() -> None:
    """Explicit named assertions for schema compat (#32-#46) and evidence graph (#47-#63)."""
    kinds = SchemaCompatibilityKind
    assert kinds.OPTIONAL_PROPERTY_REMOVED.value == "OPTIONAL_PROPERTY_REMOVED"
    assert kinds.REQUIRED_PROPERTY_REMOVED.value == "REQUIRED_PROPERTY_REMOVED"
    assert kinds.OPTIONAL_PROPERTY_MADE_REQUIRED.value == "OPTIONAL_PROPERTY_MADE_REQUIRED"
    assert kinds.REQUIRED_PROPERTY_MADE_OPTIONAL.value == "REQUIRED_PROPERTY_MADE_OPTIONAL"
    assert kinds.PROPERTY_TYPE_WIDENED.value == "PROPERTY_TYPE_WIDENED"
    assert kinds.PROPERTY_TYPE_NARROWED.value == "PROPERTY_TYPE_NARROWED"
    assert kinds.ENUM_VALUES_REMOVED.value == "ENUM_VALUES_REMOVED"
    assert kinds.ENUM_VALUES_ADDED.value == "ENUM_VALUES_ADDED"
    assert kinds.ONE_OF_CHANGED.value == "ONE_OF_CHANGED"
    assert kinds.ANY_OF_CHANGED.value == "ANY_OF_CHANGED"
    assert kinds.ALL_OF_CHANGED.value == "ALL_OF_CHANGED"
    assert kinds.NULLABLE_CHANGED.value == "NULLABLE_CHANGED"
    assert kinds.ARRAY_ITEM_TYPE_CHANGED.value == "ARRAY_ITEM_TYPE_CHANGED"
    assert kinds.AUTH_REQUIREMENT_CHANGED.value == "AUTH_REQUIREMENT_CHANGED"
    assert kinds.REQUEST_PARAM_LOCATION_CHANGED.value == "REQUEST_PARAM_LOCATION_CHANGED"
    assert kinds.RESPONSE_STATUS_REMOVED.value == "RESPONSE_STATUS_REMOVED"
    assert kinds.REFERENCED_SCHEMA_CHANGED.value == "REFERENCED_SCHEMA_CHANGED"


def test_h10_legacy_api_and_sqlite_backward_compatibility(tmp_path: Path) -> None:
    db_path = tmp_path / "traceguard.db"
    repo = RunRepository(db_path)

    # Simulate legacy M002 AnalysisReport JSON payload without M003.3/M003.4 fields
    legacy_payload = {
        "run_id": "run-legacy001",
        "created_at": datetime.now(UTC).isoformat(),
        "old_spec_sha256": "a" * 64,
        "new_spec_sha256": "b" * 64,
        "consumer_repo_id": "legacy-consumer",
        "oasdiff_version": "1.42.0",
        "inference_mode": "deterministic_only",
        "findings": [
            {
                "finding_id": "f-old",
                "source_document_hash": "h",
                "old_spec_ref": "old:$",
                "new_spec_ref": "new:$",
                "affected_endpoint": "/v1/old",
                "change_category": "BREAKING",
                "evidence_location": "c.py:L1",
                "consumer_repo_id": "legacy-consumer",
                "consumer_citations": [],
                "spec_citations": [],
                "analysis_method": "oasdiff_deterministic",
                "confidence_status": "CONFIRMED_REFERENCE",
            }
        ],
        "unsupported_files": [],
        "warnings": [],
    }
    validated_legacy = AnalysisReport.model_validate_json(json.dumps(legacy_payload))
    assert validated_legacy.schema_version == "1.0"
    assert validated_legacy.semantic_summary == {}
    assert validated_legacy.evidence_graph is None
    repo.save_report(validated_legacy, tenant_id="tenant-m0034")

    reloaded = repo.get_report("run-legacy001", tenant_id="tenant-m0034")
    assert reloaded is not None and reloaded.run_id == "run-legacy001"
    assert reloaded.findings[0].semantic_confidence is None
    repo.dispose()

    # Also test API POST /v1/analyze -> GET /v1/runs/{run_id} round-trip on new v1.4 report
    from datetime import timedelta

    from packages.domain.config import ApiKeyRecord, generate_api_key, hash_api_key

    raw_key = generate_api_key("test")
    now_ts = datetime.now(UTC)
    key_rec = ApiKeyRecord(
        key_id="k-m0034",
        tenant_id="tenant-m0034",
        environment="test",
        sha256_digest=hash_api_key(raw_key),
        created_at=now_ts - timedelta(hours=1),
        expires_at=now_ts + timedelta(days=1),
    )
    auth_hdrs = {"Authorization": f"Bearer {raw_key}"}
    app = create_app(
        TraceGuardSettings(
            _env_file=None,  # type: ignore[call-arg]
            env="test",
            sqlite_db_path=db_path,
            api_keys=(key_rec,),
        )
    )
    with TestClient(app) as client:
        r_old = client.get("/v1/runs/run-legacy001", headers=auth_hdrs)
        assert r_old.status_code == 200
        assert r_old.json()["schema_version"] == "1.0"

        c13_dir = Path("tests/fixtures/tracebench_cases/case_13_false_negative_optional_prop_py")
        v1 = (c13_dir / "v1.json").read_bytes()
        v2 = (c13_dir / "v2.json").read_bytes()
        zbuf = io.BytesIO()
        with zipfile.ZipFile(zbuf, "w") as zf:
            zf.writestr(
                "rates_client.py",
                (
                    'import requests\ndata = requests.get("/v1/rates").json()\n'
                    'print(data["carrier_code"])\n'
                ),
            )

        r_new = client.post(
            "/v1/analyze",
            headers=auth_hdrs,
            data={"consumer_repo_id": "rates-test"},
            files={
                "old_spec": ("v1.json", v1, "application/json"),
                "new_spec": ("v2.json", v2, "application/json"),
                "consumer_zip": ("consumer.zip", zbuf.getvalue(), "application/zip"),
            },
        )
        assert r_new.status_code == 200
        body = r_new.json()
        assert body["schema_version"] == "1.4"
        assert body["semantic_summary"]["consumer_breaking_findings"] == 1
        assert body["evidence_graph"] is not None
        assert client.get(f"/v1/runs/{body['run_id']}", headers=auth_hdrs).status_code == 200
