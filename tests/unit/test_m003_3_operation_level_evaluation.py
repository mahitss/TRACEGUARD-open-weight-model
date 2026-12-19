"""Comprehensive M003.3 operation-level identity, AST, diff, eval, leakage & API tests."""

from __future__ import annotations

import hashlib
import io
import json
import zipfile
from pathlib import Path
from typing import Any

import pytest
from apps.api.main import create_app
from apps.api.storage import RunRepository
from fastapi.testclient import TestClient
from packages.consumer_analyzer.analyzer import (
    match_change_to_operations,
    match_change_to_references,
)
from packages.consumer_analyzer.ast_extractor import extract_references_from_source
from packages.contracts.normalizer import (
    build_operation_identity,
    extract_spec_server_base_paths,
    match_operation_paths,
)
from packages.contracts.parser import parse_openapi_bytes
from packages.dataset.eval_harness import evaluate_operation_level_pipeline
from packages.dataset.leakage import audit_no_leakage_v1_3
from packages.dataset.migration_audit import (
    audit_historical_real_record_migration,
    run_migration_evidence_audit,
)
from packages.dataset.pipeline import build_tracebench_v1_3_corpus
from packages.diff_engine.mapper import map_oasdiff_changes
from packages.diff_engine.oasdiff_runner import RawOasdiffChange
from packages.domain.config import TraceGuardSettings
from packages.domain.errors import LeakageDetectedError
from packages.domain.models import (
    AnalysisReport,
    ChangeCategory,
    ConsumerReference,
    ConsumerScanResult,
    ContractChange,
    GroundTruthStatus,
    MigrationMapping,
    OperationIdentity,
    ReferenceStatus,
    TraceBenchRecord,
)
from packages.evidence.builder import build_findings


def _write_case_bundle(
    root: Path,
    *,
    record_id: str,
    old_spec: dict[str, Any],
    new_spec: dict[str, Any],
    consumer_files: dict[str, str],
    language: str,
    split: str = "dev_train",
    api_family_id: str = "op_eval_demo",
    expected_breaking: bool = True,
    expected_change_category: ChangeCategory = ChangeCategory.BREAKING,
    expected_consumer_impact: ReferenceStatus = ReferenceStatus.CONFIRMED_REFERENCE,
    expected_abstain: bool = False,
    required_pointers: list[str] | None = None,
    is_synthetic: bool = True,
    target_operations: list[OperationIdentity] | None = None,
) -> TraceBenchRecord:
    cdir = root / record_id
    cdir.mkdir(parents=True, exist_ok=True)
    old_bytes = json.dumps(old_spec).encode("utf-8")
    new_bytes = json.dumps(new_spec).encode("utf-8")
    (cdir / "v1.json").write_bytes(old_bytes)
    (cdir / "v2.json").write_bytes(new_bytes)
    croot = cdir / "consumer"
    croot.mkdir(exist_ok=True)
    for rel, txt in consumer_files.items():
        fp = croot / rel
        fp.parent.mkdir(parents=True, exist_ok=True)
        fp.write_text(txt, encoding="utf-8")
    (cdir / "metadata.json").write_text(
        json.dumps(
            {
                "old_spec_file": "v1.json",
                "new_spec_file": "v2.json",
                "consumer_dir": "consumer",
            }
        ),
        encoding="utf-8",
    )
    return TraceBenchRecord(
        dataset_version="v1.3",
        record_id=record_id,
        split=split,  # type: ignore[arg-type]
        api_family_id=api_family_id,
        provider_id="demo",
        license_spdx="MIT",
        label_provenance=(
            "human_reviewed_execution_unverified"
            if is_synthetic
            else "real_source_static_verified"
        ),
        is_synthetic=is_synthetic,
        consumer_language=language,  # type: ignore[arg-type]
        old_spec_uri="fixture://v1.json",
        new_spec_uri="fixture://v2.json",
        old_spec_sha256=hashlib.sha256(old_bytes).hexdigest(),
        new_spec_sha256=hashlib.sha256(new_bytes).hexdigest(),
        consumer_repo_id=f"org/{record_id}",
        expected_breaking=expected_breaking,
        expected_change_category=expected_change_category,
        expected_consumer_impact=expected_consumer_impact,
        expected_abstain=expected_abstain,
        required_evidence_pointers=required_pointers or [],
        target_operations=target_operations or [],
    )


def test_h01_operation_identity_normalization_and_validation() -> None:
    """H-01: Enforce uppercase HTTP method, canonical parameter templates, and rejections."""
    op1 = build_operation_identity("get", "/v1/users/{id}/")
    op2 = build_operation_identity("GET", "/v1/users/{userId}")
    op_post = build_operation_identity("post", "/v1/users/{id}")
    assert op1.as_tuple() == op2.as_tuple() == ("GET", "/v1/users/{param_1}")
    assert op1.canonical_key == "GET /v1/users/{param_1}"
    assert op1.as_tuple() != op_post.as_tuple()

    # Exact segment structure and method equality enforcement
    op_list = build_operation_identity("GET", "/v1/users")
    assert match_operation_paths(op1, op_list) == "NONE"
    assert match_operation_paths(op1, op_post) == "NONE"

    # Reject empty method, unsupported HTTP method, empty/relative/dynamic/placeholder-only path
    for bad_m, bad_p in (
        ("", "/v1/users"),
        ("BREW", "/v1/users"),
        ("SDK_CALL", "/v1/users"),
        ("GET", ""),
        ("GET", "<dynamic>"),
        ("GET", "users"),
        ("GET", "/{endpoint}"),
        ("GET", "/v1/{id}/{} "),
    ):
        with pytest.raises(ValueError):
            OperationIdentity(method=bad_m, path=bad_p)


def test_h02_h09_cases_1_to_8_method_path_dynamic_and_duplicate_matching() -> None:
    """H-02 & H-09 (1-8): Same/diff methods, params, dynamic, missing, unsupported, duplicates."""
    # Case 1, 2, 3: Same path different method, same method different path, parameterized path
    py_code = """
import requests
def call_post():
    return requests.post("https://api.example.com/users")
def call_get_other():
    return requests.get("https://api.example.com/accounts")
def call_get_user(uid):
    return requests.get(f"https://api.example.com/users/{uid}")
def call_get_user_lit():
    return requests.get("https://api.example.com/users/42")
"""
    refs = extract_references_from_source(py_code, file_path="client.py", language="python")
    scan = ConsumerScanResult(consumer_repo_id="demo", scanned_files=1, references=refs)

    chg_get_users = ContractChange(
        change_id="c1",
        rule_id="api-path-removed-without-deprecation",
        category=ChangeCategory.BREAKING,
        severity="error",
        endpoint="GET /users",
        method="GET",
        path="/users",
        message="GET /users removed",
        analysis_method="oasdiff_deterministic",
    )
    out1 = match_change_to_operations(chg_get_users, scan)
    assert out1.status == ReferenceStatus.NO_REFERENCE_FOUND
    assert len(out1.method_mismatch_skipped_refs) == 1
    assert out1.method_mismatch_skipped_refs[0].http_method == "POST"

    chg_post_users = chg_get_users.model_copy(update={"endpoint": "POST /users", "method": "POST"})
    out2 = match_change_to_operations(chg_post_users, scan)
    assert out2.status == ReferenceStatus.CONFIRMED_REFERENCE
    assert len(out2.matched_refs) == 1

    chg_get_user_param = chg_get_users.model_copy(
        update={"endpoint": "GET /users/{id}", "path": "/users/{id}"}
    )
    out3 = match_change_to_operations(chg_get_user_param, scan)
    assert out3.status == ReferenceStatus.CONFIRMED_REFERENCE
    assert len(out3.matched_refs) == 2

    # Placeholder-only / users/{x} must NEVER falsely confirm literal /users/profile
    chg_static_profile = chg_get_users.model_copy(
        update={"endpoint": "GET /users/profile", "path": "/users/profile"}
    )
    refs_placeholder = extract_references_from_source(
        'import requests\nrequests.get(f"https://api.example.com/users/{kind}")\n',
        file_path="dyn_seg.py",
        language="python",
    )
    st_p = match_change_to_references(
        chg_static_profile,
        ConsumerScanResult(consumer_repo_id="d", scanned_files=1, references=refs_placeholder),
    )
    assert st_p[0] == ReferenceStatus.NO_REFERENCE_FOUND

    # Case 4, 5, 6, 7: Dynamic path, dynamic HTTP method, missing method, unsupported HTTP method
    js_ambig = """
async function runCases(urlVar, dynMethod, cfgOpts) {
  await fetch(urlVar);
  await fetch("/users", { method: dynMethod });
  await fetch("/users", cfgOpts);
  await axios.request({ url: "/users" });
  await fetch("/users", { method: "BREW" });
}
"""
    js_refs = extract_references_from_source(js_ambig, file_path="ambig.ts", language="typescript")
    by_line = {r.start_line: r for r in js_refs}
    # Dynamic URL fetch(urlVar) -> method DEFAULTED GET, path DYNAMIC -> POSSIBLE_REFERENCE
    r_dyn_url = next(r for r in js_refs if r.endpoint_candidate == "<dynamic>")
    assert r_dyn_url.operation_identity is None and r_dyn_url.is_ambiguous is True
    assert r_dyn_url.status == ReferenceStatus.POSSIBLE_REFERENCE

    # Dynamic fetch methods -> http_method MUST be empty "" (never defaulted GET!)
    r_dyn_m = [
        by_line[ln]
        for ln in sorted(by_line)
        if by_line[ln].method_confidence == "DYNAMIC"
    ]
    assert len(r_dyn_m) == 2
    assert all(r.http_method == "" and r.operation_identity is None for r in r_dyn_m)
    assert all(r.status == ReferenceStatus.POSSIBLE_REFERENCE for r in r_dyn_m)

    # Missing method axios.request({ url: "/users" }) -> MISSING, POSSIBLE_REFERENCE
    r_miss = next(r for r in js_refs if r.method_confidence == "MISSING")
    assert r_miss.http_method == "" and r_miss.operation_identity is None
    assert r_miss.status == ReferenceStatus.POSSIBLE_REFERENCE

    # Unsupported method "BREW" -> UNSUPPORTED, ANALYSIS_UNSUPPORTED, NEVER converted to GET
    r_unsup = next(r for r in js_refs if r.method_confidence == "UNSUPPORTED")
    assert r_unsup.http_method == "BREW"
    assert r_unsup.operation_identity is None
    assert r_unsup.status == ReferenceStatus.ANALYSIS_UNSUPPORTED

    # Dynamic/unsupported matching check against GET /users
    assert (
        match_change_to_operations(
            chg_get_users,
            ConsumerScanResult(consumer_repo_id="d", scanned_files=1, references=[r_unsup]),
        ).status
        == ReferenceStatus.ANALYSIS_UNSUPPORTED
    )
    assert (
        match_change_to_operations(
            chg_get_users,
            ConsumerScanResult(consumer_repo_id="d", scanned_files=1, references=r_dyn_m),
        ).status
        == ReferenceStatus.POSSIBLE_REFERENCE
    )

    # Case 8: Duplicate identical AST references deduplicated cleanly
    dup_ref = ConsumerReference(
        ref_id="r1",
        language="python",
        file_path="client.py",
        start_line=10,
        end_line=10,
        excerpt='requests.get("/users")',
        http_method="GET",
        endpoint_candidate="/users",
        operation_identity=build_operation_identity("GET", "/users"),
        method_confidence="EXACT",
        path_confidence="EXACT",
        status=ReferenceStatus.CONFIRMED_REFERENCE,
    )
    dup_scan = ConsumerScanResult(
        consumer_repo_id="d",
        scanned_files=1,
        references=[dup_ref, dup_ref.model_copy()],
    )
    dup_out = match_change_to_operations(chg_get_users, dup_scan)
    assert len(dup_out.matched_refs) == 1
    assert dup_out.duplicate_refs_deduped == 1


def test_h03_h09_cases_9_10_11_diff_operations_never_auto_equate() -> None:
    """H-03 & H-09 (9, 10, 11): Multi-op paths, removed without replacement, added without mig."""
    raw_changes = [
        RawOasdiffChange(
            id="api-path-removed-without-deprecation",
            text="removed DELETE",
            level=3,
            operation="delete",
            path="/v1/items/{id}",
        ),
        RawOasdiffChange(
            id="endpoint-added",
            text="added POST",
            level=1,
            operation="post",
            path="/v1/items/{id}",
        ),
        RawOasdiffChange(
            id="request-parameter-type-changed",
            text="modified GET",
            level=3,
            operation="get",
            path="/v1/items/{id}",
        ),
    ]
    mapped = map_oasdiff_changes(raw_changes, old_spec_id="v1", new_spec_id="v2")
    assert len(mapped) == 3
    by_op = {m.operation_identity.canonical_key: m for m in mapped if m.operation_identity}
    assert set(by_op.keys()) == {
        "DELETE /v1/items/{param_1}",
        "POST /v1/items/{param_1}",
        "GET /v1/items/{param_1}",
    }
    assert by_op["DELETE /v1/items/{param_1}"].operation_change_kind == "REMOVED"
    assert by_op["POST /v1/items/{param_1}"].operation_change_kind == "ADDED"
    assert by_op["GET /v1/items/{param_1}"].operation_change_kind == "MODIFIED"
    # Removed op MUST NOT be linked to added op as a replacement without explicit evidence
    assert all(m.new_operation_identity is None for m in mapped)


def test_h04_required_evaluation_matrix_all_8_rows(tmp_path: Path) -> None:
    """H-04 Table: Verify all 8 contract-change x consumer-reference matrix scenarios."""
    old_get_only = {
        "openapi": "3.0.3",
        "info": {"title": "UsersAPI", "version": "1.0.0"},
        "paths": {"/users": {"get": {"responses": {"200": {"description": "ok"}}}}},
    }
    empty_new = {
        "openapi": "3.0.3",
        "info": {"title": "UsersAPI", "version": "2.0.0"},
        "paths": {},
    }
    old_post_only = {
        "openapi": "3.0.3",
        "info": {"title": "UsersAPI", "version": "1.0.0"},
        "paths": {
            "/users": {
                "post": {
                    "requestBody": {
                        "required": False,
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "properties": {"a": {"type": "string"}},
                                }
                            }
                        },
                    },
                    "responses": {"200": {"description": "ok"}},
                }
            }
        },
    }
    new_post_strict = {
        "openapi": "3.0.3",
        "info": {"title": "UsersAPI", "version": "2.0.0"},
        "paths": {
            "/users": {
                "post": {
                    "requestBody": {
                        "required": True,
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "required": ["b"],
                                    "properties": {
                                        "a": {"type": "string"},
                                        "b": {"type": "string"},
                                    },
                                }
                            }
                        },
                    },
                    "responses": {"200": {"description": "ok"}},
                }
            }
        },
    }
    old_param = {
        "openapi": "3.0.3",
        "info": {"title": "UsersAPI", "version": "1.0.0"},
        "paths": {
            "/users/{id}": {
                "get": {
                    "parameters": [
                        {"name": "id", "in": "path", "required": True, "schema": {"type": "string"}}
                    ],
                    "responses": {"200": {"description": "ok"}},
                }
            }
        },
    }

    records = [
        # 1. Remove GET /users | GET /users -> Match
        _write_case_bundle(
            tmp_path,
            record_id="m01_rem_get_call_get",
            old_spec=old_get_only,
            new_spec=empty_new,
            consumer_files={"app.py": 'import requests\nrequests.get("https://x.test/users")\n'},
            language="python",
            expected_breaking=True,
            expected_consumer_impact=ReferenceStatus.CONFIRMED_REFERENCE,
            required_pointers=["GET /users"],
        ),
        # 2. Remove GET /users | POST /users -> No match
        _write_case_bundle(
            tmp_path,
            record_id="m02_rem_get_call_post",
            old_spec=old_get_only,
            new_spec=empty_new,
            consumer_files={"app.py": 'import requests\nrequests.post("https://x.test/users")\n'},
            language="python",
            expected_breaking=True,
            expected_consumer_impact=ReferenceStatus.NO_REFERENCE_FOUND,
            required_pointers=["GET /users"],
        ),
        # 3. Remove POST /users | GET /users -> No match
        _write_case_bundle(
            tmp_path,
            record_id="m03_rem_post_call_get",
            old_spec=old_post_only,
            new_spec=empty_new,
            consumer_files={"app.py": 'import requests\nrequests.get("https://x.test/users")\n'},
            language="python",
            expected_breaking=True,
            expected_consumer_impact=ReferenceStatus.NO_REFERENCE_FOUND,
            required_pointers=["POST /users"],
        ),
        # 4. Remove GET /users/{id} | GET /users -> No match
        _write_case_bundle(
            tmp_path,
            record_id="m04_rem_param_call_col",
            old_spec=old_param,
            new_spec=empty_new,
            consumer_files={"app.py": 'import requests\nrequests.get("https://x.test/users")\n'},
            language="python",
            expected_breaking=True,
            expected_consumer_impact=ReferenceStatus.NO_REFERENCE_FOUND,
            required_pointers=["GET /users/{id}"],
        ),
        # 5. Remove GET /users/{id} | GET /users/{id} -> Match
        _write_case_bundle(
            tmp_path,
            record_id="m05_rem_param_call_param",
            old_spec=old_param,
            new_spec=empty_new,
            consumer_files={
                "app.py": 'import requests\nrequests.get(f"https://x.test/users/{uid}")\n'
            },
            language="python",
            expected_breaking=True,
            expected_consumer_impact=ReferenceStatus.CONFIRMED_REFERENCE,
            required_pointers=["GET /users/{id}"],
        ),
        # 6. Remove GET /users | Dynamic method -> Abstain/Uncertain
        _write_case_bundle(
            tmp_path,
            record_id="m06_rem_get_dyn_method",
            old_spec=old_get_only,
            new_spec=empty_new,
            consumer_files={
                "app.py": (
                    'import requests\ndef call(m):\n    return requests.request(m, "/users")\n'
                )
            },
            language="python",
            expected_breaking=False,
            expected_change_category=ChangeCategory.UNCERTAIN,
            expected_consumer_impact=ReferenceStatus.POSSIBLE_REFERENCE,
            expected_abstain=True,
            required_pointers=["GET /users"],
        ),
        # 7. Modify POST /users | POST /users -> Match
        _write_case_bundle(
            tmp_path,
            record_id="m07_mod_post_call_post",
            old_spec=old_post_only,
            new_spec=new_post_strict,
            consumer_files={
                "app.py": (
                    'import requests\nrequests.post("https://x.test/users", json={"a": "1"})\n'
                )
            },
            language="python",
            expected_breaking=True,
            expected_consumer_impact=ReferenceStatus.CONFIRMED_REFERENCE,
            required_pointers=["POST /users"],
        ),
        # 8. Modify POST /users | GET /users -> No match
        _write_case_bundle(
            tmp_path,
            record_id="m08_mod_post_call_get",
            old_spec=old_post_only,
            new_spec=new_post_strict,
            consumer_files={"app.py": 'import requests\nrequests.get("https://x.test/users")\n'},
            language="python",
            expected_breaking=True,
            expected_consumer_impact=ReferenceStatus.NO_REFERENCE_FOUND,
            required_pointers=["POST /users"],
        ),
    ]

    report, audit = evaluate_operation_level_pipeline(
        records,
        fixtures_root=tmp_path,
        split_name="all",
        dataset_version="v1.3-matrix",
    )
    assert report.total_records == 8
    by_id = {d.record_id: d for d in report.case_diagnostics}
    assert by_id["m01_rem_get_call_get"].predicted_operation_breaking_impact is True
    assert by_id["m02_rem_get_call_post"].predicted_operation_breaking_impact is False
    assert by_id["m02_rem_get_call_post"].method_mismatch_skipped_count == 1
    assert by_id["m03_rem_post_call_get"].predicted_operation_breaking_impact is False
    assert by_id["m04_rem_param_call_col"].predicted_operation_breaking_impact is False
    assert by_id["m05_rem_param_call_param"].predicted_operation_breaking_impact is True
    assert by_id["m06_rem_get_dyn_method"].predicted_abstain is True
    assert by_id["m07_mod_post_call_post"].predicted_operation_breaking_impact is True
    assert by_id["m08_mod_post_call_get"].predicted_operation_breaking_impact is False
    # Zero FPs for operation-level, vs 4 (m02, m03, dynamic-method m06, m08) under path-only!
    op_m = report.operation_level_consumer_metrics
    assert op_m["operation_consumer_impact_precision"].value == 1.0
    assert op_m["operation_consumer_impact_recall"].value == 1.0
    assert op_m["false_positive_method_mismatch_rate"].value == 0.0
    assert (
        report.path_vs_operation_comparison["path_only_baseline"][
            "false_positive_method_mismatch_count"
        ]
        == 4
    )
    assert set(report.path_vs_operation_comparison["path_only_method_mismatch_fp_cases"]) == {
        "m02_rem_get_call_post",
        "m03_rem_post_call_get",
        "m06_rem_get_dyn_method",
        "m08_mod_post_call_get",
    }
    assert audit.method_mismatch_skipped_total == 3


def test_h05_h07_h09_cases_12_to_16_migrations_and_empty_denominators(tmp_path: Path) -> None:
    """H-05, H-07 & H-09 (12-16): Replacement mapping pass/fail + zero-positive empty denom."""
    # Empty dataset -> ALL precision/recall/rate metrics strictly UNDEFINED_ZERO_DENOMINATOR
    empty_rep, _ = evaluate_operation_level_pipeline([], fixtures_root=tmp_path)
    for k, mc in empty_rep.operation_level_consumer_metrics.items():
        assert mc.status == "UNDEFINED_ZERO_DENOMINATOR", k
        assert mc.value is None and mc.inconclusive is True
    for k, mc in empty_rep.migration_evaluation_metrics.items():
        assert mc.status == "UNDEFINED_ZERO_DENOMINATOR", k
        assert mc.value is None

    # Zero positive consumer impact examples -> recall MUST be UNDEFINED_ZERO_DENOMINATOR (not 1.0!)
    spec_old = {
        "openapi": "3.0.3",
        "info": {"title": "X", "version": "1"},
        "paths": {"/v1/old": {"delete": {"responses": {"200": {"description": "ok"}}}}},
    }
    spec_new = {"openapi": "3.0.3", "info": {"title": "X", "version": "2"}, "paths": {}}
    zero_pos_rec = _write_case_bundle(
        tmp_path,
        record_id="only_neg",
        old_spec=spec_old,
        new_spec=spec_new,
        consumer_files={"c.py": 'import requests\nrequests.get("https://x.test/v1/old")\n'},
        language="python",
        expected_breaking=True,
        expected_consumer_impact=ReferenceStatus.NO_REFERENCE_FOUND,
        required_pointers=["DELETE /v1/old"],
    )
    neg_rep, _ = evaluate_operation_level_pipeline([zero_pos_rec], fixtures_root=tmp_path)
    rec_mc = neg_rep.operation_level_consumer_metrics["operation_consumer_impact_recall"]
    assert rec_mc.status == "UNDEFINED_ZERO_DENOMINATOR" and rec_mc.value is None
    assert (
        neg_rep.migration_evaluation_metrics["real_source_migration_recall"].status
        == "UNDEFINED_ZERO_DENOMINATOR"
    )

    # Replacement mapping validation (cases 12, 13, 14): explicit valid vs wrong method vs path
    from tests.unit.test_m003_2_1_1_historical_audit_parity import (
        _build_fixture,
        _valid_after_source_9_lines,
        _valid_before_source_10_lines,
    )

    raw_ok, croot_ok, f_ok = _build_fixture(
        tmp_path / "m_ok",
        before_source=_valid_before_source_10_lines(),
        after_source=_valid_after_source_9_lines(),
    )
    rec_ok, entry_ok = audit_historical_real_record_migration(
        raw_ok, case_root=croot_ok, cache_dir=None, file_fetcher=f_ok
    )
    assert rec_ok.ground_truth_status == GroundTruthStatus.CONFIRMED_MIGRATION
    assert entry_ok is not None and entry_ok.verification_outcome == "CONFIRMED_MIGRATION"

    raw_bad_m, croot_bm, f_bm = _build_fixture(
        tmp_path / "m_badm",
        before_source=_valid_before_source_10_lines(),
        after_source=_valid_after_source_9_lines().replace("requests.post", "requests.get"),
    )
    rec_bm, _ = audit_historical_real_record_migration(
        raw_bad_m, case_root=croot_bm, cache_dir=None, file_fetcher=f_bm
    )
    assert rec_bm.ground_truth_status != GroundTruthStatus.CONFIRMED_MIGRATION

    raw_bad_p, croot_bp, f_bp = _build_fixture(
        tmp_path / "m_badp",
        before_source=_valid_before_source_10_lines(),
        after_source=_valid_after_source_9_lines().replace("/v2/billing_meters", "/v2/other"),
    )
    rec_bp, _ = audit_historical_real_record_migration(
        raw_bad_p, case_root=croot_bp, cache_dir=None, file_fetcher=f_bp
    )
    assert rec_bp.ground_truth_status != GroundTruthStatus.CONFIRMED_MIGRATION


def test_h08_h09_cases_17_to_20_cohorts_leakage_wplevy_and_immutability(tmp_path: Path) -> None:
    """H-08 & H-09 (17-20): Cohorts, op-pair leakage failure, WPLEVY=0 real migs, immutability."""
    # Case 17: Cohort separation and 12-dimension leakage failure on shared mapping/op pair
    base_op = OperationIdentity(method="POST", path="/v1/a")
    map_obj = MigrationMapping(
        mapping_id="shared_map_1",
        old_api_family="fam_a",
        new_api_family="fam_a",
        old_operation_method="POST",
        old_operation_path="/v1/a",
        new_operation_method="POST",
        new_operation_path="/v2/b",
        evidence_source="guide",
        verification_status="UNVERIFIED",
    )
    r_train = TraceBenchRecord(
        dataset_version="v1.3",
        record_id="r_tr",
        split="dev_train",
        api_family_id="fam_tr",
        provider_id="p1",
        license_spdx="MIT",
        label_provenance="real_source_static_verified",
        is_synthetic=False,
        old_spec_uri="u1",
        new_spec_uri="u2",
        old_spec_sha256="1" * 64,
        new_spec_sha256="2" * 64,
        consumer_repo_id="org/repo-tr",
        api_spec_repository="org/spec1",
        expected_breaking=True,
        expected_change_category=ChangeCategory.BREAKING,
        expected_consumer_impact=ReferenceStatus.CONFIRMED_REFERENCE,
        expected_abstain=False,
        migration_mapping_id="shared_map_1",
        migration_mapping=map_obj,
        target_operations=[base_op],
    )
    r_test = TraceBenchRecord(
        dataset_version="v1.3",
        record_id="r_te",
        split="test_quarantined",
        api_family_id="fam_te",
        provider_id="p2",
        license_spdx="MIT",
        label_provenance="real_source_static_verified",
        is_synthetic=False,
        old_spec_uri="u3",
        new_spec_uri="u4",
        old_spec_sha256="3" * 64,
        new_spec_sha256="4" * 64,
        consumer_repo_id="org/repo-te",
        api_spec_repository="org/spec2",
        expected_breaking=True,
        expected_change_category=ChangeCategory.BREAKING,
        expected_consumer_impact=ReferenceStatus.CONFIRMED_REFERENCE,
        expected_abstain=False,
        migration_mapping_id="shared_map_1",
        migration_mapping=map_obj,
        target_operations=[OperationIdentity(method="GET", path="/v2/c")],
    )
    with pytest.raises(LeakageDetectedError, match="operation-pair or migration-mapping"):
        audit_no_leakage_v1_3([r_train, r_test])

    # Case 18 & 19: Existing WPLEVY downgrade & zero verified real-source migrations preserved
    _, w_audit = run_migration_evidence_audit(cache_dir=None)
    assert w_audit.confirmed_migrations_count == 0
    assert w_audit.downgraded_count == 1

    v13_manifest = build_tracebench_v1_3_corpus(output_dir=tmp_path)
    assert v13_manifest["leakage_status"] == "PASS"
    assert v13_manifest["dataset_quality"]["real_source_observed_migration_records"] == 0

    # Verify cohort isolation and tinbase reclassification in v1.3
    dev_v13 = [
        TraceBenchRecord.model_validate_json(line)
        for line in (tmp_path / "tracebench" / "tracebench_dev_v1_3.jsonl")
        .read_text(encoding="utf-8")
        .splitlines()
        if line.strip()
    ]
    tinbase_v13 = next(
        r
        for r in dev_v13
        if r.record_id == "m032_twilio_core_messages_v2010_tinbase_tinbase__4ba1aa"
    )
    assert tinbase_v13.expected_breaking is False
    assert tinbase_v13.ground_truth_status == GroundTruthStatus.CONFIRMED_NON_BREAKING

    # Case 20: Historical v1.0, v1.1, v1.2, and v1.2.1 files remain byte-for-byte (LF) immutable
    def _lf_sha256(path: Path) -> str:
        return hashlib.sha256(path.read_bytes().replace(b"\r\n", b"\n")).hexdigest()

    expected_hashes = {
        "data/manifests/baseline_eval_report.json": (
            "f0f45c6e2c83a4de33621b2ad7519cba958345e3ee707e21189561c663ae92b1"
        ),
        "data/manifests/baseline_eval_report_v1_1.json": (
            "4e825961b9e8805f588a240e5cf289c2e938dadc7d532f707b0ad581b7f59e30"
        ),
        "data/manifests/baseline_eval_report_v1_2.json": (
            "ef0d7f9ab7ddc7ee363246ca9aeed09b7d16e5e184bcb1866a059c433bd531b7"
        ),
        "data/manifests/baseline_eval_report_v1_2_1.json": (
            "28d875a45e7527bba89420799ddc2d8894b4596daf264446504681dbb5027b77"
        ),
        "data/manifests/migration_evidence_audit_v1_2_1.json": (
            "dc5fce8ec87d5d473a0d62dd6e80a97958813ab37f176b4a345dd45cf1514da9"
        ),
        "data/tracebench/tracebench_dev_v1_2_1.jsonl": (
            "c5ea815447ee400a8f514709c6a1285dd3b1bf95d38f10d41831d07b78289fa5"
        ),
        "data/tracebench/tracebench_test_quarantined_v1_2_1.jsonl": (
            "4f6b66497f645e585476b4b69a473b0a4074dd007a61058daa5f45189ab2ef18"
        ),
    }
    for rel_path, expected in expected_hashes.items():
        assert _lf_sha256(Path(rel_path)) == expected


def test_h10_api_contracts_operation_fields_and_server_base_path(tmp_path: Path) -> None:
    """H-10: Backward-compatible API responses, operation_summary & OpenAPI servers base path."""
    # Server base-path extraction check (Discord /api/v10 style)
    spec_v1 = {
        "openapi": "3.0.3",
        "info": {"title": "SrvAPI", "version": "1.0.0"},
        "servers": [{"url": "https://api.example.com/api/v10"}],
        "paths": {
            "/channels/{channel_id}/messages": {
                "get": {"responses": {"200": {"description": "ok"}}},
                "post": {
                    "requestBody": {
                        "content": {"application/json": {"schema": {"type": "object"}}}
                    },
                    "responses": {"200": {"description": "ok"}},
                },
            }
        },
    }
    spec_v2 = {
        "openapi": "3.0.3",
        "info": {"title": "SrvAPI", "version": "2.0.0"},
        "servers": [{"url": "https://api.example.com/api/v10"}],
        "paths": {
            "/channels/{channel_id}/messages": {
                "post": {
                    "requestBody": {
                        "content": {"application/json": {"schema": {"type": "object"}}}
                    },
                    "responses": {"200": {"description": "ok"}},
                }
            }
        },
    }
    doc1 = parse_openapi_bytes(json.dumps(spec_v1).encode("utf-8"), spec_id="s1")
    assert len(doc1.operations) == 2
    assert extract_spec_server_base_paths(doc1.normalized_openapi3_spec) == ("/api/v10",)

    # /v1/analyze skips POST consumer against removed GET & returns operation_summary cleanly
    zbuf = io.BytesIO()
    with zipfile.ZipFile(zbuf, "w") as zf:
        zf.writestr(
            "send.ts",
            'export async function send(id: string) {\n'
            '  return fetch(`https://api.example.com/api/v10/channels/${id}/messages`, '
            '{ method: "POST" });\n'
            '}\n',
        )

    from datetime import UTC, datetime, timedelta

    from packages.domain.config import ApiKeyRecord, generate_api_key, hash_api_key

    raw_key = generate_api_key("test")
    now_ts = datetime.now(UTC)
    key_rec = ApiKeyRecord(
        key_id="k-m0033",
        tenant_id="tenant-m0033",
        environment="test",
        sha256_digest=hash_api_key(raw_key),
        created_at=now_ts - timedelta(hours=1),
        expires_at=now_ts + timedelta(days=1),
    )
    cfg = TraceGuardSettings(
        _env_file=None,  # type: ignore[call-arg]
        env="test",
        sqlite_db_path=tmp_path / "h10.db",
        inference_mode="deterministic_only",
        api_keys=(key_rec,),
    )
    with TestClient(create_app(cfg)) as client:
        resp = client.post(
            "/v1/analyze",
            headers={"Authorization": f"Bearer {raw_key}"},
            files={
                "old_spec": ("v1.json", json.dumps(spec_v1).encode(), "application/json"),
                "new_spec": ("v2.json", json.dumps(spec_v2).encode(), "application/json"),
                "consumer_zip": ("repo.zip", zbuf.getvalue(), "application/zip"),
            },
        )
    assert resp.status_code == 200
    body = resp.json()
    assert body["operation_summary"]["confirmed_breaking_operations"] == 0
    assert body["operation_summary"]["method_mismatch_exclusions"] >= 1
    assert all(
        f["confidence_status"] == "NO_REFERENCE_FOUND" for f in body["findings"]
    )
    # Build findings check when consumer calls GET too
    doc2 = parse_openapi_bytes(json.dumps(spec_v2).encode("utf-8"), spec_id="s2")
    raw_rem = map_oasdiff_changes(
        [
            RawOasdiffChange(
                id="api-path-removed-without-deprecation",
                text="removed GET",
                level=3,
                operation="get",
                path="/channels/{channel_id}/messages",
            )
        ],
        old_spec_id="s1",
        new_spec_id="s2",
    )
    from packages.domain.models import DiffResult

    fake_diff = DiffResult(
        old_spec_sha256="a",
        new_spec_sha256="b",
        oasdiff_version="1.42.0",
        oasdiff_binary_sha256="c",
        changes=raw_rem,
        breaking_count=1,
    )
    refs_get = extract_references_from_source(
        'fetch(`https://api.example.com/api/v10/channels/${id}/messages`);\n',
        file_path="get.ts",
        language="typescript",
    )
    findings_get = build_findings(
        fake_diff,
        ConsumerScanResult(consumer_repo_id="x", scanned_files=1, references=refs_get),
        {"get.ts": 'fetch(`https://api.example.com/api/v10/channels/${id}/messages`);\n'},
        old_spec=doc1,
        new_spec=doc2,
    )
    assert findings_get[0].confidence_status == ReferenceStatus.CONFIRMED_REFERENCE
    assert findings_get[0].operation_id == "GET /channels/{param_1}/messages"

    # Legacy SQLite JSON row lacking M003.3 optional fields still deserializes cleanly
    legacy_report = AnalysisReport(
        run_id="legacy-run-1",
        old_spec_sha256="1" * 64,
        new_spec_sha256="2" * 64,
        consumer_repo_id="legacy",
        oasdiff_version="1.42.0",
        inference_mode="deterministic_only",
        findings=[],
    )
    repo = RunRepository(tmp_path / "legacy_compat.db")
    repo.save_report(legacy_report, tenant_id="tenant-m0033-compat")
    loaded = repo.get_report("legacy-run-1", tenant_id="tenant-m0033-compat")
    assert loaded is not None and loaded.operation_summary == {}
    repo.dispose()


def test_v1_3_reproducibility_matches_committed_manifests(tmp_path: Path) -> None:
    """Section 5: Regenerate v1.3 outputs offline and verify exact stability against manifests."""
    rebuilt = build_tracebench_v1_3_corpus(output_dir=tmp_path)
    assert rebuilt["leakage_status"] == "PASS"
    assert rebuilt["total_records"] == 66
    dev_r = [
        TraceBenchRecord.model_validate_json(line)
        for line in (tmp_path / "tracebench" / "tracebench_dev_v1_3.jsonl")
        .read_text(encoding="utf-8")
        .splitlines()
        if line.strip()
    ]
    test_r = [
        TraceBenchRecord.model_validate_json(line)
        for line in (tmp_path / "tracebench" / "tracebench_test_quarantined_v1_3.jsonl")
        .read_text(encoding="utf-8")
        .splitlines()
        if line.strip()
    ]
    from packages.domain.models import MigrationEvidenceAuditReport, MiningCandidateOutcome

    mig_audit = MigrationEvidenceAuditReport.model_validate_json(
        Path("data/manifests/migration_evidence_audit_v1_2_1.json").read_text(encoding="utf-8")
    )
    cand_outcomes = [
        MiningCandidateOutcome.model_validate_json(line)
        for line in Path("data/manifests/real_consumer_candidates_v1_2.jsonl")
        .read_text(encoding="utf-8")
        .splitlines()
        if line.strip()
    ]
    rebuilt_rep, rebuilt_audit = evaluate_operation_level_pipeline(
        dev_r + test_r,
        split_name="all",
        candidate_outcomes=cand_outcomes,
        migration_audit=mig_audit,
        source_manifest_hashes=dict(rebuilt["source_manifest_hashes"]),
    )
    committed_rep = json.loads(
        Path("data/manifests/operation_level_eval_report_v1_3.json").read_text(encoding="utf-8")
    )
    assert rebuilt_rep.total_records == committed_rep["total_records"] == 62
    assert rebuilt_rep.skipped_unpaired_records == committed_rep["skipped_unpaired_records"] == 4
    assert rebuilt_rep.structural_rules_metrics == committed_rep["structural_rules_metrics"]
    assert rebuilt_rep.static_consumer_metrics == committed_rep["static_consumer_metrics"]
    assert rebuilt_rep.evidence_metrics == committed_rep["evidence_metrics"]
    assert (
        rebuilt_rep.path_vs_operation_comparison == committed_rep["path_vs_operation_comparison"]
    )
    committed_audit = json.loads(
        Path("data/manifests/operation_matching_audit_v1_3.json").read_text(encoding="utf-8")
    )
    assert (
        rebuilt_audit.method_mismatch_skipped_total
        == committed_audit["method_mismatch_skipped_total"]
    )
    assert rebuilt_audit.ambiguous_reference_total == committed_audit["ambiguous_reference_total"]

