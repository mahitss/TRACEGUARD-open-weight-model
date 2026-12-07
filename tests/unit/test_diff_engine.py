"""Unit tests for pinned oasdiff execution, validation, and regression categories."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from packages.contracts.parser import parse_openapi_bytes
from packages.diff_engine.engine import diff_specs
from packages.diff_engine.mapper import map_oasdiff_changes
from packages.diff_engine.oasdiff_runner import OasdiffRunner, RawOasdiffChange
from packages.domain.errors import BinaryIntegrityError
from packages.domain.models import ChangeCategory

FIXTURES = Path("tests/fixtures/tracebench_cases")


def _run_fixture_diff(case_name: str):
    cdir = FIXTURES / case_name
    old_doc = parse_openapi_bytes((cdir / "v1.json").read_bytes(), spec_id="v1")
    new_doc = parse_openapi_bytes((cdir / "v2.json").read_bytes(), spec_id="v2")
    return diff_specs(old_doc, new_doc)


def test_pinned_oasdiff_version_and_integrity() -> None:
    runner = OasdiffRunner()
    _, sha, version_text = runner.resolve_and_verify_binary()
    assert "1.42.0" in version_text
    assert len(sha) == 64


def test_oasdiff_rejects_corrupted_sha256() -> None:
    from packages.domain.config import TraceGuardSettings

    bad_cfg = TraceGuardSettings(oasdiff_bin_sha256="f" * 64)
    with pytest.raises(BinaryIntegrityError):
        OasdiffRunner(bad_cfg).resolve_and_verify_binary()


def test_version_pair_regressions() -> None:
    d_removed = _run_fixture_diff("case_01_removed_endpoint_py")
    assert d_removed.breaking_count >= 1
    assert any("removed" in c.rule_id for c in d_removed.changes)

    d_param_rem = _run_fixture_diff("case_02_removed_required_param_py")
    assert any("parameter-removed" in c.rule_id for c in d_param_rem.changes)

    d_opt_req = _run_fixture_diff("case_03_optional_to_required_ts")
    assert d_opt_req.breaking_count >= 1

    d_resp_rem = _run_fixture_diff("case_04_response_field_removed_py")
    assert d_resp_rem.breaking_count >= 1

    d_type = _run_fixture_diff("case_05_type_change_ts")
    assert d_type.breaking_count >= 1

    d_enum = _run_fixture_diff("case_06_enum_narrowing_py")
    assert d_enum.breaking_count >= 1

    d_auth = _run_fixture_diff("case_07_auth_change_ts")
    assert d_auth.breaking_count >= 1

    d_ref = _run_fixture_diff("case_08_schema_ref_change_py")
    assert d_ref.breaking_count >= 1

    d_desc = _run_fixture_diff("case_09_description_only")
    assert d_desc.breaking_count == 0
    assert d_desc.description_only_count >= 1
    assert d_desc.changes[0].category == ChangeCategory.DESCRIPTION_ONLY

    d_noop = _run_fixture_diff("case_10_exact_noop")
    assert d_noop.is_no_op is True
    assert d_noop.changes[0].category == ChangeCategory.NO_OP

    d_ambig = _run_fixture_diff("case_12_ambiguous_dynamic_abstention")
    assert d_ambig.uncertain_count >= 1 or d_ambig.non_breaking_count >= 1


def test_swagger_2_0_diff_via_normalization() -> None:
    s1 = {
        "swagger": "2.0",
        "info": {"title": "S", "version": "1"},
        "paths": {"/ping": {"get": {"responses": {"200": {"description": "ok"}}}}},
    }
    s2 = {
        "swagger": "2.0",
        "info": {"title": "S", "version": "2"},
        "paths": {},
    }
    d1 = parse_openapi_bytes(json.dumps(s1).encode("utf-8"), spec_id="s1")
    d2 = parse_openapi_bytes(json.dumps(s2).encode("utf-8"), spec_id="s2")
    res = diff_specs(d1, d2)
    assert res.breaking_count >= 1


def test_mapper_preserves_all_levels() -> None:
    raw = [
        RawOasdiffChange(id="r-err", text="err", level=3, operation="GET", path="/a"),
        RawOasdiffChange(id="r-warn", text="warn", level=2, operation="POST", path="/b"),
        RawOasdiffChange(id="r-info", text="info", level=1, operation="GET", path="/c"),
    ]
    mapped = map_oasdiff_changes(raw, old_spec_id="o", new_spec_id="n")
    assert [m.category for m in mapped] == [
        ChangeCategory.BREAKING,
        ChangeCategory.UNCERTAIN,
        ChangeCategory.NON_BREAKING,
    ]
