"""Unit and pipeline tests for M003.2 real OSS consumer mining, provenance, and leakage."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

import pytest
from packages.dataset.eval_harness import evaluate_v1_2_pipeline
from packages.dataset.leakage import (
    assign_splits_v1_2_conservative,
    audit_no_leakage_v1_2,
    compute_near_duplicate_fingerprint,
)
from packages.dataset.miner import (
    CandidateTarget,
    MiningTaskSpec,
    collect_and_verify_candidate,
    extract_self_contained_spec_slice,
    has_secrets_or_pii,
    is_vendored_or_generated_path,
    sha256_hex,
)
from packages.dataset.pipeline import build_tracebench_v1_2_corpus
from packages.dataset.registry import verify_consumer_repo_license_and_origin
from packages.domain.errors import ExternalRefForbiddenError, LeakageDetectedError
from packages.domain.models import (
    ChangeCategory,
    ConfidenceLevel,
    ConsumerOriginClassification,
    GroundTruthEvidence,
    GroundTruthStatus,
    MigrationMapping,
    ProvenanceAttribute,
    RealConsumerBenchmarkRecord,
    ReferenceStatus,
    SpecOriginClassification,
    TraceBenchRecord,
)


class _MockGitHubClient:
    """Deterministic offline GitHub REST API double."""

    def __init__(
        self,
        json_map: dict[str, Any],
        files: dict[tuple[str, str, str], bytes],
    ) -> None:
        self._json_map = json_map
        self._files = files

    def get_json(self, path: str) -> Any:
        if path not in self._json_map:
            raise RuntimeError(f"Mock 404 for GET {path}")
        return self._json_map[path]

    def fetch_file_bytes(self, repo_slug: str, commit_sha: str, file_path: str) -> bytes:
        key = (repo_slug, commit_sha.lower(), file_path)
        if key not in self._files:
            raise RuntimeError(f"Mock 404 for file {key}")
        return self._files[key]


def _make_valid_real_record(**overrides: Any) -> RealConsumerBenchmarkRecord:
    base: dict[str, Any] = {
        "record_id": "m032_demo_py",
        "api_family_id": "demo_api_v1",
        "api_provider": "demo",
        "api_spec_repository": "demo-org/openapi",
        "api_spec_commit_old": "a" * 40,
        "api_spec_commit_new": "b" * 40,
        "api_spec_file_old": "spec.json",
        "api_spec_file_new": "spec.json",
        "api_spec_sha256_old": "1" * 64,
        "api_spec_sha256_new": "2" * 64,
        "consumer_repository": "acme-org/consumer-app",
        "consumer_commit": "c" * 40,
        "consumer_file_path": "src/client.py",
        "consumer_file_sha256": "3" * 64,
        "consumer_language": "python",
        "consumer_origin_classification": ConsumerOriginClassification.DIRECT_SOURCE_EXTRACT,
        "spec_origin_classification": SpecOriginClassification.DIRECT_SOURCE_EXTRACT,
        "license_spdx": "MIT",
        "license_evidence_url": "https://github.com/acme-org/consumer-app/blob/main/LICENSE",
        "evolution_category": "removed_endpoint",
        "migration_commit": "",
        "migration_evidence_url": "",
        "ground_truth_status": GroundTruthStatus.POSSIBLE_BREAKING,
        "ground_truth_evidence": GroundTruthEvidence(
            level_a_structural_change="GET /v1/legacy removed",
            level_b_consumer_impact="requests.get('/v1/legacy') in src/client.py",
            evidence_level_achieved="A_PLUS_B_STATIC",
            limitations=["Static analysis only; no execution evidence"],
        ),
        "confidence_level": ConfidenceLevel.MEDIUM,
        "execution_evidence_scope": "none",
        "split": "dev_train",
        "collection_timestamp": "2026-12-08T00:00:00+00:00",
        "spec_license_spdx": "MIT",
        "consumer_license_spdx": "MIT",
        "attribution_notice": "Source: acme-org/consumer-app (MIT)",
        "excerpt_file_path": (
            "data/tracebench/real_oss_consumers_v1_2/m032_demo_py/consumer/client.py"
        ),
        "excerpt_start_line": 1,
        "excerpt_end_line": 10,
        "excerpt_sha256": "4" * 64,
        "scoped_old_spec_file": "v1.json",
        "scoped_new_spec_file": "v2.json",
        "scoped_old_spec_sha256": "5" * 64,
        "scoped_new_spec_sha256": "6" * 64,
        "expected_breaking": True,
        "expected_change_category": ChangeCategory.BREAKING,
        "expected_consumer_impact": ReferenceStatus.CONFIRMED_REFERENCE,
        "expected_abstain": False,
        "required_evidence_pointers": ["GET /v1/legacy", "consumer/client.py"],
    }
    base.update(overrides)
    return RealConsumerBenchmarkRecord(**base)


def test_m003_2_provenance_validation_fails_closed_on_missing_or_conflicting_evidence() -> None:
    valid = _make_valid_real_record()
    assert valid.record_id == "m032_demo_py"

    # Must reject unpinned commit SHA
    with pytest.raises(ValueError, match="40-hex commit SHA"):
        _make_valid_real_record(consumer_commit="main")

    # Must reject short/invalid SHA-256 digest
    with pytest.raises(ValueError, match="64-hex SHA-256"):
        _make_valid_real_record(consumer_file_sha256="deadbeef")

    # Must reject missing/ambiguous/copyleft license
    for bad_lic in ("NOASSERTION", "GPL-3.0", "", "UNKNOWN"):
        with pytest.raises(ValueError, match="allowlisted permissive SPDX"):
            _make_valid_real_record(license_spdx=bad_lic)

    # Must never infer CONFIRMED_BREAKING solely from A + B without Level C breakage evidence
    with pytest.raises(ValueError, match="level_c_observed_breakage"):
        _make_valid_real_record(ground_truth_status=GroundTruthStatus.CONFIRMED_BREAKING)

    # Must reject CONFIRMED_MIGRATION without 40-hex commit + URL + level_d
    with pytest.raises(ValueError, match="40-hex migration_commit"):
        _make_valid_real_record(ground_truth_status=GroundTruthStatus.CONFIRMED_MIGRATION)

    # Must reject synthetic consumer classification inside M003.2 real record
    with pytest.raises(ValueError, match="DIRECT_SOURCE_EXTRACT or ADAPTED_SOURCE_DERIVED"):
        _make_valid_real_record(
            consumer_origin_classification=ConsumerOriginClassification.AUTHORED_PATTERN_MODELED_ON_SOURCE
        )


def test_m003_2_license_fork_secrets_and_external_ref_controls() -> None:
    # 1. Permissive non-fork succeeds with attribution
    ok, spdx, url, attr, is_fork, _, _ = verify_consumer_repo_license_and_origin(
        {"full_name": "org/app", "fork": False, "license": {"spdx_id": "MIT"}},
        {"license": {"spdx_id": "MIT"}, "html_url": "https://github.com/org/app/blob/main/LICENSE"},
    )
    assert ok is True
    assert spdx == "MIT"
    assert "LICENSE" in url
    assert "org/app" in attr
    assert is_fork is False

    # 2. Ambiguous / copyleft / missing SPDX fails closed
    for spdx_bad in ("NOASSERTION", "AGPL-3.0", "MPL-2.0", ""):
        ok_b, _, _, _, _, _, reason = verify_consumer_repo_license_and_origin(
            {"full_name": "org/priv", "fork": False, "license": {"spdx_id": spdx_bad}},
            None,
        )
        assert ok_b is False
        assert "license" in reason.lower()

    # 3. GitHub fork rejected with parent recorded
    ok_f, _, _, _, is_fork_f, parent_f, _ = verify_consumer_repo_license_and_origin(
        {
            "full_name": "user/fork-app",
            "fork": True,
            "parent": {"full_name": "upstream/app"},
            "license": {"spdx_id": "MIT"},
        },
        None,
    )
    assert ok_f is False
    assert is_fork_f is True
    assert parent_f == "upstream/app"

    # 4. Secrets / personal email PII blocked deterministically
    has_sec, _ = has_secrets_or_pii('token = "ghp_1234567890abcdef1234567890abcdef"')
    assert has_sec is True
    has_pii, _ = has_secrets_or_pii('author = "alice@gmail.com"')
    assert has_pii is True
    clean_ok, _ = has_secrets_or_pii('contact = "support@example.com"')
    assert clean_ok is False

    # 5. Vendored / detector path exclusion
    assert is_vendored_or_generated_path("vendor/stripe/client.py") is True
    assert is_vendored_or_generated_path("src/client.py", "Yelp/detect-secrets") is True
    assert is_vendored_or_generated_path("src/billing/client.ts", "acme/app") is False

    # 6. External $ref blocked during OpenAPI slicing
    spec_ext = json.dumps(
        {
            "openapi": "3.0.3",
            "info": {"title": "Ext", "version": "1"},
            "paths": {
                "/v1/items": {
                    "get": {
                        "responses": {"200": {"$ref": "https://evil.invalid/schema.json"}}
                    }
                }
            },
        }
    ).encode("utf-8")
    with pytest.raises(ExternalRefForbiddenError):
        extract_self_contained_spec_slice(spec_ext, target_paths=["/v1/items"])


def test_m003_2_offline_collection_migration_verification_and_server_rejection(
    tmp_path: Path,
) -> None:
    old_spec = json.dumps(
        {
            "openapi": "3.0.3",
            "info": {"title": "PayAPI", "version": "1.0.0"},
            "paths": {
                "/v1/legacy_usage": {
                    "post": {
                        "responses": {"200": {"description": "ok"}}
                    }
                },
                "/v1/meter_events": {
                    "post": {
                        "responses": {"200": {"description": "ok"}}
                    }
                },
            },
        }
    ).encode("utf-8")
    new_spec = json.dumps(
        {
            "openapi": "3.0.3",
            "info": {"title": "PayAPI", "version": "2.0.0"},
            "paths": {
                "/v1/meter_events": {
                    "post": {
                        "responses": {"200": {"description": "ok"}}
                    }
                }
            },
        }
    ).encode("utf-8")

    task = MiningTaskSpec(
        family_id="pay_legacy_v1",
        api_provider="payapi",
        api_spec_repository="payorg/openapi",
        api_spec_commit_old="1" * 40,
        api_spec_commit_new="2" * 40,
        api_spec_file_old="spec.json",
        api_spec_file_new="spec.json",
        target_paths=["/v1/legacy_usage", "/v1/meter_events"],
        evolution_category="removed_endpoint_with_migration",
        default_split="dev_train",
        description="Removed /v1/legacy_usage in v2.0.0",
    )

    parent_sha = "a" * 40
    mig_sha = "b" * 40
    before_py = (
        b"import requests\n\n"
        b"def report():\n"
        b'    return requests.post("https://api.pay.test/v1/legacy_usage", json={"qty": 1})\n'
    )
    after_py = (
        b"import requests\n\n"
        b"def report():\n"
        b'    return requests.post("https://api.pay.test/v1/meter_events", json={"qty": 1})\n'
    )
    server_shim_py = (
        b"from fastapi import FastAPI\n"
        b"app = FastAPI()\n"
        b'@app.post("/v1/legacy_usage")\n'
        b"def mock_handler():\n"
        b"    return {}\n"
    )

    client = _MockGitHubClient(
        json_map={
            "repos/payorg/openapi": {
                "full_name": "payorg/openapi",
                "fork": False,
                "license": {"spdx_id": "MIT"},
            },
            "repos/payorg/openapi/license": {
                "license": {"spdx_id": "MIT"},
                "html_url": "https://github.com/payorg/openapi/blob/main/LICENSE",
            },
            "repos/apporg/client": {
                "full_name": "apporg/client",
                "fork": False,
                "license": {"spdx_id": "MIT"},
            },
            "repos/apporg/client/license": {
                "license": {"spdx_id": "MIT"},
                "html_url": "https://github.com/apporg/client/blob/main/LICENSE",
            },
            f"repos/apporg/client/commits/{mig_sha}": {
                "sha": mig_sha,
                "parents": [{"sha": parent_sha}],
                "commit": {
                    "message": "Migrate away from removed /v1/legacy_usage to /v1/meter_events"
                },
                "files": [{"filename": "src/usage.py"}],
            },
            "repos/apporg/shim": {
                "full_name": "apporg/shim",
                "fork": False,
                "license": {"spdx_id": "MIT"},
            },
            "repos/apporg/shim/license": {
                "license": {"spdx_id": "MIT"},
                "html_url": "https://github.com/apporg/shim/blob/main/LICENSE",
            },
            "repos/apporg/shim/commits?path=shim.py&per_page=1": [{"sha": parent_sha}],
        },
        files={
            ("apporg/client", parent_sha, "src/usage.py"): before_py,
            ("apporg/client", mig_sha, "src/usage.py"): after_py,
            ("apporg/shim", parent_sha, "shim.py"): server_shim_py,
        },
    )

    # Without explicit MigrationMapping, old op matches AST but replacement mapping is omitted ->
    # cannot earn CONFIRMED_MIGRATION (downgraded cleanly to POSSIBLE_BREAKING).
    rec_nomap, out_nomap = collect_and_verify_candidate(
        client,
        spec_task=task,
        candidate=CandidateTarget(
            record_id="m032_mig_nomap_py",
            family_id="pay_legacy_v1",
            consumer_repository="apporg/client",
            consumer_file_path="src/usage.py",
            migration_commit=mig_sha,
        ),
        old_spec_full_bytes=old_spec,
        new_spec_full_bytes=new_spec,
        output_dir=tmp_path / "out_nomap",
    )
    assert rec_nomap is not None
    assert out_nomap.outcome == "ACCEPTED"
    assert rec_nomap.ground_truth_status == GroundTruthStatus.POSSIBLE_BREAKING

    # With explicit MigrationMapping + verified old->new AST calls -> CONFIRMED_MIGRATION
    explicit_map = MigrationMapping(
        mapping_id="pay_legacy_to_meter_map",
        old_api_family="pay_legacy_v1",
        new_api_family="pay_legacy_v1",
        old_operation_method="POST",
        old_operation_path="/v1/legacy_usage",
        new_operation_method="POST",
        new_operation_path="/v1/meter_events",
        evidence_source="unit_test_explicit_mapping",
        verification_status="UNVERIFIED",
    )
    rec, out = collect_and_verify_candidate(
        client,
        spec_task=task,
        candidate=CandidateTarget(
            record_id="m032_mig_test_py",
            family_id="pay_legacy_v1",
            consumer_repository="apporg/client",
            consumer_file_path="src/usage.py",
            migration_commit=mig_sha,
            migration_mapping=explicit_map,
        ),
        old_spec_full_bytes=old_spec,
        new_spec_full_bytes=new_spec,
        output_dir=tmp_path / "out",
    )
    assert rec is not None
    assert out.outcome == "ACCEPTED"
    assert rec.ground_truth_status == GroundTruthStatus.CONFIRMED_MIGRATION
    assert rec.consumer_commit == parent_sha
    assert rec.migration_commit == mig_sha
    assert rec.consumer_file_sha256 == hashlib.sha256(before_py).hexdigest()
    assert rec.ground_truth_evidence.evidence_level_achieved == "A_B_D_MIGRATION"
    assert rec.ground_truth_evidence.migration_verification_status == "VERIFIED_STRICT_TRANSITION"
    assert rec.ground_truth_evidence.after_file_sha256 == hashlib.sha256(after_py).hexdigest()
    assert rec.required_evidence_pointers == ["POST /v1/legacy_usage", "usage.py"]

    # Server decorator mock (@app.post) rejected as non-consumer
    rec_s, out_s = collect_and_verify_candidate(
        client,
        spec_task=task,
        candidate=CandidateTarget(
            record_id="m032_shim_reject_py",
            family_id="pay_legacy_v1",
            consumer_repository="apporg/shim",
            consumer_file_path="shim.py",
        ),
        old_spec_full_bytes=old_spec,
        new_spec_full_bytes=new_spec,
        output_dir=tmp_path / "out",
    )
    assert rec_s is None
    assert out_s.outcome == "REJECTED_NO_AST_MATCH"


def test_m003_2_nine_dimension_leakage_and_conservative_quarantine() -> None:
    r_train = _make_valid_real_record(record_id="r_tr", split="dev_train").to_tracebench_record()
    r_val = _make_valid_real_record(
        record_id="r_vl",
        split="dev_val",
        api_family_id="other_api_v1",
        api_spec_repository="other-org/openapi",
        api_spec_commit_old="d" * 40,
        api_spec_commit_new="e" * 40,
        api_spec_sha256_old="7" * 64,
        api_spec_sha256_new="8" * 64,
        scoped_old_spec_sha256="7" * 64,
        scoped_new_spec_sha256="8" * 64,
        consumer_repository="other-cons/app",
        consumer_commit="f" * 40,
        consumer_file_sha256="9" * 64,
        excerpt_sha256="a" * 64,
        required_evidence_pointers=["POST /v1/val_only", "other.ts"],
    ).to_tracebench_record()
    r_test = _make_valid_real_record(
        record_id="r_ts",
        split="test_quarantined",
        api_family_id="test_api_v1",
        api_spec_repository="test-org/openapi",
        api_spec_commit_old="1a" * 20,
        api_spec_commit_new="2b" * 20,
        api_spec_sha256_old="c" * 64,
        api_spec_sha256_new="d" * 64,
        scoped_old_spec_sha256="c" * 64,
        scoped_new_spec_sha256="d" * 64,
        consumer_repository="test-cons/app",
        consumer_commit="3c" * 20,
        consumer_file_sha256="e" * 64,
        excerpt_sha256="f" * 64,
        required_evidence_pointers=["DELETE /v1/test_only", "test_svc.js"],
    ).to_tracebench_record()

    # Clean 3-way split passes 9-dimension audit
    rep = audit_no_leakage_v1_2([r_train, r_val, r_test])
    assert rep["status"] == "PASS"

    # 1. Shared spec_repo across splits must fail closed
    with pytest.raises(LeakageDetectedError, match="audit dimensions"):
        audit_no_leakage_v1_2(
            [
                r_train,
                r_val,
                r_test.model_copy(update={"api_spec_repository": "demo-org/openapi"}),
            ]
        )

    # 2. Shared consumer fork parent across splits must fail closed
    with pytest.raises(LeakageDetectedError):
        audit_no_leakage_v1_2(
            [
                r_train.model_copy(update={"consumer_fork_parent": "shared/upstream"}),
                r_val,
                r_test.model_copy(update={"consumer_fork_parent": "shared/upstream"}),
            ]
        )

    # 3. Near-duplicate snippet across splits must fail closed
    fp1 = compute_near_duplicate_fingerprint("requests.get('https://api.example.com/v1/x') # c1")
    fp2 = compute_near_duplicate_fingerprint("requests.get('https://api.example.com/v1/x') # c2")
    assert fp1 == fp2
    with pytest.raises(LeakageDetectedError):
        audit_no_leakage_v1_2(
            [r_train, r_val, r_test],
            near_dup_fingerprints={"r_tr": fp1, "r_ts": fp2, "r_vl": sha256_hex(b"distinct")},
        )

    # 4. Shared migration commit across splits must fail closed
    with pytest.raises(LeakageDetectedError):
        audit_no_leakage_v1_2(
            [
                r_train.model_copy(update={"migration_commit": "4d" * 20}),
                r_val,
                r_test.model_copy(update={"migration_commit": "4d" * 20}),
            ]
        )

    # 5. Synthetic vs real contamination must fail closed
    syn = TraceBenchRecord(
        record_id="syn_1",
        split="dev_val",
        api_family_id="syn_fam",
        provider_id="syn",
        license_spdx="MIT",
        label_provenance="human_reviewed_execution_unverified",
        provenance_attributes=[ProvenanceAttribute.SYNTHETIC_AUTHORED],
        is_synthetic=True,
        old_spec_uri="fixture://v1.json",
        new_spec_uri="fixture://v2.json",
        old_spec_sha256="c" * 64,
        new_spec_sha256="b" * 64,
        consumer_repo_id="syn-cons",
        expected_breaking=True,
        expected_change_category=ChangeCategory.BREAKING,
        expected_consumer_impact=ReferenceStatus.CONFIRMED_REFERENCE,
        expected_abstain=False,
    )
    with pytest.raises(LeakageDetectedError):
        audit_no_leakage_v1_2([r_train, syn, r_test])

    # 6. Conservative union-find quarantined grouping pulls linked component together
    grouped = assign_splits_v1_2_conservative(
        [
            r_train,
            r_val.model_copy(update={"consumer_repo_id": "acme-org/consumer-app"}),
            r_test,
        ],
        test_spec_repos={"test-org/openapi"},
        val_spec_repos={"other-org/openapi"},
    )
    by_id = {x.record_id: x.split for x in grouped}
    assert by_id["r_tr"] == by_id["r_vl"]


def test_m003_2_offline_build_and_cohort_evaluation_preserves_history(tmp_path: Path) -> None:
    manifest = build_tracebench_v1_2_corpus(
        output_dir=tmp_path,
        fetch_upstream=False,
        verify_licenses_live=False,
    )
    assert manifest["dataset_version"] == "v1.2"
    assert manifest["leakage_status"] == "PASS"
    assert (tmp_path / "tracebench" / "tracebench_dev_v1_2.jsonl").exists()
    assert (tmp_path / "tracebench" / "tracebench_test_quarantined_v1_2.jsonl").exists()
    assert (tmp_path / "manifests" / "dataset_quality_v1_2.json").exists()
    assert (tmp_path / "manifests" / "leakage_audit_v1_2.json").exists()

    dev = [
        TraceBenchRecord.model_validate_json(line)
        for line in (tmp_path / "tracebench" / "tracebench_dev_v1_2.jsonl")
        .read_text(encoding="utf-8")
        .splitlines()
        if line.strip()
    ]
    test = [
        TraceBenchRecord.model_validate_json(line)
        for line in (tmp_path / "tracebench" / "tracebench_test_quarantined_v1_2.jsonl")
        .read_text(encoding="utf-8")
        .splitlines()
        if line.strip()
    ]
    rep = evaluate_v1_2_pipeline(dev + test, split_name="test_v1_2")
    assert set(rep.cohort_breakdown.keys()) == {
        "synthetic_authored",
        "synthetic_execution_oracle",
        "real_source_static",
        "real_source_observed_breakage",
        "real_source_observed_migration",
        "uncertain_and_unverified",
    }
    assert rep.cohort_breakdown["synthetic_execution_oracle"].total_records == 15


def test_m003_2_committed_corpus_and_historical_baselines_integrity() -> None:
    real_jsonl = Path("data/tracebench/real_oss_consumers_v1_2.jsonl")
    real_root = Path("data/tracebench/real_oss_consumers_v1_2")
    assert real_jsonl.exists() and real_root.exists()

    raw_rows = [
        json.loads(line)
        for line in real_jsonl.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    assert len(raw_rows) == 22
    dir_names = {p.name for p in real_root.iterdir() if p.is_dir()}
    assert dir_names == {str(r["record_id"]) for r in raw_rows}

    # Historical M003.2 WPLEVY claim fails strict M003.2.1 H-01 validation without tampering source
    for raw in raw_rows:
        rid = str(raw["record_id"])
        assert raw["license_spdx"] in {"MIT", "Apache-2.0"}
        assert raw["consumer_repo_is_fork"] is False
        cdir = real_root / rid
        assert (cdir / "NOTICE.txt").exists()
        assert (cdir / "v1.json").exists() and (cdir / "v2.json").exists()
        cons_file = cdir / "consumer" / Path(str(raw["consumer_file_path"])).name
        assert cons_file.exists()
        assert sha256_hex(cons_file.read_bytes().replace(b"\r\n", b"\n")) == raw["excerpt_sha256"]
        assert all(not str(p).startswith("consumer/") for p in raw["required_evidence_pointers"])
        if rid == "m032_mig_stripe_wplevy_dottiedeeds_js":
            with pytest.raises(ValueError, match="A_B_D_MIGRATION"):
                RealConsumerBenchmarkRecord.model_validate(raw)
        else:
            RealConsumerBenchmarkRecord.model_validate(raw)

    # Remediated v1.2.1 splits validate 100% cleanly and pass 9-dimension leakage audit
    dev_v1_2_1 = [
        TraceBenchRecord.model_validate_json(line)
        for line in Path("data/tracebench/tracebench_dev_v1_2_1.jsonl")
        .read_text(encoding="utf-8")
        .splitlines()
        if line.strip()
    ]
    test_v1_2_1 = [
        TraceBenchRecord.model_validate_json(line)
        for line in Path("data/tracebench/tracebench_test_quarantined_v1_2_1.jsonl")
        .read_text(encoding="utf-8")
        .splitlines()
        if line.strip()
    ]
    audit = audit_no_leakage_v1_2(dev_v1_2_1 + test_v1_2_1)
    assert audit["status"] == "PASS"

    # Historical M002 v1.0 and M003.1.1 v1.1 baselines must remain untouched
    v1_0 = json.loads(Path("data/manifests/baseline_eval_report.json").read_text(encoding="utf-8"))
    v1_1 = json.loads(
        Path("data/manifests/baseline_eval_report_v1_1.json").read_text(encoding="utf-8")
    )
    assert v1_0["total_records"] == 13
    assert v1_1["dataset_version"] == "v1.1"
    assert v1_1["total_records"] == 40
