"""M003.7 Independent Scientific Audit & Benchmark Validity tests.

Runs strictly read-only/temp-output verification of M003.6 claims without modifying
frozen v1.6 benchmark artifacts, detector rules, or historical v1.0-v1.5.2 data.
"""

from __future__ import annotations

from pathlib import Path

from packages.dataset.audit_v1_6 import run_independent_audit


def test_m003_7_inventory_metrics_and_historical_reproduce() -> None:
    """Independent recomputation reconciles 98/94/32 inventory, metrics, and historical pins."""
    summary = run_independent_audit(Path("."))

    assert summary["scientific_verdict"] == "VERIFIED WITH LIMITATIONS"
    inv = summary["inventory"]
    assert inv["total_records"] == 98
    assert inv["unique_record_ids"] == 98
    assert inv["split_counts"] == {
        "dev_train": 37,
        "dev_val": 29,
        "test_quarantined": 32,
    }
    assert len(inv["spec_only_ids"]) == 6

    recomp = summary["metric_recomputations"]
    for split_key in ("all", "test_quarantined", "dev_train", "dev_val"):
        assert recomp[split_key]["recomputation_mismatches"] == {}

    assert summary["historical_immutability"]["files_verified_count"] == 51
    assert summary["historical_immutability"]["exact_hash_match_with_v1_6_manifest"] is True


def test_m003_7_detects_freeze_gaps_and_metric_confounds_candidly() -> None:
    """Audit exposes unfrozen code/fixtures, CRLF vs LF freeze hash, and metric confounds."""
    summary = run_independent_audit(Path("."))

    fa = summary["freeze_audit"]
    assert fa["verify_heldout_freeze_ok"] is True
    assert fa["frozen_artifacts_count"] == 181
    assert fa["raw_vs_text_sha256_equal"] is False
    assert fa["unfrozen_package_python_files_count"] >= 57
    assert fa["sdk_manifest_v1_6_pinned_in_freeze"] is False
    assert fa["unfrozen_eval_fixture_counts"]["tests/fixtures/tracebench_cases"] == 50
    assert fa["unfrozen_eval_fixture_counts"]["data/tracebench/real_oss_consumers_v1_2"] == 110

    lc = summary["leakage_and_clustering"]
    assert lc["dimensions_enforced_count"] == 24
    assert lc["audit_status"] == "PASS"
    assert "test_quarantined:imtaqin/cfmobile" in lc["within_split_repeated_consumer_repo"]

    all_re = summary["metric_recomputations"]["all"]
    assert all_re["real_source_derived_static_recall_all"] == [11, 23]
    assert all_re["real_source_derived_static_non_breaking_misses"] == 7
    assert all_re["real_source_derived_static_recall_breaking_only"] == [11, 16]

    test_re = summary["metric_recomputations"]["test_quarantined"]
    top_cit = test_re["top_citation_contributors"]
    assert top_cit[0][0] == 27 and top_cit[1][0] == 27


def test_m003_7_cfmobile_level_d_level_c_and_sdk_registry_audit() -> None:
    """Confirm CFMobile forensics, 0/5 Level-C auth, and exact SDK registry provenance."""
    summary = run_independent_audit(Path("."))

    cf = summary["cfmobile_level_d_forensics"]
    assert cf["parent_commit_matches"] is True
    assert cf["before_blob_sha1_ok"] is True
    assert cf["after_blob_sha1_ok"] is True
    assert cf["cfmobile_issue_identical_before_blob"] is True
    assert cf["ruleset_entrypoint_already_present_in_before"] is True
    assert cf["firewall_rules_absent_in_after"] is True
    assert cf["v2_firewall_rules_path_param_renamed_and_deprecated"] is True

    lvl_c = summary["level_c_audit_summary"]
    assert lvl_c["production_trusted_signers_count"] == 0
    assert lvl_c["allow_self_asserted_signer"] is False
    assert lvl_c["total_candidates"] == 5
    assert lvl_c["verified_level_c_count"] == 0

    sdk = summary["sdk_registry_audit"]
    assert sdk["raw_count"] == 1966
    assert sdk["dedup_count"] == 1835
    assert sdk["duplicate_groups"] == 129
    assert sdk["multi_symbol_aliases"] == 159
    assert sdk["conflicting_symbols"] == 0
    assert sdk["packages_count"] == 7
    assert sdk["legacy_head_labels_raw"] == 1069
    assert sdk["all_hashes_and_excerpts_valid"] is True
