# TraceBench v1.5 Dataset & Evaluation Protocol

Implemented offline via `packages/dataset/pipeline_v1_5.py` (`build_tracebench_v1_5`) and `packages/dataset/eval_v1_5.py` (`evaluate_v1_5_pipeline` / `scripts/run_m003_5_eval.py`).

## 1. Historical Immutability

`TraceBench v1.5` **never** modifies, overwrites, or reinterprets prior releases (`v1.0`, `v1.1`, `v1.2`, `v1.2.1`, `v1.3`, `v1.4`). `tracebench_v1_5_manifest.json` cryptographically records SHA-256 digests of every upstream `v1.0`–`v1.4` manifest and JSONL file in `source_manifest_hashes`.

## 2. Corpus Composition (`total_records = 89`)

| Partition | Record Count | Notes |
|---|---|---|
| `dev_train` | `37` | Includes all `6` confirmed Stripe Level-D real OSS migrations (`WPLEVY`, `RevealUI`, `AnimClaw`, `AgentPayments`, `EventFlow`, `LanguageStory`) + Stripe `nemoguardian` partial control (`dev_train`) alongside M002–M003.4 development fixtures. |
| `dev_val` | `28` | Preserves M002–M003.4 validation cohorts (`4` Twilio spec-only records excluded from paired evaluation). |
| `test_quarantined` | `24` | Isolated test partition (`17` prior M003.4 test records + `3` GitHub real OSS migration controls + `4` real OSS issue/CI Level-C audits across Slack and ZAP). Holds `0` confirmed Level-D migrations and `0` verified Level-C breakages. |
| **Total** | **`89`** | (`85` locally evaluated + `4` remote spec-only excluded with explicit accounting in `evaluation_eligibility_v1_5.json`). |

## 3. Provenance & Origin Separation (`dataset_quality_v1_5.json`)

- `synthetic_records`: `38` (`23` synthetic static + `15` synthetic controlled oracle; `0` promoted to empirical Level C/D).
- `real_source_derived_records`: `51` (`47` paired static/migration + `4` spec-only; `0` real-source execution-verified).
- `real_source_observed_migration_records`: `6` (strict Level-D verified, all `dev_train`).
- `real_source_observed_breakage_records`: `0` (honest downgrade of `3` Slack issues + rejection of `1` ZAP permission error).
- `consumer_origin` distribution: `DIRECT_SOURCE_EXTRACT = 21`, `ADAPTED_SOURCE_DERIVED = 14`, `AUTHORED_PATTERN_MODELED_ON_SOURCE = 11`, `SYNTHETIC_AUTHORED = 36`, `NONE = 6`, `UNVERIFIED_ORIGIN = 1`.
- **Training policy**: Remains strictly **`NO-GO / FROZEN`**; model provider remains `DeterministicOnlyProvider`.
