# TRACEGUARD — M003.3 Security, Historical Immutability & Provenance Review

---

## 1. Historical Artifact Immutability Verification (`v1.0`, `v1.1`, `v1.2`, `v1.2.1`)

None of the historical baseline manifests or TraceBench JSONL splits were altered during M003.3. Verified via `git diff --exit-code` (exit `0`) and OS-neutral LF SHA-256 checksum assertions inside `tests/unit/test_m003_3_operation_level_evaluation.py`:

| Immutable Historical File | Canonical LF SHA-256 | Status |
| --- | --- | --- |
| `data/manifests/baseline_eval_report.json` (`v1.0`) | `f0f45c6e2c83a4de33621b2ad7519cba958345e3ee707e21189561c663ae92b1` | Unchanged |
| `data/manifests/baseline_eval_report_v1_1.json` (`v1.1`) | `4e825961b9e8805f588a240e5cf289c2e938dadc7d532f707b0ad581b7f59e30` | Unchanged |
| `data/manifests/baseline_eval_report_v1_2.json` (`v1.2`) | `ef0d7f9ab7ddc7ee363246ca9aeed09b7d16e5e184bcb1866a059c433bd531b7` | Unchanged |
| `data/manifests/baseline_eval_report_v1_2_1.json` (`v1.2.1`) | `28d875a45e7527bba89420799ddc2d8894b4596daf264446504681dbb5027b77` | Unchanged |
| `data/manifests/migration_evidence_audit_v1_2_1.json` | `dc5fce8ec87d5d473a0d62dd6e80a97958813ab37f176b4a345dd45cf1514da9` | Unchanged |
| `data/tracebench/tracebench_dev_v1_2_1.jsonl` | `c5ea815447ee400a8f514709c6a1285dd3b1bf95d38f10d41831d07b78289fa5` | Unchanged |
| `data/tracebench/tracebench_test_quarantined_v1_2_1.jsonl` | `4f6b66497f645e585476b4b69a473b0a4074dd007a61058daa5f45189ab2ef18` | Unchanged |

---

## 2. Security & Provenance Controls Preserved

1. **Zero Execution / Static AST Only:** All consumer analysis remains strictly static (`tree-sitter` over Python/TS/JS); `eval`/`exec`/`getattr`/`Function`, dynamic HTTP methods, unsupported HTTP verbs (`BREW`), and placeholder-only routes (`/{route}`) remain fail-closed (`ANALYSIS_UNSUPPORTED` / `POSSIBLE_REFERENCE`), never resolved speculatively.
2. **Bounded Uploads & Sandboxed Diffing Preserved:** Upload limits (`read_bounded_async_upload`), ZIP traversal guards (`safe_extract_zip`), and SHA-256 verified pinned `oasdiff v1.42.0` subprocess execution remain intact.
3. **Secret & PII Scan:** `scan_and_redact_secrets()` across `packages/`, `apps/`, `scripts/`, `data/manifests/*.json*`, and `data/tracebench/*.jsonl` returned **`SECRET_HITS: []` (`0` findings)**.
4. **Strict Level-D Integrity Unrelaxed:** Existing M003.2.1 / M003.2.1.1 migration verification gates remain untouched (`0` confirmed real-source migrations).
