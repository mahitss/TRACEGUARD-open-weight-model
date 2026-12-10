# M003.5 Evidence Classification Hierarchy (`TraceBench v1.5`)

TRACEGUARD strictly separates static contract observations from empirical runtime breakage and verified consumer code migrations. No weak static signal may be promoted to `CONFIRMED_BREAKING` or `CONFIRMED_MIGRATION` without independent verifiable evidence.

## 1. Empirical Evidence Hierarchy (`EmpiricalEvidenceLevel`)

Defined in `packages/domain/models.py`:

| Level | Enum Value | Required Proof | Permitted Ground-Truth Labels |
|---|---|---|---|
| Level A | `LEVEL_A_STATIC` | Consumer file or call site exists without verified link to a pinned OpenAPI contract diff. | `UNCERTAIN`, `UNVERIFIED`, `CONFIRMED_NON_BREAKING` |
| Level B | `LEVEL_B_CORRELATED` | Consumer static call matches an evolved OpenAPI operation `(HTTP method, normalized path)`, without external runtime failure or replacement migration proof. | `POSSIBLE_BREAKING`, `UNCERTAIN`, `CONFIRMED_NON_BREAKING` |
| Level C | `LEVEL_C_OBSERVED_BREAKAGE` | Pinned old & new contracts + pinned consumer file + external CI/test/issue artifact with SHA-256 + temporal order (`failure >= release`) + causal operation link + exclusion of unrelated causes. | `CONFIRMED_BREAKING` (never synthetic or provider self-test) |
| Level D | `LEVEL_D_VERIFIED_MIGRATION` | Pinned parent & migration commit ancestry + cryptographic Git blob SHA-1 & SHA-256 + old operation verified before + replacement verified after + old operation absent after + pinned OpenAPI support. | `CONFIRMED_MIGRATION` |
| Ambiguous | `UNCERTAIN` | Evidence is incomplete, dynamic (`getattr`), non-breaking, or temporally lagged (`failure < release`). | `UNCERTAIN` |
| Missing | `UNVERIFIED` | Required provenance, license, or commit ancestry check failed. | `UNVERIFIED` |

## 2. Classification Distribution in `TraceBench v1.5`

From `data/manifests/dataset_quality_v1_5.json` (`total_records = 89`):

- **Confirmed Level-D real-source observed migrations:** `6` (`dev_train`, Stripe billing & invoice operations).
- **Verified Level-C real-source observed breakages:** `0` (`4` audited real OSS issues/CI failures conservatively downgraded/rejected; see [M003_5_LEVEL_C_BREAKAGE_VERIFICATION.md](M003_5_LEVEL_C_BREAKAGE_VERIFICATION.md)).
- **Real-source static-only paired records (`real_source_static`):** `47` static (`+4` spec-only = `51` real-source-derived total).
- **Synthetic authored / controlled oracle records:** `38` total (`23` static authored, `15` synthetic controlled oracle — strictly isolated from empirical Level-C/D claims).

## 3. Non-Promotion Policy

- Synthetic fixtures (`is_synthetic=True`) can **never** receive `LEVEL_C_OBSERVED_BREAKAGE` or `LEVEL_D_VERIFIED_MIGRATION`. `audit_no_leakage_v1_5` in `packages/dataset/leakage.py` enforces `synthetic_level_c_or_d_isolation` as a hard failure condition.
- Spec-publication lag (`failure_artifact_timestamp < api_release_timestamp`) forbids Level-C promotion and downgrades real incidents (`zach-snell/slack-export#37`, `regisb/slack-cli#40`) to `LEVEL_B_CORRELATED` / `UNCERTAIN` cleanly.
