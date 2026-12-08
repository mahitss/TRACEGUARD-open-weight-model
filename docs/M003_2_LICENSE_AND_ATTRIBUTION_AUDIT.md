# TRACEGUARD — M003.2 License & Attribution Audit

**Document ID:** TG-M003.2-06  
**Milestone:** M003.2 — Real OSS Consumer Dataset & Ground-Truth Expansion

---

## 1. Fail-Closed Permissive License Policy (`[Verified fact]`)

Enforced centrally in [registry.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/packages/dataset/registry.py) (`verify_consumer_repo_license_and_origin`) and [models.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/packages/domain/models.py) (`PERMISSIVE_LICENSE_SPDX`):

- **Allowlisted SPDX Identifiers Only:** `MIT`, `Apache-2.0`, `BSD-2-Clause`, `BSD-3-Clause`, `ISC`, `0BSD`, `Unlicense`.
- **Blocked or Ambiguous Identifiers (`BLOCKED_OR_AMBIGUOUS_SPDX`):** `NOASSERTION`, `NONE`, `MISSING`, `UNKNOWN`, `PROPRIETARY`, `UNLICENSED`, `GPL-2.0`, `GPL-3.0`, `AGPL-3.0`, `LGPL-2.1`, `LGPL-3.0`, `MPL-2.0`, `EPL-2.0`, `CDDL-1.0`, `CC-BY-NC-4.0`.
- **Dual-Verification Requirement:** Both the upstream OpenAPI specification repo AND the downstream consumer repo must pass SPDX verification AND provide an explicit `attribution_notice` and `license_evidence_url`.
- **Fork Exclusion:** Every repository with GitHub API `"fork": true` is rejected prior to download/persistence (`consumer_repo_is_fork == False` on all `22` accepted records).

---

## 2. Candidate Discovery License Funnel (`N = 165`) (`[Verified fact]`)

Observed across all `165` candidate outcomes in [real_consumer_candidates_v1_2.jsonl](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/data/manifests/real_consumer_candidates_v1_2.jsonl):

| GitHub SPDX Status Observed | Discovered Candidates (`N = 165`) | Disposition | Notes |
|---|---:|---|---|
| `MIT` | `63` | `19` Accepted / `44` Filtered on other gates (AST/secrets/vendored/dedup) | Full attribution + `NOTICE.txt` written |
| `Apache-2.0` | `24` | `3` Accepted / `21` Filtered on other gates | Full attribution + `NOTICE.txt` written |
| `Unlicense` / `ISC` | `4` (`3` / `1`) | `0` Accepted (failed non-AST/vendored filters) | Allowlisted if clean AST match present |
| `MISSING` / `NONE` | `39` (`28` / `11`) | **`0` Accepted** (`REJECTED_LICENSE` or prior path filter) | Never redistributed |
| `NOASSERTION` | `18` | **`0` Accepted** (`REJECTED_LICENSE`) | Blocked as ambiguous custom/dual license |
| `AGPL-3.0` / `GPL-3.0` / `MPL-2.0` | `17` (`8` / `7` / `2`) | **`0` Accepted** (`REJECTED_LICENSE`) | Strict copyleft/weak-copyleft blocklist |

*Note on rejection stage order: `11` repos with `NONE` or missing metadata were first rejected at stage 1 (`REJECTED_VENDORED_OR_GENERATED`); all `63` repos reaching stage 2 with non-allowlisted or ambiguous SPDX (`MISSING`, `NOASSERTION`, `AGPL-3.0`, `GPL-3.0`, `MPL-2.0`) failed closed with `REJECTED_LICENSE`.*

---

## 3. Final Corpus SPDX Distribution (`TraceBench v1.2`, `N = 66`) (`[Verified fact]`)

From [dataset_quality_v1_2.json](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/data/manifests/dataset_quality_v1_2.json) and [source_licenses_v1_2.json](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/data/manifests/source_licenses_v1_2.json):

- `MIT`: **`63` records** (`19` newly mined real consumers + `12` M003.1 real-derived + `4` remote Twilio specs + `28` TRACEGUARD Apache/MIT-authored synthetic/oracle fixtures)
- `Apache-2.0`: **`3` records** (`jackeddisciple/jaroku.app`, `heygen-com/hyperframes`, `Axorax/tkforge`)
- Copyleft / Proprietary / Missing / `NOASSERTION`: **`0` records**

---

## 4. Attribution Verification (`[Verified fact]`)

- Every directory under `data/tracebench/real_oss_consumers_v1_2/<record_id>/` includes a machine-generated `NOTICE.txt` specifying upstream consumer repo, SPDX ID, upstream spec repo, SPDX ID, exact 40-hex commit SHA, extracted line range (`start-end`), and full upstream file SHA-256.
- Live GitHub API verification succeeded cleanly during final `v1.2` build (`license_verification_mode = "live_github_api_verified"`).
