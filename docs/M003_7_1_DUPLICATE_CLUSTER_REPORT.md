# TRACEGUARD — M003.7.1 Duplicate & Correlated Observation Analysis (R3)

**Artifact:** [cluster_aware_eval_v1_6_1.json](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/data/manifests/cluster_aware_eval_v1_6_1.json) (`sha256`: `057ebfb940fbc9cbc9f03c0d46c7ffdb79e6679ed8cd424594e67751012a552f`)  
**Implementation:** [`audit_cluster_contamination()`](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/packages/dataset/remediation_v1_6_1.py)

---

## 1. Record Preservation & Statistical Non-Independence

R3 preserves all `98` TraceBench v1.6 records (`0` deletions) while exposing clustering across three distinct dependence dimensions:

1. **Consumer Source File SHA-256 (`consumer_source_sha256`)**
2. **Normalized Consumer Repository (`consumer_repo_id`)**
3. **OpenAPI Specification Pair (`old_spec_sha256 | new_spec_sha256`)**

Treating correlated observations from the same consumer file or OpenAPI specification diff as independent binomial trials narrows naive Wilson 95% confidence intervals and overstates effective sample size.

---

## 2. `imtaqin/CFMobile` Duplicate Evidence Forensics

Both held-out records in `test_quarantined` share the exact same downstream repository and byte-identical consumer source file:

- Records: `m036_mig_cloudflare_cfmobile_ts` (`before/src/cloudflare.ts`) and `m036_iss_cfmobile_firewall_ts` (`consumer/src/cloudflare.ts`).
- Identical raw file SHA-256: `1b3a08143de69b4f2d7468c8c1dd7bc848086c5a503e45e96959d99a0f95cd2e`.
- Identical workspace content hash: `9d02493afbae5904511069792836bee3f95232fd77b2a9584ee52c9bd25cf1f8`.
- Citations contributed: `27 + 27 = 54` verified citations out of `224` total citations in `test_quarantined` (**`24.11%`** of held-out micro-averaged citation precision volume) and `54 / 548` (**`9.85%`** across `all`).

---

## 3. Record-Level vs. Cluster-Aware Results & Cross-Split Check

### Cross-Split Contamination Audit

- `consumer_source_sha256` cross-split clusters: **`0`** (`all` and `test_quarantined`)
- `consumer_repo_id` cross-split clusters: **`0`**
- `spec_pair` cross-split clusters: **`0`**

All multi-record clusters sit strictly inside a single split (tested adversarially in [test_m003_7_1_audit_remediation.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/tests/unit/test_m003_7_1_audit_remediation.py) to confirm cross-split source duplicates and cross-split shared spec pairs fail loudly when injected).

### `all` (`98` total / `94` evaluated records)

| Clustering Dimension | Records | Unique Clusters | Kish $N_{\text{eff}}$ | Multi-Record Clusters | Cluster Structural Acc (Conservative 95% CI) | Cluster Brk-Only Impact Recall (Conservative 95% CI) | Cluster Evidence Precision |
|---|---|---|---|---|---|---|---|
| `consumer_source_sha256` | 98 | 97 | `96.04` | 1 (`CFMobile`) | `89.0/93 = 0.9570` (`0.8946–0.9831`) | `46.0/56 = 0.8214` (`0.7016–0.9000`) | `1.0000` |
| `consumer_repo_id` | 98 | 97 | `96.04` | 1 (`imtaqin/cfmobile`) | `89.0/93 = 0.9570` (`0.8946–0.9831`) | `46.0/56 = 0.8214` (`0.7016–0.9000`) | `1.0000` |
| `spec_pair` | 98 | 71 | `47.08` | 12 | `63.67/67 = 0.9502` (`0.8764–0.9847`) | `37.17/45 = 0.8259` (`0.6867–0.9071`) | `1.0000` |

### `test_quarantined` (`32` records)

| Clustering Dimension | Records | Unique Clusters | Kish $N_{\text{eff}}$ | Multi-Record Clusters | Cluster Structural Acc (Conservative 95% CI) | Cluster Brk-Only Impact Recall (Conservative 95% CI) | Cluster Evidence Precision |
|---|---|---|---|---|---|---|---|
| `consumer_source_sha256` | 32 | 31 | `30.12` | 1 (`CFMobile`) | `30.0/31 = 0.9677` (`0.8381–0.9943`) | `15.0/18 = 0.8333` (`0.6078–0.9416`, `N<30`) | `1.0000` |
| `consumer_repo_id` | 32 | 31 | `30.12` | 1 (`imtaqin/cfmobile`) | `30.0/31 = 0.9677` (`0.8381–0.9943`) | `15.0/18 = 0.8333` (`0.6078–0.9416`, `N<30`) | `1.0000` |
| `spec_pair` | 32 | 20 | `14.63` | 6 | `19.67/20 = 0.9833` (`0.8389–1.0000`, approx) | `12.67/14 = 0.8846` (`0.6669–0.9863`, `N<30`) | `1.0000` |

Notice how `test_quarantined` drops from `32` records to **`20` independent OpenAPI spec pairs (`Kish N_eff = 14.63`)** because 6 spec-pair clusters hold 2–4 consumers each (`GitHub` 4 & 2, `Slack` 3 & 3, `Cloudflare` 3, `Discord` 3).

### Micro vs. Macro Evidence Metrics

- **All (`94` with citations / `88` with required pointers):** Micro evidence precision `548/548 = 1.0000` vs. Macro mean precision `1.0000`; Micro evidence recall `162/169 = 0.9586` vs. Macro mean recall `0.9602`.
- **Test Quarantined (`32` with citations / `26` with required pointers):** Micro evidence precision `224/224 = 1.0000` (with `54/224 = 24.11%` from the single `CFMobile` source cluster) vs. Macro mean precision `1.0000`; Micro evidence recall `46/49 = 0.9388` vs. Macro mean recall `0.9423`.
