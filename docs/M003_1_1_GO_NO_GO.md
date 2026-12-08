# TRACEGUARD — M003.1.1 Go / No-Go & Milestone Readiness Assessment

**Milestone:** M003.1.1 (Oracle Security & Benchmark Integrity Remediation)  
**Product Owner:** Mahit  
**Principal Architect & Independent Reviewer:** ChatGPT

---

## 1. Decision Summary

| Evaluation Question | Decision | Grounding |
|---|---|---|
| **Does M003.1.1 resolve findings `H-01` through `H-05` cleanly for PR review?** | **PASS / READY FOR PR REVIEW** | **`[Verified fact]`** All 5 remediations are implemented in code/manifests, covered by unit and integration tests, cleanly linted/type-checked, and documented transparently without distorting historical M002 baselines. |
| **Is TRACEGUARD ready to launch M003 Adaption AutoScientist SFT model training?** | **STILL NO-GO** | **`[Verified fact]`** Training and credit consumption remain explicitly blocked under M003 Readiness Gates G-1, G-2, and G-3 as well as M003.1.1 provenance/scale findings. |

---

## 2. Why M003 Training Remains `NO-GO` After M003.1.1 (`[Verified fact]`)

1. **Corpus Scale Deficit (`~20x` to `40x` below target floors):**
   - `TraceBench` v1.1 contains **`44`** total records (**`32` dev** = `24` `dev_train` + `8` `dev_val`; **`12` `test_quarantined`**), yielding **`29` evaluated dev** and **`11` evaluated test** records (`tb-oss-twilio_*` excluded because spec-only remote pairs have no consumer code).
   - AutoScientist SFT requires `>= 1,000` `dev_train` rows (`R-13`) and statistically conclusive evaluation requires `N >= 30` independent test cases. In `test_quarantined` (`N = 11`), every case-level metric carries `inconclusive: true` (`[0.6756, 1.0000]` consumer impact, `[0.7412, 1.0000]` abstention).
2. **Consumer Authenticity & Execution-Oracle Coverage Gap (`H-03`, `H-05`):**
   - Real-source-derived paired fixtures (`12` total: `11` `AUTHORED_PATTERN_MODELED_ON_SOURCE` + `1` `UNVERIFIED_ORIGIN`) do not yet include verbatim mined multi-file downstream application repositories.
   - All `15` execution-oracle transcripts cover synthetic mock routes (`synthetic_controlled_mock`); **`0`** real-source-derived cases are execution-verified.
3. **Zero Deterministic Failure Margin on Curated v1.1 Fixtures:**
   - Deterministic `oasdiff` + Tree-sitter + citation checks achieve `1.0000` on `consumer_impact_precision` (`31/31`), `consumer_impact_recall` (`31/31`), `abstention_accuracy` (`40/40` / `38/38` paired), and `test` `breaking_f1` (`18/18 = 1.0000`), leaving zero empirical error headroom on the small synthetic/pattern corpus to justify fine-tuning a 4B VLM until harder real OSS consumer failures are added.
4. **Security & Governance Prerequisites Pending M003.2 / PO:**
   - **`[Known limitation]`** [packages/execution_oracle/runner.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/packages/execution_oracle/runner.py) is safe strictly for repository-reviewed fixtures under `APPROVED_ORACLE_FIXTURES_ROOT` and is NOT a container/kernel sandbox for third-party code (`H-02`).
   - **`[Unresolved risk]`** Adaption credentials (`ADAPTION_API_KEY`), live ACL for `Qwen/Qwen3.5-4B`, and Step 5 SFT credit quote (`R-15`) remain unverified without PO login.

---

## 3. Recommended M003.2 Entry Criteria (`[Engineering recommendation]`)

Before authorizing any Adaption credit spend or model experiment:
1. Build an automated downstream OSS consumer repository miner producing verbatim `DIRECT_SOURCE_EXTRACT` consumer + OpenAPI version pairs across Python/TypeScript/JavaScript (`>= 1,000` dev + `>= 100` unseen-family `test_quarantined`).
2. Add containerized/microVM execution-oracle verification (`--network=none`, `--read-only`, `--cap-drop=ALL`, cgroup caps) before running any untrusted real-world consumer test suites.
3. Obtain Product Owner verification of Gate G-1 (`ADAPTION_API_KEY`, ACL, Step 5 quote, challenge deadline).
