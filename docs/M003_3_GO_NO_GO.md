# TRACEGUARD — M003.3 Go / No-Go & Research Decision

**Engineering & Evaluation Integrity Status:** **PASS — READY FOR INDEPENDENT REVIEW**  
**Model Training / Adaption Credit Spend Status:** **`NO-GO / FROZEN`** (`₹0` spent; `DeterministicOnlyProvider` active)

---

## 1. Why M003.3 Resolved Operation-Level Integrity

1. Canonical **`OperationIdentity`** (`(HTTP_METHOD, normalized_path)`) is now enforced end-to-end across OpenAPI parsing, `oasdiff` change mapping, Tree-sitter AST extraction, consumer impact matching, API reporting (`operation_summary`), `TraceBench v1.3`, and `audit_no_leakage_v1_3` (12 dimensions).
2. All 20 H-09 edge cases, all 8 H-04 matrix rows, and H-10 backward-compatibility checks pass deterministically (`91/91` pytest suite green), cleanly eliminating path-only method-mismatch false positives (`1 -> 0` on `tinbase`) and server-prefix false negatives (`0.7692 -> 1.0000` test recall across Discord cases).
3. Historical `v1.0`, `v1.1`, `v1.2`, and `v1.2.1` benchmarks remain untouched and bit-for-bit reproducible.

---

## 2. Why Model Training Remains `NO-GO / FROZEN`

Despite `1.0000` test-split operation precision/recall and `0.9804` overall static consumer recall:
1. Deterministic AST + `oasdiff` already solves exact static endpoint matching with zero pretrained LLM (`0` method-mismatch false positives, `0.9444` breaking consumer impact recall), leaving primarily structural `oasdiff` semantic blind spots (`case_13` optional-to-breaking) and dynamic URL construction (`andrewyng`, SDK/dynamic calls).
2. **`TraceBench v1.3` still contains `0` verified real-source Level-C runtime breakages and `0` verified real-source Level-D migrations.** Fine-tuning an open-weight LLM without authentic supervised migration/breakage ground truth remains premature (`NO-GO / FROZEN`, `₹0` budget spent).
