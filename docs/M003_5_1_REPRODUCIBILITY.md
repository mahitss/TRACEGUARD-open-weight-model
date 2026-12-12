# TRACEGUARD M003.5.1 — Reproducibility & Historical Immutability Verification (`H-09`)

**Script:** `scripts/run_m003_5_1_audit.py`  
**Library Entrypoint:** `packages/dataset/audit_v1_5_1.py:run_all_m003_5_1_audits`  
**Offline Issue Archive:** `data/tracebench/real_oss_evidence_v1_5_1/level_c_authenticated_artifacts/`

---

## 1. Reproducible Execution Commands (Zero Network Required Once Archived)

```powershell
uv run ruff check .
uv run mypy apps packages scripts
uv run python scripts/run_m003_5_1_audit.py
uv run pytest tests/unit/test_m003_5_1_authenticity_and_governance.py tests/unit/test_m003_5_real_world_evidence.py -v
```

`scripts/run_m003_5_1_audit.py` reads strictly from:
- `data/tracebench/real_oss_evidence_v1_5/` (read-only)
- `data/tracebench/real_oss_evidence_v1_5_1/level_c_authenticated_artifacts/` (read-only offline replay with SHA-256 sidecar verification)
- `data/tracebench/tracebench_dev_v1_5.jsonl` & `data/tracebench/tracebench_test_quarantined_v1_5.jsonl` (read-only)
- `data/manifests/sdk_operation_mappings_v1_5.json` (read-only)

It writes ONLY new `v1_5_1` / `m003_5_1` manifests in `data/manifests/`.

---

## 2. Historical `v1.0`–`v1.5` SHA-256 Preservation (`H-09`)

Zero tracked files under `data/manifests/*_v1_*.json` or `data/tracebench/` were modified (`git diff --name-only data/` is empty). Verified working-tree SHA-256 digests preserved identically from `origin/main` (`277e631cd2b4e7f511b64479f3d61f41fd2be3f8`) include:

- `data/tracebench/tracebench_dev_v1_5.jsonl`: `5722cffdffb4917f75b85a398de3cc618e01d742f9e13040caf24b4a27c69eca`
- `data/tracebench/tracebench_test_quarantined_v1_5.jsonl`: `4026ced21af271962fecebdd857a5676a010c7fef70a14ae4d519df8125da09b`
- `data/manifests/tracebench_v1_5_manifest.json`: `9cc03977cc8a9a4d041b0012f869dc50bc67c0292195cd42840b4671c6d194d0`
- `data/manifests/dataset_quality_v1_5.json`: `cdace9f92863584d9eeef365328298c4faaf76e803e46c96d1e3bcc36cfc705d`
- `data/manifests/level_c_audit_report_v1_5.json`: `5ef1529db5e40d7867101d64e3ffc978aa3262b3c0099e51b758b19e730fbfaa`
- `data/manifests/level_d_v2_audit_report_v1_5.json`: `c9375e40cf36da7bbeb3b1df0df59d066420b0b4f8053ac8cd5fbcdbe7587a27`
- `data/manifests/sdk_operation_mappings_v1_5.json`: `d61f0e692d5de4f8c63750a5a2b9f81b318061aec064b6d57a7b5bd3597ba5de`
- `data/manifests/leakage_audit_v1_5.json`: `d5488a395c5ce06ce8ff0733704ea7ab983ff09d27e3f27fc0360e388b2d641c`
- `data/manifests/semantic_impact_eval_report_v1_5.json`: `945f2b716bf8cd4b8dbdbfedbf3a3aea8a1d0b4923c4eba619d2b0a704872779`
- All `v1.0`–`v1.4` JSONLs & manifests remain unchanged and listed in `data/manifests/m003_5_1_readiness_report.json`.
