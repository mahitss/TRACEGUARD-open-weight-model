# TRACEGUARD

**Open-weight API evolution intelligence: deterministic OpenAPI diffing, static consumer AST analysis, and evidence-grounded migration analysis.**

**Project Owner:** Mahit | **Milestone:** M002 (Deterministic Core, Corpus Pipeline & TraceBench v1)  
**Repository:** https://github.com/mahitss/TRACEGUARD-open-weight-model

---

## Overview

TRACEGUARD is a modular monolith built to detect API contract changes across OpenAPI 2.0, 3.0, and 3.1 specifications, map affected endpoints and payloads statically onto consumer codebases (Python, TypeScript, JavaScript) via Tree-sitter without executing untrusted code, validate every citation deterministically against extracted source lines, and evaluate reproducible datasets (`TraceBench-Dev` and quarantined `TraceBench-Test`).

**M002 Scope Guarantees:**
- Zero GPU required (`DeterministicOnlyProvider` default on Windows 11 CPU / 16 GB RAM).
- Zero automatic execution of uploaded consumer code or generated patches.
- Zero model training, Adaption credit spend, frontend implementation, or paid cloud services in M002.

---

## Repository Structure

```text
TRACEGUARD/
├── apps/
│   └── api/                   # FastAPI modular monolith & SQLite persistence
├── packages/
│   ├── domain/                # Config (env vars), structured JSON logging, errors, Pydantic v2 models
│   ├── security/              # YAML/JSON bounds, archive traversal guards, secret redaction, safe subprocess
│   ├── contracts/             # OpenAPI 2.0 / 3.0 / 3.1 parser, Swagger 2->3 up-converter, canonical hashing
│   ├── diff_engine/           # SHA-256 pinned oasdiff v1.42.0 CLI wrapper & ChangeCategory mapper
│   ├── consumer_analyzer/     # Tree-sitter static AST scanner (Python, TypeScript, JavaScript)
│   ├── evidence/              # 11-field Finding builder & deterministic citation validator
│   ├── dataset/               # Source license registry, TraceBench builder, split isolation & leakage auditor
│   └── inference/             # Pluggable InferenceProvider (deterministic_only / mock / optional endpoints)
├── scripts/
│   ├── install_oasdiff.py     # Installs and verifies SHA-256 pinned oasdiff v1.42.0 binary
│   ├── build_tracebench.py    # Builds TraceBench-Dev, quarantined TraceBench-Test & manifests
│   └── run_baseline_eval.py   # Runs reproducible baseline evaluation harness
├── tests/
│   ├── unit/                  # Parser, security, diff mapper, AST analyzer, citation, leakage tests
│   ├── integration/           # FastAPI endpoints, E2E flows, baseline eval tests
│   └── fixtures/              # Malformed specs, version-pair regressions, Python/TS/JS consumer repos
├── docs/                      # M002 implementation & benchmark documentation
└── data/
    ├── manifests/             # Source license audit, TraceBench manifest, leakage audit, eval report
    └── tracebench/            # TraceBench-Dev & quarantined TraceBench-Test JSONL splits
```

---

## Quickstart (Local CPU / Zero-Cost Setup)

1. **Install dependencies with `uv`:**
   ```powershell
   uv sync --dev
   ```
2. **Install & verify the pinned `oasdiff v1.42.0` binary:**
   ```powershell
   uv run python scripts/install_oasdiff.py
   ```
3. **Configure environment (optional — safe defaults work out of the box):**
   ```powershell
   Copy-Item .env.example .env
   ```
4. **Run the FastAPI service locally:**
   ```powershell
   uv run uvicorn apps.api.main:app --reload
   ```
5. **Run tests, lint, and typecheck:**
   ```powershell
   uv run pytest
   uv run ruff check .
   uv run mypy apps packages scripts
   ```
6. **Build `TraceBench` and run deterministic baseline evaluation:**
   ```powershell
   uv run python scripts/build_tracebench.py
   uv run python scripts/run_baseline_eval.py
   ```

---

## Documentation Index

- **M001/M001.1 Architecture & Discovery:** [PROJECT_CHARTER.md](PROJECT_CHARTER.md), [ARCHITECTURE_DECISIONS.md](ARCHITECTURE_DECISIONS.md), [INITIAL_SYSTEM_ARCHITECTURE.md](INITIAL_SYSTEM_ARCHITECTURE.md), [THREAT_MODEL.md](THREAT_MODEL.md), [MILESTONE_PLAN.md](MILESTONE_PLAN.md), [M001_1_VERIFICATION_REPORT.md](M001_1_VERIFICATION_REPORT.md)
- **M002 Engineering Docs:**
  - [docs/IMPLEMENTATION_STATUS.md](docs/IMPLEMENTATION_STATUS.md)
  - [docs/DETERMINISTIC_ENGINE.md](docs/DETERMINISTIC_ENGINE.md)
  - [docs/CONSUMER_ANALYSIS.md](docs/CONSUMER_ANALYSIS.md)
  - [docs/EVIDENCE_SCHEMA.md](docs/EVIDENCE_SCHEMA.md)
  - [docs/TRACEBENCH_DATA_PIPELINE.md](docs/TRACEBENCH_DATA_PIPELINE.md)
  - [docs/SECURITY_IMPLEMENTATION.md](docs/SECURITY_IMPLEMENTATION.md)
  - [docs/BASELINE_EVALUATION.md](docs/BASELINE_EVALUATION.md)
