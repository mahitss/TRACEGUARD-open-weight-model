# Contributing to TRACEGUARD

## Engineering Standards

1. **Modular Monolith Boundaries:** Keep business logic cleanly isolated inside `packages/*`; keep `apps/api` as a thin HTTP/persistence adapter. Do not introduce microservices.
2. **Strict Type Safety & Validation:** All Python modules require full type annotations (`mypy --strict` clean) and Pydantic v2 models (`StrictModel` with `extra="forbid"`).
3. **Security Non-Negotiables:**
   - Treat every OpenAPI spec and consumer repository as untrusted input.
   - Never execute uploaded consumer code (`eval`, `exec`, `import`, `pip install`, `npm install`, `git` hooks).
   - Never allow external `$ref` resolution without explicit security policy approval.
   - Never commit `.env`, API keys, raw unlicensed upstream corpora, or large binary weights.
4. **Evidence Grounding:** Every consumer citation must pass deterministic verification against real extracted files before inclusion in reports.

## Git Workflow

- Create feature branches from `main` (e.g., `feat/m002-deterministic-core`).
- Never force-push to `main` or rewrite shared branch history.
- Before opening a PR, run all local checks:
  ```powershell
  uv run ruff check .
  uv run mypy apps packages scripts
  uv run pytest
  ```
