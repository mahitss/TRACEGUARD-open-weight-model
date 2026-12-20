# TRACEGUARD — M003.7.2.2 WP-2B: Tenant Isolation, Storage Security & Cross-Tenant Access Prevention

**Mission ID:** `M003.7.2.2-WP2B-TENANT-ISOLATION`
**Branch:** `feat/m003-7-2-2-api-security-runtime-hardening`
**Starting HEAD (WP-2A):** `850aa9a4a5db9182709ab283d020c4570c0c8a07`
**Parent Phase 1 Commit:** `4279e0a78dbf7f81c3b2794052175298ae6b50dd`
**Base (`origin/main`):** `e1531d40b2739d6a0ff3125bf2a8246455bc3006`
**Scope:** WP-2B **only** (tenant-isolated persistence, legacy migration, collision prevention, SQLite hardening, and API principal-to-storage integration). WP-2C, WP-2D, WP-2E, Phase 3, and Phase 4 are **not** implemented here.

> **Governance Constraints (Unchanged):**
> `M003.8 = BLOCKED` | Training = `NO-GO / FROZEN` | Provider = `DeterministicOnlyProvider` | External spend = `₹0` | Independent third-party peer review = `NOT ESTABLISHED`

---

## 1. Executive Summary

WP-2B enforces server-verified tenant isolation across the SQLite schema, SQLAlchemy repository interface, and FastAPI analysis/retrieval routes:

- Every `AnalysisRunRecord` now requires a non-null, non-empty, indexed `tenant_id` column enforced by SQLite (`NOT NULL`, `CHECK (length(trim(tenant_id)) > 0)`, index `ix_analysis_runs_tenant_id`).
- `RunRepository.save_report()` and `RunRepository.get_report()` require explicit keyword-only `tenant_id` sourced from the verified `AuthPrincipal` (never defaulted, never derived from report payloads, query params, form data, or `X-Tenant-ID`).
- Pre-WP-2B rows without `tenant_id` migrate atomically (`BEGIN IMMEDIATE`) to the quarantine sentinel `'legacy-unassigned'`, inaccessible to ordinary tenant calls and API routes.
- Global `PRIMARY KEY (run_id)` prevents cross-tenant `run_id` collisions; writes default to strict insert-only and return opaque `RunConflictError` (HTTP `409`) without revealing owner identity or modifying existing rows.
- Every SQLite connection enforces `PRAGMA foreign_keys = ON` and bounded `PRAGMA busy_timeout`; file-backed databases verify `PRAGMA journal_mode = WAL` (failing closed if WAL cannot be enabled).

Documentation alone does not prove these properties; evidence rests on the implementation, test results, and static analysis recorded below.

---

## 2. Initial Repository Baseline

- Branch `feat/m003-7-2-2-api-security-runtime-hardening` at `850aa9a4a5db9182709ab283d020c4570c0c8a07` (2 commits ahead of `origin/main` `e1531d40b2739d6a0ff3125bf2a8246455bc3006`).
- Protected untracked documents verified unchanged:
  - `docs/M003_7_2_2_PHASE1_CLOSURE_AND_PHASE2_BLUEPRINT.md` — SHA-256 `CC075C092EE8FEF6B9052F1480AEC5013BBB0399C0444C93AAFCA06E988A2280`
  - `docs/M003_7_1_1_2_2_RELEASE_READINESS_REPORT.md` — SHA-256 `901835F24F8ACD13F8B57421B23C37F381DD2841B3CE5EB345316B5B2713257F`
- Pre-existing in-progress WP-2B working-tree edits (in `apps/api/main.py`, `apps/api/storage.py`, `tests/unit/test_m003_3_operation_level_evaluation.py`, `tests/unit/test_m003_4_semantic_compatibility.py`, `tests/unit/test_m003_5_real_world_evidence.py`, and `tests/unit/test_m003_7_2_2_tenant_isolation.py`) were explicitly authorized by the repository owner to be audited, hardened, tested, documented, and committed in place.

---

## 3. Storage Architecture Before WP-2B

- `apps/api/storage.py` defined `AnalysisRunRecord` with `run_id` (`PRIMARY KEY`), `created_at`, `old_spec_sha256`, `new_spec_sha256`, `consumer_repo_id`, and `report_json` — **no `tenant_id` column**.
- `save_report()` used `session.merge()`, allowing silent overwrites on `run_id` collision.
- `get_report(run_id)` fetched globally without tenant filtering.
- SQLite connections did not enforce `PRAGMA foreign_keys = ON`, `PRAGMA busy_timeout`, or `WAL`, and `RunRepository` lacked a `dispose()` method.
- `apps/api/main.py` authenticated callers in WP-2A (`require_auth_principal`) but discarded `_principal` on `POST /v1/analyze` and `GET /v1/runs/{run_id}`, and echoed raw `run_id` in `404` responses.

### Call-Site Inventory

| Area | Call Sites |
|---|---|
| `RunRepository(...)` | `apps/api/main.py:90`, `test_m003_3_operation_level_evaluation.py:885`, `test_m003_4_semantic_compatibility.py:972`, `test_m003_5_real_world_evidence.py:1138` |
| `save_report(...)` | `apps/api/main.py:298`, `test_m003_3:886`, `test_m003_4:1006`, `test_m003_5:1151` |
| `get_report(...)` | `apps/api/main.py:315`, `test_m003_3:887`, `test_m003_4:1008`, `test_m003_5:1156` |
| `create_app(...)` | `apps/api/main.py:336`, `tests/integration/test_api_and_eval.py:49`, `test_m003_3:818`, `test_m003_4:1029`, `test_m003_7_2_2_api_auth.py` |

---

## 4. Tenant Identity and Trust Boundaries

- Tenant identity originates exclusively from server-verified `AuthPrincipal.tenant_id` (populated from `ApiKeyRecord.tenant_id` or the fixed synthetic `"dev-local"` under dual opt-in dev bypass).
- Client headers (`X-Tenant-ID`), query parameters, form fields (`consumer_repo_id`, `tenant_id`), and report payloads are **never** used for ownership or authorization.
- `validate_tenant_id()` enforces ASCII-only `^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`, rejects API-key-prefixed strings (`tg_(live|dev|test)_*`), and rejects the reserved `'legacy-unassigned'` sentinel unless `allow_legacy_sentinel=True` (internal use only).
- `validate_run_id()` enforces ASCII-only `^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$`, preserving legacy IDs such as `legacy-run-1`, `run-legacy001`, and `run-v15-compat`.
- `key_id` is never conflated with `tenant_id`.

---

## 5. Schema Changes

Table `analysis_runs`:

| Column | Type | Constraint |
|---|---|---|
| `run_id` | `VARCHAR(64)` | `NOT NULL`, `PRIMARY KEY` |
| `tenant_id` | `VARCHAR(128)` | `NOT NULL`, `CHECK (length(trim(tenant_id)) > 0)`, indexed (`ix_analysis_runs_tenant_id`) |
| `created_at` | `DATETIME` | `NOT NULL` |
| `old_spec_sha256` | `VARCHAR(64)` | `NOT NULL` |
| `new_spec_sha256` | `VARCHAR(64)` | `NOT NULL` |
| `consumer_repo_id` | `VARCHAR(255)` | `NOT NULL` |
| `report_json` | `TEXT` | `NOT NULL` |

Tracking table `schema_migrations`:
- `version INTEGER PRIMARY KEY`, `name VARCHAR(128) NOT NULL`, `applied_at TEXT NOT NULL`.
- Records `(1, 'm003_7_2_2_wp2b_tenant_isolation', <utc-iso>)` via `INSERT OR IGNORE`.

---

## 6. Migration Strategy

No heavy external migration framework (e.g., Alembic) was added; `RunRepository._apply_migrations()` performs the minimal deterministic SQLite migration inside an explicit `BEGIN IMMEDIATE` / `COMMIT` / `ROLLBACK` transaction with `isolation_level = None`:

1. Creates `schema_migrations` if absent.
2. If `analysis_runs` is absent, creates the full schema with `NOT NULL`, `CHECK`, `PRIMARY KEY`, and `ix_analysis_runs_tenant_id`.
3. If `analysis_runs` exists:
   - Verifies required legacy columns are present and `run_id` is `PRIMARY KEY` (`pk == 1`); otherwise fails closed with `StorageMigrationError`.
   - If `tenant_id` is absent, verifies zero null/blank `run_id` values, builds `analysis_runs_new` with `tenant_id = 'legacy-unassigned'`, verifies exact row-count parity, drops old table, renames `analysis_runs_new` to `analysis_runs`, and creates `ix_analysis_runs_tenant_id`.
   - If `tenant_id` is already present, verifies `NOT NULL` (`notnull == 1`), verifies zero null/empty/whitespace `tenant_id` rows, ensures `ix_analysis_runs_tenant_id` exists, and records migration version `1`.
4. On any error, rolls back the transaction, disposes the engine, and raises `StorageMigrationError`.

---

## 7. Legacy-Unassigned Semantics

- Sentinel: `LEGACY_UNASSIGNED_TENANT_ID = "legacy-unassigned"` (quarantine scope, **not** a real tenant).
- Historical rows are never assigned to `dev-local`, the first authenticated tenant, or inferred from filenames/run IDs/metadata.
- `save_report()` and `get_report()` reject `tenant_id="legacy-unassigned"` with `StorageValidationError` (HTTP `400`).
- Even if a credential is misconfigured with `tenant_id="legacy-unassigned"`, API requests fail closed (`400`) without exposing quarantined rows.
- A narrow internal-only helper `RunRepository.get_legacy_unassigned_report(run_id)` reads quarantined rows for offline/internal inspection and accepts no tenant parameter; it is never wired to any HTTP route.

---

## 8. Collision and Uniqueness Policy

- Schema retains global `PRIMARY KEY (run_id)`.
- Default write mode (`allow_same_tenant_update=False`): strict SQLite `INSERT` (`sqlite_insert`). Any collision (same tenant, cross-tenant, or `legacy-unassigned`) rolls back and raises opaque `RunConflictError` (HTTP `409`, `{"error": {"code": "RUN_CONFLICT", "message": "run identifier conflict", "details": {}}}`).
- Explicit update mode (`allow_same_tenant_update=True`): atomic SQLite `INSERT ... ON CONFLICT(run_id) DO UPDATE SET ... WHERE tenant_id = :tenant_id`. The `tenant_id` column is intentionally excluded from `SET`, making ownership immutable. If `rowcount != 1`, the transaction rolls back and raises identical opaque `RunConflictError`.
- Reads filter by `WHERE run_id = :run_id AND tenant_id = :tenant_id` and return `None` -> HTTP `404` (`"Analysis run not found"`) for both missing and cross-tenant records.

---

## 9. Tenant-Scoped Repository Operations

- `save_report(report: AnalysisReport, *, tenant_id: str, allow_same_tenant_update: bool = False) -> None`
- `get_report(run_id: str, *, tenant_id: str) -> AnalysisReport | None`
- `get_legacy_unassigned_report(run_id: str) -> AnalysisReport | None` (internal/offline only)
- `connection_pragmas() -> dict[str, int | str]` (diagnostic inspection of live connection settings)
- `dispose() -> None` (idempotent engine disposal; subsequent operations fail closed with `StorageValidationError`)

No default tenant exists anywhere in production code.

---

## 10. API Principal-to-Storage Integration

- `create_app()` initializes `RunRepository(cfg.sqlite_db_path, busy_timeout_ms=cfg.sqlite_busy_timeout_ms)` and exposes it on `app.state.run_repository`.
- `POST /v1/analyze` passes `tenant_id=principal.tenant_id` into `repo.save_report(...)` and logs only non-secret correlation fields (`run_id`, `tenant_id`, `key_id`).
- `GET /v1/runs/{run_id}` validates `run_id` via `validate_run_id(run_id)`, queries `repo.get_report(clean_run_id, tenant_id=principal.tenant_id)`, and raises opaque `NotFoundError("Analysis run not found")` on `None` (identical `404` body for missing, cross-tenant, and quarantined legacy records).
- Public/protected route policy and WP-2A opaque `401` responses remain unchanged.

---

## 11. SQLite Configuration

Applied on every SQLAlchemy connection via `@event.listens_for(self._engine, "connect")`:

- `PRAGMA foreign_keys = ON` (verified effective via parent/child FK insert rejection test).
- `PRAGMA busy_timeout = <timeout_ms>` (bounded integer `100..60000`, default `5000` ms from `TraceGuardSettings.sqlite_busy_timeout_ms`).
- For file-backed databases (`str(db_path) != ":memory:"`): `PRAGMA journal_mode = WAL` with bounded retry on `locked`/`busy` up to `timeout_ms`; fails closed with `StorageMigrationError` if the returned journal mode is not `"wal"`.
- In-memory SQLite (`":memory:"`) uses `StaticPool` with `check_same_thread=False` and skips WAL while keeping `foreign_keys` and `busy_timeout`.
- No paid external database dependency introduced.

---

## 12. Connection and Disposal Lifecycle

- `RunRepository.dispose()` sets `_disposed = True` and calls `self._engine.dispose()` idempotently.
- Failed constructor migrations automatically mark `_disposed = True` and dispose the engine before re-raising.
- Calling `save_report`, `get_report`, `get_legacy_unassigned_report`, or `connection_pragmas` after `dispose()` raises `StorageValidationError("repository is disposed")`.
- Automatic FastAPI `lifespan` disposal and deferred app construction remain scoped to WP-2C.

---

## 13. Adversarial Test Matrix

Module: `tests/unit/test_m003_7_2_2_tenant_isolation.py` (30 tests, all passing):
- Identifier validation (`validate_tenant_id`, `validate_run_id`, reserved sentinel, key-prefixed tenant IDs, non-ASCII, oversized, whitespace).
- Tenant ownership, read isolation, insert-only conflict, explicit same-tenant update, immutable `tenant_id`.
- Empty DB initialization, non-PK schema rejection, legacy DB quarantine migration, idempotent reopen, rollback on invalid legacy rows, rejection of nullable `tenant_id` schema.
- Database constraints (`NOT NULL`, `CHECK` on empty/whitespace, `PRIMARY KEY` duplicate rejection, `ix_analysis_runs_tenant_id` index, live `foreign_keys` enforcement), `WAL`, `busy_timeout`, in-memory DB, idempotent `dispose()`, invalid `busy_timeout_ms` rejection.
- Deterministic `threading.Barrier` concurrency tests: cross-tenant `run_id` race, concurrent distinct-tenant writes, post-conflict clean write, same-tenant insert-only race, concurrent read/write consistency, concurrent legacy migration init.
- API-level adversarial tests: IDOR `GET /v1/runs/{id}` returning identical `404` body, spoofed `X-Tenant-ID`/query/form metadata ignored, quarantined legacy record inaccessible (`404`), malformed `run_id` rejected (`400`) without echoing raw value, API `POST /v1/analyze` `run_id` collision returning opaque `409` (`RUN_CONFLICT`) with owner unchanged, independent tenant run creation/retrieval, misconfigured `legacy-unassigned` credential failing closed (`400`).

---

## 14. Test and Static-Analysis Results

| Command | Exit Code | Result |
|---|---|---|
| `uv run pytest tests/unit/test_m003_7_2_2_api_auth.py tests/unit/test_m003_7_2_2_config_and_logging.py tests/unit/test_m003_7_2_2_tenant_isolation.py tests/unit/test_security.py tests/integration/test_api_and_eval.py -v` | `0` | `132 passed, 1 skipped, 1 warning in 104.21s` (skipped: Windows unprivileged symlink test in `test_m003_7_2_2_config_and_logging.py`) |
| `uv run pytest` | `1` | `7 failed, 398 passed, 1 skipped, 1 warning in 941.30s` — all 7 failures are expected pre-existing M003.7.2.2 vs historical freeze/private-key checks (detailed below); all 3 updated compatibility test modules passed |
| `uv run ruff check apps packages scripts tests` | `0` | `All checks passed!` |
| `uv run mypy apps packages scripts` | `0` | `Success: no issues found in 87 source files` |
| `git diff --check` / `git diff --cached --check` | `0` / `0` | Clean |
| Secret scan (WP-2B added diff lines + new test file) | `0` | `0` matches |
| `git diff --stat origin/main..HEAD -- data/` | `0` | Empty (zero changes under `data/`) |

### Full-Suite Expected Historical Failures (Not WP-2B Regressions)

1. `tests/unit/test_m003_5_1_1_offline_attestation.py::test_h07_h08_readiness_v1_5_2_and_zero_committed_private_keys` — flags the synthetic PEM test fixture string inside Phase 1's committed `tests/unit/test_m003_7_2_2_config_and_logging.py`.
2–7. Six historical `v1.6.1.1.2.4` freeze-manifest checks (`test_m003_7_1_1_1`, `test_m003_7_1_1_2_1`, `test_m003_7_1_1_2_4`, `test_m003_7_1_1_2`, `test_m003_7_1_1_statistical_integrity`, `test_m003_7_1_audit_remediation`) report **zero missing files** and **zero historical pin mismatches**, and flag only the expected M003.7.2.2 code changes (`unexpected: ['apps/api/auth.py']`, `mismatches: ['apps/api/main.py', 'apps/api/storage.py', 'packages/domain/config.py', 'packages/domain/logging.py']`). Historical manifests remain frozen until Phase 7 (`v1.6.2`).

---

## 15. Security Findings and Remediations

| Severity | Finding | Disposition |
|---|---|---|
| **Medium** | `PRAGMA journal_mode = WAL` return value was not verified; a filesystem refusing WAL would silently remain in rollback mode | **Fixed** (fails closed with `StorageMigrationError` if returned mode != `"wal"`) |
| **Medium** | Existing `analysis_runs` migration path did not verify `run_id` is `PRIMARY KEY` (`pk == 1`) | **Fixed** (raises `StorageMigrationError` if `run_id` is not PK) |
| **Low** | `self._is_memory` checked `isinstance(db_path, str) and db_path == ":memory:"` | **Fixed** (normalized to `str(db_path) == ":memory:"`) |
| **Low** | `apps/api/main.py` docstring still stated tenant isolation was deferred to WP-2B | **Fixed** (updated to reflect WP-2B enforcement) |
| **Low (deferred)** | Pre-existing `analysis_runs` tables created manually with `tenant_id NOT NULL` but lacking `ck_analysis_runs_tenant_nonempty` CHECK constraint are not rebuilt | **Deferred** — `validate_tenant_id()` blocks empty/whitespace writes at repository boundary; all WP-2B-created/migrated tables include the CHECK constraint |
| **Low (deferred)** | `ApiKeyRecord` / `AuthPrincipal` do not yet reject `tenant_id="legacy-unassigned"` at config/auth validation time | **Deferred to WP-2C** — storage layer already fails closed with HTTP `400`, preventing access to quarantined rows |
| **Low (deferred)** | Module-level `app = create_app()` executes DB init on import; no FastAPI `lifespan` disposal | **Deferred to WP-2C** |

No CRITICAL or HIGH findings remain open within WP-2B scope.

---

## 16. Remaining Risks and Limitations

- **Single-node SQLite:** WAL and `busy_timeout` support multi-threaded / local multi-connection contention, not distributed horizontal writers.
- **No startup fail-closed lifespan yet:** `create_app()` does not yet invoke `validate_for_api_startup()` (WP-2C).
- **No `/health` sanitization or request body/rate/concurrency limits yet:** deferred to WP-2C / WP-2D / Phase 3.
- **Subprocess runner buffering/process-tree cleanup:** deferred to Phase 4.
- **Historical freeze/attestation test failures:** expected until Phase 7 (`v1.6.2`) manifest update and Phase 1 PEM test-string follow-up.
- **Platform:** verified on Windows (`win32`, Python `3.14.4`); POSIX symlink/mode checks require Linux CI.
- **Peer review:** `NOT ESTABLISHED`.

---

## 17. Exact Changed-File Inventory

- `apps/api/storage.py` (modified)
- `apps/api/main.py` (modified)
- `tests/unit/test_m003_3_operation_level_evaluation.py` (modified)
- `tests/unit/test_m003_4_semantic_compatibility.py` (modified)
- `tests/unit/test_m003_5_real_world_evidence.py` (modified)
- `tests/unit/test_m003_7_2_2_tenant_isolation.py` (added)
- `docs/M003_7_2_2_WP2B_TENANT_ISOLATION.md` (added)

Untracked files deliberately left untouched and unstaged:
- `docs/M003_7_2_2_PHASE1_CLOSURE_AND_PHASE2_BLUEPRINT.md`
- `docs/M003_7_1_1_2_2_RELEASE_READINESS_REPORT.md`

---

## 18. Commit Details

Committed locally on `feat/m003-7-2-2-api-security-runtime-hardening` with message:

```text
feat(security): implement M003.7.2.2 WP-2B tenant isolation
```

Parent commit: `850aa9a4a5db9182709ab283d020c4570c0c8a07`. Not pushed, no PR opened, not merged, not deployed. Exact commit SHA is reported in the mission report and verified via `git rev-parse HEAD`.

---

## 19. Governance Verification

- `M003.8` = `BLOCKED`
- Training = `NO-GO / FROZEN`
- Provider = `DeterministicOnlyProvider`
- External spend = `₹0`
- Independent third-party peer review = `NOT ESTABLISHED`
- Historical datasets/manifests under `data/` = **unchanged**

---

## 20. Explicit Scope Exclusions

Not implemented in WP-2B:
- WP-2C (lifespan startup validation, lazy app init, `/health` sanitization, `dispose()` in lifespan, config-level `legacy-unassigned` rejection).
- WP-2D (outer request body-size middleware, `CitationValidationRequest` bounds, `consumer_repo_id` validation).
- WP-2E (`BL-01`–`BL-06` defense-in-depth items).
- Phase 3 (rate limiting and concurrency leases).
- Phase 4 (subprocess streaming bounds and process-tree termination).
- Phase 7 (`v1.6.2` manifest freeze).
