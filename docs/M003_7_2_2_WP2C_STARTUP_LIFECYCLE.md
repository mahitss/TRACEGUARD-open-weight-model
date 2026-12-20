# TRACEGUARD — M003.7.2.2 WP-2C: API Startup Enforcement, Health Sanitization & Lifecycle Hardening

**Mission ID:** `M003.7.2.2-WP2C-STARTUP-LIFECYCLE`
**Branch:** `feat/m003-7-2-2-api-security-runtime-hardening`
**Starting HEAD (WP-2B):** `6562640e1a1488e021a3e63248e5bb8348496ee8`
**Parent WP-2A Commit:** `850aa9a4a5db9182709ab283d020c4570c0c8a07`
**Base (`origin/main`):** `e1531d40b2739d6a0ff3125bf2a8246455bc3006`
**Scope:** WP-2C **only** (application factory purity, managed FastAPI lifespan, startup configuration validation, reserved `legacy-unassigned` rejection at trusted boundaries, cached/sanitized `/health` probe, and resource ownership/disposal). WP-2D, WP-2E, Phase 3, and Phase 4 are **not** implemented here.

> **Governance Constraints (Unchanged):**
> `M003.8 = BLOCKED` | Training = `NO-GO / FROZEN` | Provider = `DeterministicOnlyProvider` | External spend = `₹0` | Independent third-party peer review = `NOT ESTABLISHED`

---

## 1. Executive Summary

WP-2C hardens the FastAPI application lifecycle and startup boundary:

- Importing `apps.api.main` now has **zero side effects** (no DB created, no logging mutated, no subprocess executed). Backward-compatible `apps.api.main:app` is resolved lazily via PEP 562 `__getattr__`.
- `create_app()` defers initialization to an explicit FastAPI `lifespan` handler that validates configuration via `TraceGuardSettings.validate_for_api_startup()`, rejects reserved `legacy-unassigned` tenant identities, initializes owned `RunRepository`, executes an initial sanitized `oasdiff` health probe, and disposes **only** owned resources on shutdown or startup rollback.
- Unstarted or shut-down application instances fail closed with HTTP `503 SERVICE_UNAVAILABLE` on `/health` and all `/v1/*` routes.
- Reserved `legacy-unassigned` is now rejected at `ApiKeyRecord`, `AuthPrincipal`, `InMemorySettingsCredentialStore`, `TraceGuardSettings.validate_for_api_startup()`, and injected credential stores.
- `GET /health` uses a thread-safe TTL-cached `OasdiffHealthProbe` (`30s` default) and never leaks filesystem paths, stderr, raw stdout, exception messages, environment variables, credentials, or tenant identities.

---

## 2. Exact Repository Baseline

- Branch `feat/m003-7-2-2-api-security-runtime-hardening` at `6562640e1a1488e021a3e63248e5bb8348496ee8` (3 commits ahead of `origin/main` `e1531d40b2739d6a0ff3125bf2a8246455bc3006`).
- Clean tracked working tree; only the two protected untracked documents present:
  - `docs/M003_7_1_1_2_2_RELEASE_READINESS_REPORT.md` — SHA-256 `901835F24F8ACD13F8B57421B23C37F381DD2841B3CE5EB345316B5B2713257F`
  - `docs/M003_7_2_2_PHASE1_CLOSURE_AND_PHASE2_BLUEPRINT.md` — SHA-256 `CC075C092EE8FEF6B9052F1480AEC5013BBB0399C0444C93AAFCA06E988A2280`

---

## 3. Architecture Discovered

- `apps/api/main.py` previously executed `app = create_app()` at import time, opened `RunRepository` inside `create_app()`, never called `validate_for_api_startup()`, had no `lifespan`, and executed `OasdiffRunner(cfg).resolve_and_verify_binary()` on every `GET /health` request while leaking `exc.message`.
- `README.md:68` documents `uv run uvicorn apps.api.main:app --reload`.
- Existing test call sites (`tests/integration/test_api_and_eval.py`, `test_m003_3`, `test_m003_4`, `test_m003_7_2_2_api_auth.py`, `test_m003_7_2_2_tenant_isolation.py`) used `TestClient(create_app(...))` without entering a context manager, so lifespan did not run.
- `packages/domain/config.py::ApiKeyRecord` and `apps/api/auth.py::AuthPrincipal` did not yet reject `tenant_id="legacy-unassigned"`.

---

## 4. Application Factory Design

```python
def create_app(
    settings: TraceGuardSettings | None = None,
    *,
    credential_store: CredentialStore | None = None,
    run_repository: RunRepository | None = None,
    oasdiff_probe: OasdiffHealthProbe | None = None,
    health_probe_ttl_seconds: float = DEFAULT_HEALTH_PROBE_TTL_SECONDS,
    oasdiff_probe_fn: Callable[[], tuple[Any, Any, str]] | None = None,
) -> FastAPI
```

- Pure construction: no database connection, logging configuration, or subprocess execution until `lifespan` starts.
- Each app instance stores isolated runtime state on `app.state` (`started`, `settings`, `credential_store`, `run_repository`, `oasdiff_probe`); no global repository singletons.
- Lazy module-level `app` via PEP 562 `__getattr__` preserves `uvicorn apps.api.main:app --reload` while keeping `import apps.api.main` side-effect-free.

---

## 5. Lifespan Startup Sequence

1. Resolve effective `settings` (explicit argument or `get_settings()`) and call `configure_logging(cfg.log_level)`.
2. Call `cfg.validate_for_api_startup()`.
3. Initialize or validate `credential_store` and assert no record carries `legacy-unassigned`.
4. Initialize `RunRepository` (owned if not injected).
5. Initialize `OasdiffHealthProbe` (owned if not injected) and run initial startup check (`force=True`).
6. Publish `settings`, `credential_store`, `run_repository`, `oasdiff_probe`, and `started = True` to `app.state`.

Route handlers read active resources from `request.app.state` after checking `started`; unstarted/stopped apps return HTTP `503 SERVICE_UNAVAILABLE`.

---

## 6. Lifespan Shutdown Sequence

1. Guarded by local `shut_down` flag to prevent double shutdown.
2. Mark `app.state.started = False`.
3. Dispose `owned_repo` only if owned by this app instance (cleanup exceptions are caught and safely logged with `error_type` only).
4. Clear `active_probe` cache only if owned.
5. Reset `app.state` references (`settings`, `credential_store`, `run_repository`, `oasdiff_probe`) to `None`.

---

## 7. Startup Configuration Enforcement

`TraceGuardSettings.validate_for_api_startup()` in `packages/domain/config.py` is the single policy source, called by `lifespan` startup (not duplicated in `main.py`). It was hardened to re-check production invariants defensively against post-construction mutation:
- Rejects `legacy-unassigned` tenant IDs across all environments.
- In `production`: rejects `dev_auth_bypass=True`, `auth_mode != "api_key"`, non-`live` keys, wildcard `"*"` CORS origins, and zero active/unrevoked/unexpired `live` keys.
- In non-production: re-checks dual opt-in invariant for `disabled_dev_only` / `dev_auth_bypass`.

---

## 8. Tenant Identity Validation

- Exported `LEGACY_UNASSIGNED_TENANT_ID = "legacy-unassigned"` from `packages/domain/config.py`.
- `ApiKeyRecord._validate_identifier()` checks `info.field_name == "tenant_id"` and rejects `legacy-unassigned` (raises `CredentialConfigurationError`, wrapped by Pydantic into `ValidationError`).
- `AuthPrincipal.__post_init__()` rejects `tenant_id == LEGACY_UNASSIGNED_TENANT_ID` with `ValueError`.
- `InMemorySettingsCredentialStore._validate_records()` rejects any record with `tenant_id == LEGACY_UNASSIGNED_TENANT_ID`.
- `lifespan` rejects any injected `CredentialStore` returning a `legacy-unassigned` record.

---

## 9. Legacy-Unassigned Rejection

- Quarantine records migrated by WP-2B remain readable only through the internal offline helper `RunRepository.get_legacy_unassigned_report(run_id)`.
- No API credential, `AuthPrincipal`, credential store, or startup configuration can assume `legacy-unassigned`.
- Storage-layer `validate_tenant_id()` continues to provide defense-in-depth rejection.

---

## 10. Health Endpoint Behavior

- Unstarted/stopped app: HTTP `503` with `{"status": "unavailable", "oasdiff_ready": false, "oasdiff_version": "", "oasdiff_status": "unavailable", "inference_mode": "unknown", "inference_available": false}`.
- Started app: HTTP `200` with stable minimal fields:
  - `status`: `"ok"` when `oasdiff_ready` else `"degraded"`
  - `oasdiff_ready`: `bool`
  - `oasdiff_version`: sanitized version token (e.g., `"1.42.0"`) or `""`
  - `oasdiff_status`: `"ok" | "missing" | "integrity_error" | "timeout" | "error"`
  - `inference_mode`: provider mode string
  - `inference_available`: `bool`
- Zero paths, stderr, raw stdout, exception messages, env vars, credentials, tenant IDs, or DB details exposed.

---

## 11. Binary Probe Strategy

- `OasdiffHealthProbe` wraps `OasdiffRunner(settings).resolve_and_verify_binary()` (or an injected `runner_fn` for tests) under a `threading.Lock` with a monotonic TTL cache (`DEFAULT_HEALTH_PROBE_TTL_SECONDS = 30.0`).
- Runs once during `lifespan` startup and reuses the cached result across `/health` calls until TTL expires.
- Sanitizes version output via regex (`\b\d+\.\d+(?:\.\d+)?(?:-[A-Za-z0-9._-]+)?\b`).
- Maps `TimeoutExpired` / timeout `SubprocessExecutionError` → `"timeout"`, missing `BinaryIntegrityError` → `"missing"`, other `BinaryIntegrityError` → `"integrity_error"`, all other failures → `"error"`.
- Phase 4 streaming subprocess bounds and process-tree cleanup remain out of scope.

---

## 12. Resource Ownership and Disposal

- Ownership is strictly determined by whether the caller injected `run_repository` / `oasdiff_probe`.
- App-created repositories are disposed on startup rollback and on shutdown.
- Caller-injected repositories are **never** disposed by the app.
- Repeated lifecycle restarts create and dispose fresh owned resources cleanly without cross-instance sharing.

---

## 13. Failure Handling

- Startup failures leave `app.state.started = False`, clear `app.state` references, dispose any partially created owned repository, suppress/log cleanup errors safely, and re-raise the original exception unmasked.
- Shutdown cleanup failures are caught and logged with only `event` and `error_type`.
- Unstarted/stopped requests return HTTP `503 SERVICE_UNAVAILABLE`.

---

## 14. Adversarial Test Matrix

Module: `tests/unit/test_m003_7_2_2_startup_lifecycle.py` (22 tests):
- Valid production startup with active `live` key.
- Production startup fail-closed for: empty, expired, revoked, dev key (post-construction mutation), dev bypass (post-construction mutation), wildcard CORS (post-construction mutation).
- `legacy-unassigned` rejected by `ApiKeyRecord`, `AuthPrincipal`, `InMemorySettingsCredentialStore.reload()`, `validate_for_api_startup()`, and injected `CredentialStore` at startup.
- Subprocess test confirming `import apps.api.main` creates zero DB files and leaves `_lazy_app is None`.
- Unstarted app returns `503` on `/health` and `/v1/runs/any` without creating DB.
- Multi-app repository isolation, disposal on shutdown, repeated lifecycle restart, and non-disposal of caller-injected repositories.
- Startup rollback after repo init preserves original error and releases DB file lock.
- Cached `/health` probe runs once across repeated requests and leaks zero paths/secrets/tenants.
- Sanitized failure mapping for missing binary, SHA-256 mismatch, `TimeoutExpired`, timeout `SubprocessExecutionError`, non-zero exit with stderr path, `PermissionError`, `RuntimeError`, and malformed version output.
- Auth (`Bearer`, `X-API-Key`, opaque `401`) and tenant isolation (`404` parity) regression under managed lifespan.

---

## 15. Regression Results

| Command | Exit Code | Result |
|---|---|---|
| `uv run pytest tests/unit/test_m003_7_2_2_startup_lifecycle.py tests/unit/test_m003_7_2_2_api_auth.py tests/unit/test_m003_7_2_2_config_and_logging.py tests/unit/test_m003_7_2_2_tenant_isolation.py -v` | `0` | `136 passed, 1 skipped, 1 warning in 22.32s` |
| `uv run pytest tests/unit/test_security.py tests/integration/test_api_and_eval.py -v` | `0` | `18 passed, 1 warning in 48.19s` |
| `uv run pytest` (full suite) | `1` | `7 failed, 420 passed, 1 skipped, 1 warning in 647.16s` — exact same 7 historical baseline failures as WP-2B (`+22` new passing WP-2C tests, zero regressions) |

---

## 16. Static-Analysis Results

- `uv run ruff check apps packages scripts tests` — Exit `0` (`All checks passed!`).
- `uv run mypy apps packages scripts` — Exit `0` (`Success: no issues found in 87 source files`).
- `git diff --check` / `git diff --cached --check` — Exit `0` / `0`.
- Secret scan on added diff lines and new test file — `0` hits.
- `git diff --stat origin/main..HEAD -- data/` — Exit `0`, empty.

---

## 17. Security Findings and Remediation

| Severity | Finding | Disposition |
|---|---|---|
| **Medium** | `validate_for_api_startup()` did not re-check `dev_auth_bypass`, `auth_mode`, non-`live` keys, or wildcard CORS if mutated post-construction | **Fixed** (all invariants re-checked in `validate_for_api_startup()`) |
| **Medium** | `require_auth_principal` returned `500 AUTH_UNAVAILABLE` instead of `503 SERVICE_UNAVAILABLE` when hitting an unstarted app | **Fixed** (checks `started` flag) |
| **Low** | `ApiKeyRecord`, `AuthPrincipal`, and `InMemorySettingsCredentialStore` allowed `tenant_id="legacy-unassigned"` (previously blocked only at storage) | **Fixed** (rejected at all trusted boundaries) |
| **Low (deferred)** | `OasdiffHealthProbe` still invokes `OasdiffRunner.resolve_and_verify_binary()` using existing buffered `run_safe_subprocess` | **Deferred to Phase 4** (streaming subprocess bounds & process-tree cleanup) |
| **Low (deferred)** | `pytest-asyncio` `asyncio_default_fixture_loop_scope` unset warning | **Deferred to Phase 6** |

No CRITICAL or HIGH findings remain open within WP-2C scope.

---

## 18. Remaining Risks and Limitations

- Outer request body limits, rate limiting, and concurrency leases are not yet implemented (WP-2D / Phase 3).
- Subprocess streaming bounds and process-tree termination remain deferred to Phase 4.
- Seven pre-existing historical baseline test failures remain (1 synthetic PEM test string in Phase 1 `test_m003_7_2_2_config_and_logging.py` + 6 frozen `v1.6.1.1.2.4` manifest checks until Phase 7 `v1.6.2`).
- Verified on Windows (`win32`, Python `3.14.4`); POSIX symlink/permission checks require Linux CI.
- Independent third-party peer review: `NOT ESTABLISHED`.

---

## 19. Exact Changed-File Inventory

- `packages/domain/config.py` (modified)
- `apps/api/auth.py` (modified)
- `apps/api/main.py` (modified)
- `tests/integration/test_api_and_eval.py` (modified)
- `tests/unit/test_m003_3_operation_level_evaluation.py` (modified)
- `tests/unit/test_m003_4_semantic_compatibility.py` (modified)
- `tests/unit/test_m003_7_2_2_api_auth.py` (modified)
- `tests/unit/test_m003_7_2_2_tenant_isolation.py` (modified)
- `tests/unit/test_m003_7_2_2_startup_lifecycle.py` (added)
- `docs/M003_7_2_2_WP2C_STARTUP_LIFECYCLE.md` (added)

Protected untracked files untouched and unstaged:
- `docs/M003_7_1_1_2_2_RELEASE_READINESS_REPORT.md`
- `docs/M003_7_2_2_PHASE1_CLOSURE_AND_PHASE2_BLUEPRINT.md`

---

## 20. Commit Details

Committed locally on `feat/m003-7-2-2-api-security-runtime-hardening` with message:

```text
feat(security): implement M003.7.2.2 WP-2C startup and lifecycle hardening
```

Parent commit: `6562640e1a1488e021a3e63248e5bb8348496ee8`. Not pushed, no PR opened, not merged, not deployed. Exact commit SHA is verified and reported in the mission report.

---

## 21. Governance Verification

- `M003.8` = `BLOCKED`
- Training = `NO-GO / FROZEN`
- Provider = `DeterministicOnlyProvider`
- External spend = `₹0`
- Independent third-party peer review = `NOT ESTABLISHED`
- Historical datasets/manifests under `data/` = **unchanged**

---

## 22. Scope Exclusions

Not implemented in WP-2C: WP-2D (request-body limits, rate limiting, concurrency leases), WP-2E (`BL-01`–`BL-06`), Phase 3, Phase 4 (subprocess containment), Phase 7 (`v1.6.2` manifest freeze).
