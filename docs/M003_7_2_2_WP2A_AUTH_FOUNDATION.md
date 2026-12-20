# TRACEGUARD — M003.7.2.2 WP-2A: API Authentication Foundation

**Mission ID:** `M003.7.2.2-WP2A-AUTH-FOUNDATION`
**Base Commit:** `4279e0a78dbf7f81c3b2794052175298ae6b50dd` (Phase 1)
**Branch:** `feat/m003-7-2-2-api-security-runtime-hardening`
**Scope:** WP-2A authentication foundation **only**. Tenant-scoped database isolation (WP-2B), lifespan startup validation & `/health` sanitization (WP-2C), body/rate/concurrency limits (WP-2D / Phase 3), and subprocess process-tree cleanup (Phase 4) are **not** implemented here.

> **Governance (Unchanged):** `M003.8 = BLOCKED` | Training = `NO-GO / FROZEN` | Provider = `DeterministicOnlyProvider` | External spend = `₹0` | Independent third-party peer review = `NOT ESTABLISHED`

---

## 1. Authentication Architecture

Module: `apps/api/auth.py` (wired into `apps/api/main.py`).

Separates:
- **API credential:** raw token extracted from one request header (never persisted or logged).
- **Credential record:** immutable digest-only `ApiKeyRecord` (from Phase 1 `packages/domain/config.py`).
- **Authenticated principal:** immutable secret-free `AuthPrincipal` built strictly from server-verified state.
- **Tenant identity:** `AuthPrincipal.tenant_id`, sourced exclusively from `ApiKeyRecord.tenant_id` (or reserved `"dev-local"` under dual opt-in dev bypass). Client headers such as `X-Tenant-ID` are never read or trusted.
- **Authentication mechanism:** `AuthMethod = Literal["bearer", "x_api_key", "dev_bypass"]`.
- **Authorization decision:** deferred to WP-2B (`tenant_id`-scoped DB persistence/queries).

---

## 2. Header Contract (`extract_api_key_from_headers`)

Accepts **exactly one** mechanism per request:
1. `Authorization: Bearer <api_key>` (case-insensitive `Bearer`, single ASCII space separator), **or**
2. `X-API-Key: <api_key>`.

Fails closed with opaque HTTP 401 on: missing headers, empty/whitespace values, duplicate `Authorization` or `X-API-Key` headers, **both** mechanisms sent simultaneously (even if identical), unsupported schemes (`Basic`, `Token`, `ApiKey`, etc.), malformed `Bearer` spacing/segments, oversized headers (`> 256` chars), non-ASCII bytes, and ASCII control chars (`< 0x20` or `0x7F`).

---

## 3. Credential-Store Interface (`CredentialStore` / `InMemorySettingsCredentialStore`)

- Minimal `Protocol`: `get_records()`, `verify(raw_key, required_environment=..., now=...)`, `reload()`.
- Reuses Phase 1 `verify_api_key()`; stores immutable digest-only `tuple[ApiKeyRecord, ...]`.
- Supports atomic tuple replacement (`replace_records()`), file reload, global-settings reload (with optional `clear_cache_on_reload=True`), and injected `reload_fn`.
- Normalizes Pydantic `ValidationError` raised during `reload()` into `CredentialConfigurationError` while preserving the previous valid snapshot.
- Pins `required_environment="live"` when initialized in `production`; rejects caller attempts to downgrade `required_environment` on `verify()`.
- **Consistency caveat:** in-process single-worker snapshot consistency only; not distributed across workers.

---

## 4. Principal Context (`AuthPrincipal`)

Frozen, slotted dataclass with `key_id`, `tenant_id`, `environment`, `auth_method`, `is_dev_bypass`, `expires_at` (no raw key, no SHA-256 digest). Enforces identifier regex, rejects key-shaped identifiers (`tg_(live|dev|test)_*`), requires timezone-aware UTC `expires_at` on record-backed principals, and restricts `is_dev_bypass=True` strictly to `environment != "live"`, `key_id="dev-bypass"`, `tenant_id="dev-local"`, `expires_at=None`.

---

## 5. Public / Protected Route Policy

- **Public:** `GET /health` (operational check; binary-probe caching & error-message sanitization remain deferred to WP-2C / Phase 5).
- **Protected (`Depends(require_auth_principal)`):**
  - `POST /v1/analyze`
  - `GET /v1/runs/{run_id}`
  - `POST /v1/evidence/validate`

App state stores `app.state.settings` and `app.state.credential_store` inside `create_app()`, avoiding global cross-test leakage. Standard FastAPI `app.dependency_overrides[require_auth_principal]` is supported and must be cleared in test `finally:` blocks.

---

## 6. Error Response Contract

- `AuthenticationError` (HTTP `401`, `WWW-Authenticate: Bearer`) always emits the identical opaque body:
  ```json
  {"error": {"code": "AUTHENTICATION_REQUIRED", "message": "authentication required"}}
  ```
- Constructor accepts zero caller text, making accidental secret echoing impossible.
- Store `CredentialConfigurationError` / unexpected exceptions map to opaque HTTP `500` (`AUTH_CONFIG_ERROR` / `AUTH_UNAVAILABLE`) with zero exception text or digest leakage.
- Audit logs emit only structured non-secret fields (`event`, `request_id`, `reason`, `auth_method`, `key_id`, `tenant_id`, `environment`).

---

## 7. Development Bypass Restrictions

Active **only** when all three hold simultaneously at request time:
1. `cfg.env in ("development", "test")`
2. `cfg.auth_mode == "disabled_dev_only"`
3. `cfg.dev_auth_bypass is True`

Emits a warning log and returns reserved synthetic principal (`key_id="dev-bypass"`, `tenant_id="dev-local"`). Dynamically fails closed if `cfg.env` becomes `"production"`.

---

## 8. Rotation & Revocation Behavior

- Overlap rotation: store swaps `(rec_a,)` → `(rec_a, rec_b)` → `(rec_b,)` atomically under `RLock`.
- Revocation: revoked record fails closed with identical opaque `401`.
- Cache invalidation: `clear_settings_cache()` integrated via `clear_cache_on_reload=True` on global-settings stores.

---

## 9. Test & Static-Analysis Evidence

- `uv run pytest tests/unit/test_m003_7_2_2_api_auth.py tests/unit/test_m003_7_2_2_config_and_logging.py tests/unit/test_security.py tests/integration/test_api_and_eval.py -v` → Exit **`0`**, **`102 passed, 1 skipped, 1 warning in 47.63s`** (all 37 WP-2A tests passed; skipped: symlink test on unprivileged Windows).
- Pre-remediation full run (`task-7911`) also verified `tests/unit/test_m003_3_operation_level_evaluation.py` (8 passed) and `tests/unit/test_m003_4_semantic_compatibility.py` (39 passed).
- `uv run ruff check` on all 6 touched Python files → Exit **`0`**.
- `uv run mypy apps packages scripts` → Exit **`0`** (`87` source files).
- `git diff --check` → Exit **`0`**.
- Secret literal scan → `0` matches.

---

## 10. Security Self-Review Findings

| Severity | Finding | Disposition |
|---|---|---|
| **Medium** | `InMemorySettingsCredentialStore.verify()` used `required_environment or self._required_environment`, allowing a caller passing `required_environment="dev"` to downgrade a `live`-pinned store | **Fixed** (rejects mismatched env pin with `CredentialAuthenticationError`; regression test added) |
| **Medium** | `store.reload()` leaked Pydantic `ValidationError` wrapper instead of `CredentialConfigurationError` on corrupt key file | **Fixed** (wrapped cleanly in `reload()`, preserving prior snapshot) |
| **Low** | `AuthenticationError.__init__(message=...)` accepted an unused argument | **Fixed** (removed parameter; fixed opaque message + resolved Ruff `RUF034`) |
| **Low** | `_safe_request_id()` did not reject key-prefixed strings | **Fixed** (`not _API_KEY_PREFIX_RE.match(existing)` added) |
| **Low (deferred)** | `GET /health` spawns `oasdiff --version` per request and exposes `exc.message` | Deferred to WP-2C / Phase 5 |
| **Low (deferred)** | `apps/api/storage.py` lacks `tenant_id` ownership column | Deferred to WP-2B |

---

## 11. Known Limitations

- **No tenant isolation yet:** `GET /v1/runs/{run_id}` and `save_report()` are still unscoped until WP-2B.
- **No startup fail-closed lifespan yet:** `create_app()` does not yet call `validate_for_api_startup()` (WP-2C).
- **No end-to-end constant-time claim:** only digest comparison calls `hmac.compare_digest` across all records.
- **Single-process in-memory store:** no distributed revocation cache.
- **Windows host limits:** unprivileged symlink and POSIX permission checks (`BL-02`) require Linux CI.

---

## 12. Remaining Dependencies for WP-2B

1. Add non-null indexed `tenant_id` column + legacy SQLite migration (`'legacy-unassigned'`) in `apps/api/storage.py`.
2. Require `tenant_id` on API `save_report()` / `get_report()` using `AuthPrincipal.tenant_id`.
3. Return `404` on both missing and cross-tenant run reads; reject cross-tenant `run_id` collisions.
4. Wire SQLite pragmas (`WAL`, `busy_timeout`, `foreign_keys`) and `dispose()`.
5. Update `RunRepository` direct call sites in `test_m003_3`, `test_m003_4`, and `test_m003_5`.
