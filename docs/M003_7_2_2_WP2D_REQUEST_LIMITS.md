# TRACEGUARD — M003.7.2.2 WP-2D: Request-Body Limits & Input Bounds

**Branch:** `feat/m003-7-2-2-api-security-runtime-hardening`
**Starting HEAD (WP-2C):** `351db7a0c212345368ebb84cde580026a04d38d1`
**Base (`origin/main`):** `e1531d40b2739d6a0ff3125bf2a8246455bc3006`
**Scope:** WP-2D **only** (outer `max_request_body_bytes` ASGI middleware, `CitationValidationRequest` bounds, and `consumer_repo_id` validation). Phase 3 (rate limiting, concurrency leases), Phase 4 (subprocess containment), and WP-2E (`BL-01`–`BL-06`) are **not** implemented here.

> **Governance Constraints (Unchanged):**
> `M003.8 = BLOCKED` | Training = `NO-GO / FROZEN` | Provider = `DeterministicOnlyProvider` | External spend = `₹0` | Independent third-party peer review = `NOT ESTABLISHED`

---

## 1. Summary of Controls

### 1.1 Outer `RequestBodySizeLimitMiddleware` (`apps/api/main.py`)
- Pure ASGI middleware attached in `create_app()` enforcing `TraceGuardSettings.max_request_body_bytes` (default `62,914,560` bytes / 60 MiB) without double-buffering valid request bodies.
- Fast-path rejects declared `Content-Length > max_bytes` with HTTP `413` (`RESOURCE_LIMIT_EXCEEDED`).
- Rejects duplicate, malformed, non-ASCII, or negative `Content-Length` headers with HTTP `400` (`INVALID_CONTENT_LENGTH`).
- Counts actual streamed bytes on every `http.request` chunk so spoofed small `Content-Length` headers and chunked transfer encodings cannot bypass the limit; aborts immediately with HTTP `413` when `bytes_seen > max_bytes`.
- Passes non-HTTP scopes (e.g., WebSocket) through untouched.

### 1.2 `CitationValidationRequest` Bounds (`apps/api/main.py`)
- `findings`: `max_length = 500` (`MAX_CITATION_FINDINGS`).
- `consumer_files`: max `200` entries (`MAX_CITATION_CONSUMER_FILES`); keys non-empty, `<= 512` chars, no NUL byte; each value `<= 2 MiB` UTF-8 (`MAX_CITATION_FILE_CONTENT_BYTES`); total content `<= 10 MiB` UTF-8 (`MAX_CITATION_TOTAL_CONTENT_BYTES`).
- `old_spec` / `new_spec`: `spec_id <= 256` chars; `raw_text <= 10 MiB` UTF-8 (`MAX_CITATION_SPEC_TEXT_BYTES`).

### 1.3 `consumer_repo_id` Validation (`packages/security/limits.py`, `apps/api/main.py`)
- Added `validate_consumer_repo_id()` enforcing ASCII-only `^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$` (`MAX_CONSUMER_REPO_ID_LENGTH = 128`) and rejecting `..` path segments.
- Wired into `POST /v1/analyze`; raises opaque `SecurityViolationError("invalid consumer_repo_id", code="INVALID_CONSUMER_REPO_ID")` (HTTP `400`) without echoing untrusted input.

---

## 2. Verification Evidence

- `uv run pytest tests/unit/test_m003_7_2_2_request_limits.py tests/unit/test_m003_7_2_2_startup_lifecycle.py tests/unit/test_m003_7_2_2_api_auth.py tests/unit/test_m003_7_2_2_tenant_isolation.py tests/unit/test_m003_7_2_2_config_and_logging.py tests/unit/test_security.py tests/integration/test_api_and_eval.py -v` → Exit `0`, **`175 passed, 1 skipped, 1 warning in 76.06s`** (21 new WP-2D tests all passed; skipped: Windows unprivileged symlink test).
- `uv run ruff check apps packages scripts tests` → Exit `0` (`All checks passed!`).
- `uv run mypy apps packages scripts` → Exit `0` (`Success: no issues found in 87 source files`).
- `git diff --check` → Exit `0`.
- Secret scan on added diff lines and new test file → `0` hits.
- `git diff --stat origin/main..HEAD -- data/` → empty.

---

## 3. Changed Files

- `packages/security/limits.py` (modified)
- `apps/api/main.py` (modified)
- `tests/unit/test_m003_7_2_2_request_limits.py` (added)
- `docs/M003_7_2_2_WP2D_REQUEST_LIMITS.md` (added)

Protected untracked docs untouched and unstaged:
- `docs/M003_7_1_1_2_2_RELEASE_READINESS_REPORT.md`
- `docs/M003_7_2_2_PHASE1_CLOSURE_AND_PHASE2_BLUEPRINT.md`

---

## 4. Remaining Risks & Scope Exclusions

- Rate limiting and concurrency leases are **not** implemented yet (Phase 3).
- Streaming subprocess bounds and process-tree termination are **not** implemented yet (Phase 4).
- Historical `v1.6.1.1.2.4` freeze-manifest checks and Phase 1 PEM test-string attestation check remain unchanged until Phase 7 (`v1.6.2`).
- Note: full 400+ test `uv run pytest` was not re-run in WP-2D; all security, API, and integration modules listed above passed completely.
