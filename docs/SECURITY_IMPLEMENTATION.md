# TRACEGUARD — Implemented Security Controls

**Modules:** `packages/security/{limits.py, archive.py, secrets.py, subprocess_runner.py}` and `packages/domain/errors.py`  
**Threat Model Baseline:** [THREAT_MODEL.md](../THREAT_MODEL.md)

---

## 1. Untrusted Specification Controls (`packages/security/limits.py`)

| Threat | Control Implemented | Default Bound / Behavior |
| --- | --- | --- |
| Unbounded HTTP multipart buffering | `read_bounded_async_upload` (`apps/api/main.py`, `packages/security/limits.py`) | Streams `old_spec` / `new_spec` (`max_spec_bytes`) and `consumer_zip` (`max_archive_bytes`) in 65 KiB chunks, ignores spoofed `Content-Length`, aborts immediately above limit (`HTTP 413`), clears buffers, and always closes upload streams |
| Oversized / empty payloads | `validate_spec_bytes` | Rejects empty bytes (`MalformedSpecError`), null bytes (`NULL_BYTE_FORBIDDEN`), invalid UTF-8, and payloads `> 26_214_400` bytes (`ResourceLimitError`, HTTP `413`) |
| YAML Billion Laughs / alias bombs | `_NoAliasSafeLoader(yaml.SafeLoader)` | Overrides `compose_node` to reject `yaml.AliasEvent` (`SecurityViolationError`, code `YAML_ALIAS_FORBIDDEN`) |
| Deep nesting / node-count DoS | `enforce_tree_limits` | Iterative traversal capping nesting at `max_depth=64` and total nodes at `max_nodes=500_000` plus scalar mapping key checks |
| SSRF / local file read via `$ref` | `find_external_refs` | Walks all `$ref` values; rejects any non-`#...` pointer or URI with scheme/netloc (`ExternalRefForbiddenError`) unless `allow_external_refs=True` |

---

## 2. Archive & Workspace Traversal Guards (`packages/security/archive.py`)

Consumer repository ZIP uploads (`safe_extract_zip`) and directory scans (`iter_safe_workspace_files`) enforce:

- **Path Traversal Prevention:** Rejects absolute paths, `..` components, Windows backslash escapes, and any resolved target escaping `resolved_dest.relative_to(resolved_root)` (`PATH_TRAVERSAL_FORBIDDEN`).
- **Symlink Blocking:** Rejects ZIP entries carrying Unix `stat.S_IFLNK` mode bits and skips/rejects filesystem symlinks during directory walks (`SYMLINK_FORBIDDEN`).
- **Zip-Bomb & Resource Caps:** Enforces max archive size & uncompressed limit (`52_428_800` bytes), max file count (`500`), max compression ratio (`_MAX_ZIP_RATIO = 100`), and verified per-entry stream read capped at `info.file_size + 1`.
- **Sensitive & Build Directory Filtering:** Automatically skips `.git`, `node_modules`, `.venv`, `__pycache__`, caches, and sensitive files matching `.env*`, `*.pem`, `*.key`, `*id_rsa*`, `*credentials*`, `*.tfstate`, etc.

---

## 3. Secret Detection & Redaction (`packages/security/secrets.py`)

Both OpenAPI spec string leaves (in `parser.py`) and extracted consumer source files (in `analyzer.py`) pass through `scan_and_redact_secrets`:

- Redacts private key PEM blocks, Stripe (`sk_/rk_/pk_`), Adaption (`pt_live_/pt_test_`), GitHub (`ghp_/gho_/.../github_pat_`), AWS (`AKIA...`), Twilio (`SK.../AC...`), HTTP Bearer tokens, and inline `api_key`/`secret_key`/`access_token`/`auth_token`/`password`/`client_secret` assignments, replacing matches with `[REDACTED:<category>]`.
- Warning counts are surfaced in `AnalysisReport.warnings` and `ConsumerScanResult.redacted_secrets_count`.

---

## 4. Safe Subprocess Invocation & Non-Execution (`packages/security/subprocess_runner.py`)

- `run_safe_subprocess` invokes `subprocess.run(..., shell=False, check=False)` using `_sanitized_env()` (retaining only minimal OS vars such as `PATH`, `SYSTEMROOT`, `TEMP`, `TMP`, `HOME`, `LANG`, scrubbing any API keys/secrets from env).
- Enforces `timeout_seconds` (`30s` default) and `max_output_bytes` (`10 MiB` default).
- Verifies SHA-256 integrity (`verify_file_sha256`) of `oasdiff v1.42.0` prior to every invocation.
- **Zero Execution Guarantee:** Uploaded consumer repositories (tested with top-level `open(..., "w")` file-creation side effects in `test_python_ast_extraction_and_no_execution`) are parsed purely statically via Tree-sitter.

---

## 5. Post-M002 Evidence Verification Hardening (`packages/evidence/validator.py`)

- `validate_citation` ignores client-supplied `verified=True` and recomputes verification from backing sources for every `source_type` (`consumer_code`, `spec_old`, `spec_new`).
- `spec_old` and `spec_new` citations require explicit `SpecEvidenceSource` payloads (`old_spec` / `new_spec`), matching SHA-256 digest (`content_sha256`), resolving RFC 6901 JSON Pointer (`#/...`) or TRACEGUARD JSONPath (`$....`), and verifying non-empty excerpts against either source lines or resolved node serialization.
- `CitationValidationError` returns HTTP `422` in strict validation mode (`POST /v1/evidence/validate`); non-strict validation removes unverified citations and downgrades `CONFIRMED_REFERENCE` to `POSSIBLE_REFERENCE` when no valid `consumer_code` citations remain.
