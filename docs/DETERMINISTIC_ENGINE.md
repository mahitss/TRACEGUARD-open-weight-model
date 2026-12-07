# TRACEGUARD — Deterministic Contract & Diff Engine

**Modules:** `packages/contracts/` and `packages/diff_engine/`  
**Installer:** `scripts/install_oasdiff.py`

---

## 1. OpenAPI Contract Ingestion (`packages/contracts/parser.py`)

Every untrusted OpenAPI specification enters through `parse_openapi_bytes` (or `parse_openapi_file`), enforcing deterministic validation before any diffing runs:

1. **Raw Byte Verification (`validate_spec_bytes`):**
   - Rejects empty payloads (`MalformedSpecError`).
   - Enforces `max_spec_bytes` (default `26_214_400` bytes / 25 MiB, configured via `TRACEGUARD_MAX_SPEC_BYTES`, sized for large real specs such as Stripe `11.5 MB` and GitHub `14.5 MB`).
   - Rejects null bytes (`SecurityViolationError`, code `NULL_BYTE_FORBIDDEN`) and invalid UTF-8.
   - Records exact `raw_sha256`.

2. **Safe Deserialization & Tree Bounds (`parse_untrusted_spec_text`):**
   - Uses `json.loads` when stripped input starts with `{`, or `_NoAliasSafeLoader(yaml.SafeLoader)` otherwise.
   - Rejects YAML anchors and aliases (`YAML_ALIAS_FORBIDDEN`) to block Billion Laughs expansion.
   - Iteratively enforces `max_yaml_depth` (default `64`) and `max_yaml_nodes` (default `500_000`) plus scalar mapping key checks.
   - Rejects external/network/file/relative `$ref` targets (`ExternalRefForbiddenError`) unless `TRACEGUARD_ALLOW_EXTERNAL_REFS=true`.

3. **Version Detection & Structural Audit:**
   - Supports **Swagger / OpenAPI `2.0`**, **OpenAPI `3.0.x`**, and **OpenAPI `3.1.x`**.
   - Validates `info.title` and `info.version`, path keys starting with `/`, and OpenAPI 3.1 presence of `paths`, `webhooks`, or `components`.
   - Audits internal JSON pointers (`#/...`), emitting non-fatal warnings if dangling local references or zero paths exist.
   - Scans string leaves with `scan_and_redact_secrets` before canonicalization.

---

## 2. Normalization & Canonical Hashing (`packages/contracts/normalizer.py`)

1. **Swagger 2.0 Up-Conversion (`swagger2_to_openapi3`):**
   - Converts `host`, `basePath`, `schemes` into OpenAPI 3 `servers`.
   - Rewrites `#/definitions/`, `#/parameters/`, and `#/responses/` pointers into `#/components/...`.
   - Moves `in: body` and `in: formData` parameters into `requestBody` media-type schemas and transforms operation/response schemas into OpenAPI `3.0.3` format for `oasdiff` compatibility.
2. **Canonical Representation & Digest:**
   - `canonicalize_value` recursively sorts dictionary keys as strings while preserving list ordering.
   - `canonical_json_sha256` computes SHA-256 over key-sorted compact ASCII JSON (`sort_keys=True`, `separators=(",", ":")`), making digests invariant to key ordering and whitespace/YAML-vs-JSON formatting differences.
3. **Positional Path Template Normalization (`normalize_path_template`):**
   - Rewrites `{id}`, `{user_id}`, `{orderId}` positionally to `{param_1}`, `{param_2}`, enabling consumer endpoint templates to align across parameter renames.

---

## 3. Pinned `oasdiff v1.42.0` Execution & Taxonomy (`packages/diff_engine/`)

1. **Binary Integrity Verification (`OasdiffRunner.resolve_and_verify_binary`):**
   - Pins exact `oasdiff v1.42.0` SHA-256 digests (`PINNED_BINARY_SHA256`):
     - `windows/amd64` (`oasdiff.exe`): `d05589d78ba81f58fb9a94724a7a4f7db911a39a40edbf1092925a15acc92162`
     - `linux/amd64` (`oasdiff`): `72c03c2a10423f9f897d4eb68b60e21752da0bf92e3c211f4f54e2834e5cbe0c`
   - Verifies both SHA-256 checksum (`verify_file_sha256`) and `--version` output before invoking `changelog`.
2. **Subprocess Isolation & Schema Validation:**
   - Executes `oasdiff changelog <old> <new> --format json` via `run_safe_subprocess` (`shell=False`, scrubbed environment, `subprocess_timeout_seconds=30`, `max_subprocess_output_bytes=10 MiB`).
   - Validates raw JSON via Pydantic `TypeAdapter(list[RawOasdiffChange])`; rejects unparseable/invalid output with `INVALID_CLI_OUTPUT`.
3. **Taxonomy Mapping (`packages/diff_engine/mapper.py` & `engine.py`):**
   - `level >= 3` (`ERR`) -> `ChangeCategory.BREAKING` (`severity="error"`)
   - `level == 2` (`WARN`) -> `ChangeCategory.UNCERTAIN` (`severity="warn"`)
   - `level <= 1` (`INFO`) -> `ChangeCategory.NON_BREAKING` (`severity="info"`)
   - When `oasdiff` returns zero structural items:
     - If `old_spec.canonical_sha256 == new_spec.canonical_sha256`: emits `ChangeCategory.NO_OP` (`rule_id="traceguard-no-op"`).
     - Otherwise: runs `detect_description_only_changes` to emit `ChangeCategory.DESCRIPTION_ONLY` (`rule_id="traceguard-description-or-metadata-changed"`) comparing canonical trees.
4. **Known Limitation Preserved by Design:**
   - Structural diffing treats `api-path-removed-without-deprecation` as breaking even when unused (`case_11`), and classifies `response-optional-property-removed` (`case_13`) as `level=1` (`NON_BREAKING`) even when a consumer relies on that field. TRACEGUARD resolves this downstream via consumer AST analysis rather than overriding `oasdiff`.
