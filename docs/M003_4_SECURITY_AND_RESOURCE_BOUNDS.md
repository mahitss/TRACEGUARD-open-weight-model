# M003.4 Security Controls and Resource Bounds Review (`H-09`)

**Milestone:** M003.4 — Bounded Semantic Consumer Analysis  
**Config Authority:** `packages/domain/config.py::TraceGuardSettings`  
**Security Tests:** `tests/unit/test_security.py`, `tests/unit/test_m003_4_semantic_compatibility.py` (`test_h09_*`)

---

## 1. Non-Negotiable Trust Boundaries Preserved

1. **Zero Arbitrary Consumer Code Execution:** Uploaded consumer repositories and `TraceBench` consumer files are parsed exclusively via Tree-sitter AST (`packages/consumer_analyzer/ast_utils.py`). `eval()`, `exec()`, `subprocess`, or package-manager hooks are never invoked on consumer source code.
2. **Non-Overridable Execution-Oracle Allowlist:** Preserved from M003.1.1 (`packages/execution_oracle/runner.py`). No API route or semantic analyzer invokes the execution oracle on user uploads.
3. **Zero External `$ref` Network Resolution:** `packages/diff_engine/schema_compat.py::resolve_local_schema_ref` rejects any `$ref` not starting with `#/` (`had_cycle_or_external_ref=True`, note `"External $ref '...' forbidden by offline trust boundary"`), regardless of settings. `allow_external_refs` remains `False`.
4. **Zero Network Calls from Analysis Pipeline:** `DeterministicOnlyProvider` performs no HTTP or RPC calls.

---

## 2. Explicit Resource and Parser Bounds (`TraceGuardSettings`)

| Bound Parameter | Default Value | Minimum | Enforced Module & Behavior on Exceed |
|---|---:|---:|---|
| `max_spec_bytes` | `26,214,400` (25 MiB) | `1,024` | `packages/security/limits.py::read_bounded_async_upload` -> HTTP 413 chunked rejection |
| `max_archive_bytes` | `52,428,800` (50 MiB) | `1,024` | Streaming chunked upload + `safe_extract_zip` bomb rejection |
| `max_archive_files` | `500` | `1` | `safe_extract_zip` archive file count guard |
| `max_yaml_depth` | `64` | `4` | `packages/contracts/parser.py` malformed spec error |
| `max_yaml_nodes` | `500,000` | `100` | `packages/contracts/parser.py` node budget guard |
| `max_ast_nodes` | `25,000` | `100` | `walk_bounded_nodes` stops iteratively + marks analysis `ANALYSIS_UNSUPPORTED` / truncated |
| `max_ast_depth` | `128` | `16` | `walk_bounded_nodes` stops iteratively without Python stack recursion |
| `max_resolution_depth` | `8` | `1` | `request_resolver.py` halts chain + emits `DEPTH_EXCEEDED` / `POSSIBLE_REFERENCE` |
| `max_schema_ref_depth` | `32` | `2` | `resolve_local_schema_ref` halts + marks conflicting/uncertain (`had_cycle=True`) |
| `max_consumer_file_bytes` | `2,097,152` (2 MiB) | `1,024` | `analyzer.py` skips oversized file into `unsupported_files` + `resource_warnings` |
| `subprocess_timeout_seconds` | `30` | `1` (`<=300`) | `OasdiffRunner` timeout enforcement |
| `max_subprocess_output_bytes` | `10,485,760` (10 MiB) | `1,024` | `OasdiffRunner` output cap |

---

## 3. Mitigated Vulnerability Surface

| Threat Vector | Mitigation Implemented | Verification Test |
|---|---|---|
| **Pathological deeply nested / wide ASTs** | Iterative `walk_bounded_nodes` stack with `max_ast_nodes=25_000` and `max_ast_depth=128` (zero recursive Tree-sitter DFS) | `test_10_resolution_depth_exceeded`, `test_h09_resource_bounds_cyclic_refs_and_external_ref_block` |
| **Oversized consumer source files** | Byte-size guard in `analyzer.py` rejects files exceeding `max_consumer_file_bytes` before AST allocation, recording filename in `unsupported_files` | `test_h09_resource_bounds_cyclic_refs_and_external_ref_block` |
| **Cyclic local `$ref` (`A -> B -> A`)** | `_seen_refs: frozenset[str]` cycle tracker in `resolve_local_schema_ref` fails closed (`Uncertain` / `CONFLICTING`) | `test_h09_resource_bounds_cyclic_refs_and_external_ref_block` |
| **External `$ref` SSRF / local file read** | Strict `clean_ref.startswith("#/")` prefix gate in `resolve_local_schema_ref` | `test_h09_resource_bounds_cyclic_refs_and_external_ref_block` |
| **Credential/token leakage in extracted request args & logs** | `packages/consumer_analyzer/request_compat.py` forces `location="auth"` / `Authorization` / `apiKey` / bearer strings to `supplied_value_literal="<REDACTED>"` and excludes raw secret strings from `supporting_excerpt` | `test_h09_secret_redaction_and_dynamic_spread_negative_controls` |
| **Malformed UTF-8 / invalid JSON bytes** | `ast_utils.py::node_text` decodes with `errors="replace"`; `parse_openapi_bytes` raises `MalformedSpecError` (HTTP 422) | `test_h09_resource_bounds_cyclic_refs_and_external_ref_block`, `test_contracts.py` |
| **ZIP Slip / symlinks / compressed bombs** | `packages/security/archive.py::safe_extract_zip` rejects symlinks, `..` traversal, and uncompressed size bombs | `tests/unit/test_security.py` |
| **Variable cycles in consumer code** | `request_resolver.py` maintains per-path `_visiting: frozenset[str]` set -> emits `CYCLE_DETECTED`, never loops infinitely | `test_09_cyclic_variable` |

---

## 4. Regex Scan Verification (Post-Final-Edit)

- Static regex secret scan across all `535` files in `packages/`, `apps/`, `scripts/`, `tests/`, `docs/`, `data/manifests/`, `data/tracebench/`:
  - **0 real secrets or private keys**.
  - Only the `3` intentional synthetic dummy test literals inside `tests/unit/test_security.py` and `tests/unit/test_m003_2_real_consumer_mining.py` (`sk_live_51ABC...`, `ghp_123456...`) matched test patterns.
