# TRACEGUARD — M003.3 Consumer AST Operation Matching (`H-02`)

**Primary Modules:**  
- [ast_extractor.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/packages/consumer_analyzer/ast_extractor.py#L240-L790)  
- [analyzer.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/packages/consumer_analyzer/analyzer.py#L43-L335) (`match_change_to_operations`, `OperationMatchResult`)  
- [builder.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/packages/evidence/builder.py#L58-L165)

---

## 1. Per-Reference Method & Path Confidence Classification

Every statically extracted `ConsumerReference` (Python, TypeScript, JavaScript) now records:
- `operation_identity: OperationIdentity | None` — populated **only** when HTTP method confidence is `"EXACT"` or `"DEFAULTED"`, path confidence is `"EXACT"` or `"TEMPLATE"`, `not is_ambiguous`, and `OperationIdentity(method, endpoint)` validates strictly.
- `method_confidence`: `"EXACT"` | `"DEFAULTED"` | `"DYNAMIC"` | `"MISSING"` | `"UNSUPPORTED"` | `"SDK"`
- `path_confidence`: `"EXACT"` | `"TEMPLATE"` | `"DYNAMIC"` | `"SDK"` | `"MISSING"`
- `is_ambiguous: bool`

### Key AST Hardening Fixes Applied
1. **`fetch(url, init)` Dynamic Init Guard (JS/TS):** Previously, `fetch(url, optsVar)` or `fetch(url, { method: methodVar })` or `fetch(url, { ...spread })` defaulted silently to `http_method="GET"`. Now only `fetch(url)` or `fetch(url, { ...literal_without_method_or_spread })` assigns `method_confidence="DEFAULTED"` (`"GET"`); dynamic variables/spreads set `http_method=""`, `method_confidence="DYNAMIC"`, `is_ambiguous=True`, `operation_identity=None`, and `status=POSSIBLE_REFERENCE`.
2. **Python `.request(...)` & Dynamic `method=` Guards:** `requests.request(dyn_var, url)` and `method=expr` mark `http_method=""`, `method_confidence="DYNAMIC"`, `status=POSSIBLE_REFERENCE` instead of `CONFIRMED_REFERENCE`.
3. **Unsupported HTTP Verbs (`BREW`, custom verbs):** Verbs outside `SUPPORTED_HTTP_METHODS` set `method_confidence="UNSUPPORTED"`, `status=ANALYSIS_UNSUPPORTED`, `operation_identity=None` — never coerced to `GET` or `POST`.
4. **Placeholder-Only Routes (`f"/{route}"`):** Detected via `is_placeholder_only_path()` -> `path_confidence="DYNAMIC"`, `status=POSSIBLE_REFERENCE`, `operation_identity=None`.
5. **`axios(config)` / `axios.request({ url, method })`:** Supports object-config URL/method extraction cleanly while rejecting missing methods as `"MISSING"` (`POSSIBLE_REFERENCE`).

---

## 2. Operation-Level Matching Matrix in `match_change_to_operations`

- Duplicate AST calls at identical `(file_path, start_line, end_line, http_method, endpoint_candidate)` are deduplicated cleanly (`duplicate_refs_deduped`).
- Same-path references whose concrete HTTP method differs from `spec_op.method` are **never** matched; they are logged in `method_mismatch_skipped_refs` and surfaced on `Finding.method_mismatch_skipped_count`.
- Known-method dynamic-path calls (e.g. `POST <dynamic>`) are **excluded** when matching `GET /users` (no cross-method contamination), while matching `POST /users` as `POSSIBLE_REFERENCE`.
- Explicit dynamic-method or missing-method calls on a matching path yield `POSSIBLE_REFERENCE` (abstain/uncertain).
- Unrelated `info` / `components` non-operation metadata diffs never absorb `<dynamic>` HTTP client calls as `POSSIBLE_REFERENCE`.
