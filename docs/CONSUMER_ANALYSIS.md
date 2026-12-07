# TRACEGUARD — Static Consumer Code Analyzer

**Modules:** `packages/consumer_analyzer/ast_extractor.py` and `packages/consumer_analyzer/analyzer.py`

---

## 1. Zero-Execution Design Principle

TRACEGUARD **never imports, evaluates, compiles, or executes** untrusted consumer code. All inspection is performed deterministically on UTF-8 decoded source strings using compiled Tree-sitter parsers:

- `tree_sitter_python` (`.py`)
- `tree_sitter_typescript` (`.ts`, `.tsx`)
- `tree_sitter_javascript` (`.js`, `.jsx`, `.mjs`, `.cjs`)

Non-supported source extensions (`.go`, `.java`, `.kt`, `.rs`, `.rb`, `.php`, `.cs`, `.swift`, `.c`, `.cpp`) are recorded explicitly in `ConsumerScanResult.unsupported_files` without erroring out.

---

## 2. Static Extraction Capabilities (`ast_extractor.py`)

Across Python, TypeScript, and JavaScript, the AST walker identifies:

1. **Direct HTTP Client Calls:**
   - Method calls matching HTTP verbs (`get`, `post`, `put`, `delete`, `patch`, `head`, `options`) and explicit `client.request(method, url, ...)` calls (for client names `requests`, `httpx`, `aiohttp`, `urllib`, `axios`, `fetch`, `ky`, `got`, `client`, `session`, `api`, `http`, `octokit`), plus bare `fetch(...)`.
2. **Typed Provider SDK Calls:**
   - Direct SDK invocations rooted at `stripe`, `twilio`, or `octokit` (emitted as `sdk://<chain>` with `SDK_CALL`).
3. **URL & Template Resolution:**
   - Resolves string literals, concatenated strings, Python f-strings (`f"/v1/orders/{order_id}"`), JS/TS template literals (`` `/v1/items/${itemId}` ``), and simple module/function constant variable assignments (e.g., `URL = "/v1/orders"` passed to `requests.get(URL)`).
   - Strips base schemes/hosts (`https://api.example.com`) and query strings, preserving query parameter names.
4. **Payload & Response Surface:**
   - **Path parameters:** `{param}` placeholders extracted from URL templates.
   - **Query parameters:** Query keys parsed from URLs plus `params={...}` (Python) and `{ params: {...} }` (JS/TS).
   - **Request body fields:** Keys extracted from Python `json={...}` / `data={...}` dict literals and JS/TS object arguments or `JSON.stringify({...})`.
   - **Response field accesses:** Subscript accesses (`resp.json()["field"]`, `data["total_cents"]`), `.get("field")` calls, member attribute reads (`res.data.field`), and JS/TS object destructuring (`const { sku, stock } = res.data`) within the enclosing scope.
5. **Dynamic Metaprogramming Guard:**
   - Explicit calls to `eval`, `exec`, `getattr`, or `Function` emit `ConsumerReference` records with `status = ReferenceStatus.ANALYSIS_UNSUPPORTED`.

---

## 3. Certainty & Abstention Classification (`match_change_to_references`)

Every `(ContractChange, ConsumerScanResult)` pair is deterministically mapped to one of four mutually exclusive statuses:

| `ReferenceStatus` | Condition | Interpretation |
| --- | --- | --- |
| `CONFIRMED_REFERENCE` | Exact path match (exact string or positional `{param_N}` match via `_endpoints_match`) AND compatible HTTP method | Consumer definitely references the changed endpoint (and any statically matched parameter/field identifiers) |
| `POSSIBLE_REFERENCE` | `<dynamic>` URL expression, suffix match (e.g., stripped base path), or `sdk://` token match | Consumer may be impacted; requires human/LLM confirmation |
| `ANALYSIS_UNSUPPORTED` | `eval`/`exec`/`getattr`/`Function` constructs present in scanned references, OR workspace contains unsupported code files and `scanned_files == 0` | Static analysis cannot cover the construct/language safely; explicit abstention triggered |
| `NO_REFERENCE_FOUND` | Static scan completed on supported files with zero exact/possible matches and zero dynamic metaprogramming flags | No static reference observed; **does not prove absence** of dynamic runtime dependencies |
