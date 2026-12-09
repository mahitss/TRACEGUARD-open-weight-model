# M003.4 Request Construction Resolution Specification (`H-01`)

**Milestone:** M003.4 — Bounded Semantic Consumer Analysis  
**Implementation Modules:** `packages/consumer_analyzer/ast_utils.py`, `packages/consumer_analyzer/request_resolver.py`, `packages/consumer_analyzer/ast_extractor.py`  
**Domain Model:** `packages/domain/models.py::ResolvedRequestExpression`  
**Execution Policy:** Static Tree-sitter AST traversal only (`₹0` budget, zero code execution, zero network calls)

---

## 1. Design Goals and Scope

M003.4 extends static HTTP call extraction from single-expression literals and one-hop strings into a **bounded intra-scope expression resolver** across **Python**, **TypeScript/TSX**, and **JavaScript**.

Every HTTP call produces a `ResolvedRequestExpression` capturing:
- `language`, `file_path`, `start_line`, `end_line`
- `http_method`, `method_confidence` (`EXACT | DEFAULTED | DYNAMIC | MISSING | UNSUPPORTED | SDK`)
- `url_expression`, `resolved_url`, `resolved_path`, `path_confidence` (`EXACT | TEMPLATE | DYNAMIC | SDK | MISSING`)
- `base_url_provenance` (`NONE | LITERAL_URL | STATIC_CONSTANT | CLIENT_BASE_URL | ENV_VAR | UNKNOWN_HELPER | CONDITIONAL_BRANCH | CYCLE_OR_DEPTH_EXCEEDED | DYNAMIC`)
- `variable_chain`, `resolution_depth`, `resolution_limitations`, `evidence_references`
- `operation_identity` (`OperationIdentity | None`) and `ambiguity_status`

---

## 2. Supported Static Resolution Patterns

```
Call Site Node
   ├─ Literal string / raw string ─────────────────────────► LITERAL_URL / EXACT
   ├─ Constant identifier binding (within enclosing scope) ► STATIC_CONSTANT (depth += 1)
   ├─ String concatenation (+) & template literals (f / ``)► RECURSIVE COMPOSE (depth += 1)
   ├─ Client instance base_url / axios.create({ baseURL }) ► CLIENT_BASE_URL + path
   ├─ urljoin(base, path) / new URL(path, base)            ► STATIC_CONSTANT
   ├─ os.environ.get("KEY", "https://...") static default  ► STATIC_CONSTANT
   └─ Safe segment serializers inside path placeholders:
        encodeURIComponent(x), encodeURI(x), String(x),
        quote(x), str(x)                                   ► Named {param} TEMPLATE
```

### Scope Isolation Guarantees
- `enclosing_scope(...)` returns the nearest function/arrow/method scope (or file root when analyzing top-level statements or syntax-error-wrapped partial extracts).
- `collect_python_bindings` and `collect_js_bindings` restrict variable tables to declarations belonging directly to the inspected scope, preventing unrelated functions with shared variable names (e.g. multiple functions defining `const url = ...`) from polluting each other or falsely triggering `CONDITIONAL_BRANCH`.

---

## 3. Fail-Closed Abstention Rules (Negative Controls)

| Pattern | Trigger Condition | Resulting `ambiguity_status` | Promoted to `OperationIdentity`? |
|---|---|---|---|
| Environment variable (no static origin fallback) | `os.environ[...]`, `os.getenv("X")`, `process.env.X` | `ENV_DEPENDENT` | **Never** (`POSSIBLE_REFERENCE`) |
| Unresolved helper call | `get_url()`, `buildUrl()` as URL or outer segment | `UNKNOWN_HELPER` | **Never** (`POSSIBLE_REFERENCE`) |
| Conditional branches / ternary | `len(nodes) > 1` on same var OR `conditional_expression` / `ternary_expression` | `CONDITIONAL_BRANCH` | **Never** (`POSSIBLE_REFERENCE`) |
| Variable cycle | Variable name already in `_visiting` set | `CYCLE_DETECTED` | **Never** (`POSSIBLE_REFERENCE`) |
| Resolution depth exceeded | `_depth > settings.max_resolution_depth` (default `8`) | `DEPTH_EXCEEDED` | **Never** (`POSSIBLE_REFERENCE`) |
| Dynamic HTTP method | Variable method or `{...spread}` in fetch/axios options | `DYNAMIC_METHOD` | **Never** (`POSSIBLE_REFERENCE`) |
| Unsupported HTTP client | Exact module/client match (`superagent`, `undici`, `pycurl`, `http.client.*`) | `UNSUPPORTED_CLIENT` | **Never** (`ANALYSIS_UNSUPPORTED`) |

Note: Module-prefix matching uses exact client names rather than arbitrary substrings so valid async clients such as `aiohttp.ClientSession` are never misclassified as `http.client`.

---

## 4. Target Case Audit: `m032_stripe_payments_core_v1_andrewyng_openworke_0ad51a`

Inspection of `data/tracebench/real_oss_consumers_v1_2/m032_stripe_payments_core_v1_andrewyng_openworke_0ad51a/consumer/integration_tools.py` (lines 1–27, extracted from `coworker/connectors/integration_tools.py#L372-L398`) confirms `get_checked(client, url)` and `client.request(method, url, ...)` accept both `method` and `url` as caller-supplied function parameters with zero Stripe route strings in the excerpt. Per M003.4 abstention policy, TRACEGUARD retains `andrewyng/openworker` as dynamic/abstained (`POSSIBLE_REFERENCE`) rather than guessing `/v1/payment_intents`.
