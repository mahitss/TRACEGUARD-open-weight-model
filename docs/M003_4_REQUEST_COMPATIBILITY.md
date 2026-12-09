# M003.4 Request Parameter & Body Compatibility (`H-04`)

**Implementation Module:** `packages/consumer_analyzer/request_compat.py`  
**Domain Models:** `packages/domain/models.py::RequestParameterUsage`, `RequestCompatibilityResult`

---

## 1. Extracted Consumer Request Surfaces

For each HTTP call in Python, TypeScript, or JavaScript, `request_compat.py` extracts `RequestParameterUsage` entries across 7 locations:
- `path`: `{param}` / `${param}` placeholders matched against operation routes.
- `query`: inline URL query strings (`?a=1`), `params={...}` (Python), `{ params: {...} }` (JS/TS).
- `header`: lowercase normalized header keys from `headers={...}` / `{ headers: {...} }`.
- `body`: `json={...}`, `data={...}`, `body: JSON.stringify({...})`, `axios.post(url, {...})`.
- `enum`: scalar literal values (`string`, `integer`, `number`, `boolean`) preserved when statically constant so enum narrowing checks verify whether removed literals are actually sent.
- `content_type`: explicit `Content-Type` header or inferred `"application/json"` when `json=` or `JSON.stringify` is used.
- `auth`: `auth=(...)` or `Authorization` / `X-Api-Key` / `Api-Key` headers; values are unconditionally replaced with `"<REDACTED>"` / `"<REDACTED_AUTH>"` and full excerpts pass through `scan_and_redact_secrets`.

---

## 2. Handling Closed Static Payloads vs. Dynamic Containers

TRACEGUARD refuses to infer parameter absence from partial or dynamic wrappers:

| Consumer Construction | `is_dynamic_container` | Missing Newly Required Param Outcome | `confidence` |
|---|---|---|---|
| Closed dict/object (`json={"amount": 100}`) without `currency` | `False` | `INCOMPATIBLE` (confirmed omission) | `CONFIRMED` |
| Closed dict/object (`json={"amount": 100, "currency": "USD"}`) | `False` | `COMPATIBLE` (already supplied) | `NO_IMPACT` |
| Parameter moved `query -> header` while `params={"x_tenant": "acme"}` | `False` | `INCOMPATIBLE` (wrong location) | `CONFIRMED` |
| Dynamic dict splat/spread (`**kwargs`, `{...payload}`) or variable `json=payload` | `True` | `UNCERTAIN` (abstains safely) | `UNCERTAIN` |
| Enum literal `"priority": "legacy"` when `"legacy"` removed from allowed enum | `False` | `INCOMPATIBLE` | `CONFIRMED` |
| Non-literal variable value `"priority": var` under enum narrowing | `False` | `UNCERTAIN` (abstains safely) | `UNCERTAIN` |

Across `TraceBench v1.4` (`all`, `n=72`), request-parameter compatibility precision measured **`9/9 (1.0000)`** (`95% CI [0.7008, 1.0000]`) and recall measured **`9/17 (0.5294)`** (`95% CI [0.3096, 0.7384]`), where the 8 abstentions represent dynamic request containers or helper calls appropriately left `UNCERTAIN`.
