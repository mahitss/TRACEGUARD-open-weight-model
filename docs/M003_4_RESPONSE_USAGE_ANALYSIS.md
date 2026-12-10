# M003.4 Consumer Response-Property Usage Analysis (`H-02`)

**Implementation Modules:** `packages/consumer_analyzer/response_analyzer.py`, `packages/consumer_analyzer/ast_extractor.py`  
**Domain Models:** `packages/domain/models.py::ResponsePropertyUsage`, `ResponseAccessKind`

---

## 1. Tracked Provenance & Access Taxonomy

`extract_response_usages_from_source` traces variables derived from HTTP calls, `.json()` conversions, `axios` destructured `{ data }`, and intra-scope aliases (`alias = data`) up to `min(max_resolution_depth, 4)` alias hops within bounded AST traversal (`max_ast_nodes`, `max_ast_depth`).

| `ResponseAccessKind` | Pattern Example | `actually_consumed` | `nullability_handled` | Impact Treatment |
|---|---|---|---|---|
| `DIRECT_ACCESS` | `response.id` | `True` | `False` (unless guarded) | Affected by removal / nullable widening |
| `NESTED_ACCESS` | `response.data.id` | `True` | `False` (unless guarded) | Affected by parent or leaf removal |
| `DICT_INDEX` | `data["carrier_code"]` | `True` | `False` (unless `in` check) | Breaks on optional property removal (`case_13`) |
| `DESTRUCTURED` | `const { id } = response`, `const { customer: { tier } } = payload` | `True` | `False` (unless `= default`) | Breaks on removed field / missing parent (`v14_case_04`) |
| `OPTIONAL_CHAIN` | `response?.id`, `response?.data?.id` | `True` | `True` (all chained) / parent checked | Safe on optional removal (`v14_case_03`) |
| `EXISTENCE_CHECK` | `if ("id" in response)`, `Object.hasOwn(...)`, `hasattr(...)` | `True` | `True` | Marks same-scope reads guarded |
| `DICT_GET` | `response.get("id")` | `True` | `True` | Safe optional lookup |
| `ALIASED_ACCESS` | `alias = response; alias.nested.id` | `True` | `False` (unless guarded) | Tracks `"alias:..."` provenance |
| `DYNAMIC_INDEX` | `response[key]` | `True` | `False` (`UNCERTAIN`) | Prevents false certainty |
| `TYPE_ONLY` | TS `interface`/`type`, Python `TypedDict` | `False` | `True` | Zero consumer dependency |
| `UNUSED_VARIABLE` | `resp = requests.get(...).json()` unread | `False` | `True` | Zero consumer dependency |
| `COMMENT_ONLY` / `STRING_ONLY` | `# data["id"]` or `"id"` literal | Omitted from consumed | `True` | Never treated as runtime consumption |

---

## 2. Known False-Negative Reproduction: `case_13_false_negative_optional_prop_py`

- **Fixture Specs:** `GET /v1/rates` response `200` `application/json` removes optional property `carrier_code`.
- **Consumer (`rates_client.py`):**
  ```python
  def fetch_carrier() -> str:
      data = requests.get("/v1/rates").json()
      return data["carrier_code"]
  ```
- **Why v1.3 Failed:** `oasdiff 1.42.0` classifies `response-optional-property-removed` as `INFO` (`NON_BREAKING`), yielding `predicted_breaking=False` and `predicted_op_breaking_impact=False`.
- **v1.4 Resolution:** `response_analyzer.py` identifies `data` from `GET /v1/rates` and emits `ResponsePropertyUsage(property_path="carrier_code", access_kind=DICT_INDEX, nullability_handled=False, actually_consumed=True)`. `schema_compat.py` links this to `OPTIONAL_PROPERTY_REMOVED`, keeping `structurally_breaking=False` honest while setting `consumer_breaking=True` and `semantic_confidence=CONFIRMED`.

Across `TraceBench v1.4` (`all`, `n=72`), response usage precision and recall both measured **`7/7 (1.0000)`** (`95% CI [0.6457, 1.0000]`, marked inconclusive due to small response-focused sample count `n=7`).
