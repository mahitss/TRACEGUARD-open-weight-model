# TRACEGUARD — M003.3 Operation Identity Specification (`H-01`, `H-03`)

**Milestone:** M003.3  
**Primary Implementations:**  
- [models.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/packages/domain/models.py#L129-L199) (`OperationIdentity`, `SUPPORTED_HTTP_METHODS`)  
- [normalizer.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/packages/contracts/normalizer.py#L43-L148) (`normalize_http_method`, `normalize_exact_path`, `is_placeholder_only_path`, `extract_spec_server_base_paths`, `build_operation_identity`, `match_operation_paths`)  
- [parser.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/packages/contracts/parser.py#L120-L141) (`SpecDocument.operations`)  
- [mapper.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/packages/diff_engine/mapper.py#L16-L86) (`ContractChange` operation mapping)

---

## 1. Canonical Operation Identity Model (`OperationIdentity`)

Every concrete OpenAPI HTTP operation in TRACEGUARD is uniquely identified as:

`(HTTP_METHOD, normalized_path)` where `canonical_key = f"{method} {normalized_path}"`.

| Field | Rule & Validation | Examples |
| --- | --- | --- |
| `method` | Stripped, uppercased, must be in `SUPPORTED_HTTP_METHODS` (`GET`, `POST`, `PUT`, `DELETE`, `PATCH`, `HEAD`, `OPTIONS`, `TRACE`). Rejects `""`, `"SDK_CALL"`, `"BREW"`, `"CONNECT"`, dynamic strings | `"get"` -> `"GET"` |
| `path` | Trimmed, query (`?`) & fragment (`#`) removed, duplicate slashes collapsed (`//` -> `/`), trailing `/` removed (except root `/`). Must start with `/` and contain no whitespace or balanced-brace violations | `"/v1/users/{id}/?x=1"` -> `"/v1/users/{id}"` |
| `normalized_path` | Positional path-parameter canonicalization via `normalize_path_template`: sequential `{param_1}`, `{param_2}`, ... replacing parameter variable names | `"/v1/users/{userId}"` -> `"/v1/users/{param_1}"` |
| Placeholder-only rejection | Rejects paths whose every segment is a brace parameter (`is_placeholder_only_path`), e.g. `"/{endpoint}"`, or `"<dynamic>"` | `"/{id}"` -> `ValueError` |

---

## 2. Parameter Normalization & Route Equivalence Rules

1. **Same Method, Same Positional Parameter Names (`{id}` vs `{userId}`):**  
   `GET /v1/users/{id}` and `GET /v1/users/{userId}` both normalize to `"GET /v1/users/{param_1}"` and are **equivalent** because both OpenAPI parameter segments occur at the identical path segment index (`H-01`: parameterized template alignment).
2. **Concrete Literal Segment vs Parameterized OpenAPI Template:**  
   In `_segments_compatible(norm_spec, norm_cons)`, parameterized OpenAPI segment `{param_k}` (`_FULL_PLACEHOLDER_SEG_RE`) matches a concrete consumer segment (e.g., `/v1/users/42`), **whereas** a static literal OpenAPI segment (`profile`, `legacy_usage`) **never** matches a consumer placeholder `{param_k}` (`f"/v1/users/{kind}"` cannot falsely confirm `/v1/users/profile`).
3. **Collection vs Item Paths:**  
   `/v1/users` (1 segment) and `/v1/users/{param_1}` (2 segments) never equate (`match_operation_paths -> "NONE"`).
4. **OpenAPI Server Base-Path Resolution:**  
   `extract_spec_server_base_paths()` extracts non-root static prefixes explicitly declared in `spec["servers"][].url` (e.g., `https://discord.com/api/v10` -> `"/api/v10"`). When declared in the contract, `match_operation_paths()` strips that exact prefix to recognize `SERVER_PREFIX_EXACT` (e.g., Discord consumers calling `/api/v10/channels/{channelId}/messages` against spec path `/channels/{channel_id}/messages`). Undeclared prefixes remain at most `SUFFIX_POSSIBLE`.
5. **Different Methods at Identical Path:**  
   `GET /v1/users` and `POST /v1/users` never match (`match_operation_paths` returns `"NONE"` immediately).

---

## 3. Contract Diff Operation Retention (`H-03`)

`map_oasdiff_changes()` retains on every `ContractChange`:
- `path`, `normalized_path`, `operation_identity` (`OperationIdentity | None`),
- `operation_change_kind`: `"REMOVED"` (`api-path-removed*` / `operation-removed`), `"ADDED"` (`endpoint-added` / `new-endpoint` / `api-added`), `"MODIFIED"` (operation-scoped structural changes), `"MOVED"` (explicit only), or `"NON_OPERATION"` (global/components/info rules).
- `new_operation_identity` always remains `None` during structural diffing; TRACEGUARD **never** infers a replacement mapping from co-occurring removed + added operations without explicit verified Level-D evidence.
