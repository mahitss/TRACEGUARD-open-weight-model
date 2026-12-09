# M003.4 Deterministic Schema Compatibility Model (`H-03`)

**Implementation Module:** `packages/diff_engine/schema_compat.py`  
**Domain Models:** `packages/domain/models.py::SchemaCompatibilityAssessment`, `SchemaCompatibilityKind`

---

## 1. Structural vs. Consumer-Specific Separation

`SchemaCompatibilityAssessment` stores two independent boolean dimensions:
- `structurally_breaking`: Whether the OpenAPI contract change violates general provider-consumer backward compatibility invariants.
- `consumer_breaking`: Whether the statically observed consumer implementation is actually exposed to runtime failure from that change.

| Scenario | `structurally_breaking` | `consumer_breaking` | `consumer_impact_status` |
|---|---|---|---|
| Optional response prop removed, consumer uses `data["carrier_code"]` (`case_13`) | `False` | `True` | `CONFIRMED` |
| Optional response prop removed, consumer uses `payload?.code` (`v14_case_03`) | `False` | `False` | `NO_IMPACT` |
| Optional request field made required, consumer supplies `"currency": "USD"` (`v14_case_05`) | `True` | `False` | `NO_IMPACT` |
| Optional request field made required, closed static payload omits it (`v14_case_10`) | `True` | `True` | `CONFIRMED` |
| Removed request enum literal `"legacy"` sent statically (`v14_case_06`) | `True` | `True` | `CONFIRMED` |
| Response property changed, consumer accesses dynamically `response[key]` | Depends on rule | `False` | `UNCERTAIN` |

---

## 2. Covered `SchemaCompatibilityKind` Categories

All 22 taxonomy values (covering every required H-03 category) are implemented across `classify_oasdiff_rule(...)`, `assess_change_compatibility(...)`, and `analyze_direct_schema_pair(...)`:
1. `REQUIRED_PROPERTY_REMOVED`
2. `OPTIONAL_PROPERTY_REMOVED`
3. `OPTIONAL_PROPERTY_MADE_REQUIRED`
4. `REQUIRED_PROPERTY_MADE_OPTIONAL`
5. `PROPERTY_TYPE_WIDENED`
6. `PROPERTY_TYPE_NARROWED`
7. `ENUM_VALUES_REMOVED`
8. `ENUM_VALUES_ADDED`
9. `ONE_OF_CHANGED`
10. `ANY_OF_CHANGED`
11. `ALL_OF_CHANGED`
12. `REQUEST_PARAM_REQUIREDNESS_CHANGED`
13. `REQUEST_PARAM_LOCATION_CHANGED`
14. `REQUEST_BODY_REQUIREDNESS_CHANGED`
15. `RESPONSE_PROPERTY_TYPE_CHANGED`
16. `RESPONSE_PROPERTY_REMOVED`
17. `RESPONSE_STATUS_REMOVED`
18. `AUTH_REQUIREMENT_CHANGED`
19. `REFERENCED_SCHEMA_CHANGED`
20. `NULLABLE_CHANGED`
21. `ARRAY_ITEM_TYPE_CHANGED`
22. `ADDITIONAL_PROPERTIES_CHANGED` (plus `OTHER_STRUCTURAL`)

## 3. Bounded Local `$ref` Dereferencing

`resolve_local_schema_ref` resolves only `#/...` JSON pointers inside the loaded specification up to `settings.max_schema_ref_depth` (default `32`), maintaining `_seen_refs: frozenset[str]` to fail closed on cyclic `$ref` loops and rejecting external (`http://`, `https://`, cross-file) `$ref`s without network access.
