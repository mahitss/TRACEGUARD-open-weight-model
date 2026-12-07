# TRACEGUARD — Problem Validation (M001)

**Document ID:** TG-M001-02  
**Status:** M001 Research Deliverable  
**Date:** 2026-12-07  

---

## 1. Defining API Evolution & Backward Compatibility

- **`[Research finding]`** **API Evolution:** Web APIs evolve over time through additions, modifications, deprecations, and removals across endpoints, HTTP methods, path/query/header parameters, authentication requirements, request/response schemas, status codes, and semantic invariants ([Di Lauro, Serbout & Pautasso, ECSA 2022](https://doi.org/10.1007/978-3-031-16697-6_3), [Yasmin, Tian & Yang, ICSME 2020](https://arxiv.org/abs/2008.12808)).
- **`[Verified fact]`** **Syntactic / Wire Backward Compatibility:** A contract revision $V_2$ is backward-compatible with $V_1$ if every valid request under $V_1$ remains accepted and produces responses conforming to $V_1$ expectations (or additive extensions ignored by tolerant readers) without breaking existing clients ([oasdiff Breaking Changes](https://www.oasdiff.com/docs/breaking-changes)).
- **`[Research finding]`** **Semantic & Behavioral Compatibility (Hyrum's Law):** Beyond syntactic schemas, clients depend on *observable runtime behavior*—numeric units (cents vs. dollars), timestamp formats/timezones, sorting/pagination defaults, idempotency semantics, null-vs-omitted conventions, rate-limit headers, and error codes—even when not formally encoded in JSON Schema.
- **`[Research finding]`** **Empirical Reality of Broken Versioning Contracts:**
  - In Routebase's 2026 longitudinal study of `APIs-guru/openapi-directory` ([Routebase Blog](https://routebase.dev/blog/public-api-specs-three-years-later/), [Tables 2026-09-14](https://github.com/routebase-dev/openapi-corpus-study/blob/main/tables/tables-2026-09-14.md)):
    - **Measurement A (2023 Snapshot, 2,523 specs / 676 providers):** Only 31.8% of specs use `x.y.z` SemVer in `info.version`; only 47.6% define even one `4xx` error response; only 4.5% declare even one `deprecated` endpoint.
    - **Measurement B (Git History 2015–2024, 106,083 commit pairs, 67,883 consumer-comparable):** 44.1% (29,940) changed noticeably, 26.7% (18,127) changed structurally, and **30.8% (5,576)** of structural changes introduced at least one breaking change *within the same published version path*.
    - **Measurement C (2026 Re-fetch of 1,927 origin URLs):** 63.8% (1,230) still answered HTTP 200 (27.0% returned 404/410); across 493 standalone consumer-comparable pairs, **48.9% (241)** changed structurally, **66.8% (161)** of changed contracts contained breaking changes, and **88.8% (143/161)** shipped without a major version bump (**53.4% / 86/161** kept `info.version` identical, and 15 downgraded version numbers).
  - Top breaking change classes in Measurement C: `endpoint-removed` (45.3%), `response-field-removed` (44.1%), `param-removed` (36.6%), `response-type-changed` (36.0%), `required-request-body-field-added` (17.4%), `endpoint-path-changed` (15.5%) ([Tables 2026-09-14](https://github.com/routebase-dev/openapi-corpus-study/blob/main/tables/tables-2026-09-14.md)).
  - In Yasmin et al. (2020) using RADA on 2,224 APIs.guru specs (1,368 APIs), deprecation-removal discipline was widely inconsistent—many operations were removed without prior deprecation tags, and replacement migration pointers were frequently missing ([arXiv:2008.12808](https://arxiv.org/abs/2008.12808)).

---

## 2. Existing API Breaking-Change Detection Tools

- **`[Verified fact]`** Production-grade deterministic OpenAPI diff tools already exist:
  - **`oasdiff`** (`Apache-2.0`, Go): Implements **796** syntactic/structural checks across **10** OpenAPI areas (**365 `error`**, **24 `warn`**, **407 `info`**) with CLI, Go library, GitHub Action, and hosted PR review ([oasdiff GitHub](https://github.com/oasdiff/oasdiff), [oasdiff Breaking Changes](https://www.oasdiff.com/docs/breaking-changes)).
  - **`pb33f/openapi-changes`** (`Apache-2.0`, Go/`libopenapi`): Structural DOM/AST change detection across Git history and OpenAPI/Swagger versions ([pb33f.io](https://pb33f.io/openapi-changes/), [GitHub](https://github.com/pb33f/openapi-changes)).
  - **`OpenAPITools/openapi-diff`** (`Apache-2.0`, Java) and **`Azure/openapi-diff`** (`MIT`): Spec-to-spec structural diff utilities ([OpenAPITools/openapi-diff](https://github.com/OpenAPITools/openapi-diff), [Azure/openapi-diff](https://github.com/Azure/openapi-diff)).
  - **`Optic`** (`opticdev/optic`, `MIT`): Historically major OpenAPI diff/lint tool, **archived read-only on GitHub (last pushed January 2026)** ([opticdev/optic](https://github.com/opticdev/optic)).
  - **Adjacent contract paradigms:** **`Buf`** (`Apache-2.0`) enforces deterministic breaking-change rules for Protobuf/gRPC ([Buf Docs](https://buf.build/docs/breaking/overview/)); **`Pact`** performs consumer-driven contract verification using recorded runtime consumer interactions ([Pact Docs](https://docs.pact.io/)).

---

## 3. Structural Limitations of Pure OpenAPI Diffing

- **`[Verified fact]`** Even `oasdiff` explicitly acknowledges its limits in its own documentation:
  - *"oasdiff judges a change against the API contract your OpenAPI definition declares, not against what a particular server happens to accept"* ([oasdiff Breaking Changes](https://www.oasdiff.com/docs/breaking-changes)).
  - `WARN`-level checks exist specifically for *"potential breaking changes which cannot be confirmed programmatically"* from the spec alone ([oasdiff CHECKS.md](https://github.com/oasdiff/oasdiff/blob/main/docs/CHECKS.md)).
- **`[Research finding]`** **Five Fundamental Failure Modes of Structural-Only Diffing:**
  1. **Blind to Prose & Semantic Breaks:** Changing `"amount in cents"` to `"amount in USD"` in a field description, changing default sort order, altering pagination cursor TTL, or tightening OAuth scope semantics leaves the JSON Schema AST unchanged (`INFO` or `no diff`), yet breaks consumers silently.
  2. **Zero Consumer Context (Alert Fatigue vs. Blind Spots):** Structural diffing flags breaking changes uniformly across 200 endpoints even if a consumer calls only 2 endpoints and reads 3 response fields—causing teams to ignore noisy warnings until a critical integration breaks.
  3. **Polymorphism, `$ref`, and Specification Quality Gaps:** External `$ref` chains forced Routebase to exclude **345 of 838** parseable re-fetch pairs (41.2%) from consumer-view comparison ([Tables 2026-09-14](https://github.com/routebase-dev/openapi-corpus-study/blob/main/tables/tables-2026-09-14.md)). Complex `oneOf`/`anyOf`/`allOf`/discriminator refactorings also produce noisy false positives or missed compatibility breaks.
  4. **Silent Server/Contract Drift:** Many specs omit `4xx` error schemas (52.4% of APIs.guru specs lack any `4xx` definition) or omit required properties (`73.7%` of schemas lack a `required` list) ([Tables 2026-09-14](https://github.com/routebase-dev/openapi-corpus-study/blob/main/tables/tables-2026-09-14.md)).
  5. **No Migration Actionability:** Diff tools emit lists of rule IDs (e.g., `response-property-removed`), leaving downstream engineers to manually locate every affected call site, wrapper, DTO, and test across repositories and write migration patches.

---

## 4. Consumer-Level Impact Analysis & Research Gap

- **`[Research finding]`** **Consumer-Level Impact Analysis** bridges producer contract deltas and downstream client codebases (HTTP wrappers, generated SDKs, JSON deserialization models, query builders, and tests):
  - **Runtime Contract Testing (e.g., Pact):** Accurately detects consumer contract mismatches for HTTP tests consumers explicitly write, but requires Pact broker infrastructure and active test instrumentation by every consumer team ([Pact Docs](https://docs.pact.io/)).
  - **Static Source-Level Consumer Impact Analysis:** Parses client code (AST/symbol resolution) to locate endpoint paths, HTTP verbs, headers, request payloads, and accessed response fields, mapping deterministic spec deltas to exact `file:line` call sites without executing untrusted consumer code.
- **`[Engineering recommendation]`** **Specific Research Gap TRACEGUARD Addresses:**
  - *Existing deterministic diff tools* capture syntactic deltas well (high syntactic precision), **but** lack semantic interpretation and consumer call-site grounding.
  - *General-purpose frontier LLMs* can read specs and code, **but** hallucinate breaking rules on large OpenAPI YAML files, fabricate nonexistent consumer references when context is partial, and cannot run locally/privately at low latency on enterprise repositories.
  - **TRACEGUARD's Gap:** Combining **deterministic OpenAPI diffing + deterministic static AST consumer mapping** as hard grounding evidence, then post-training a **compact open-weight model (`Qwen/Qwen3.5-4B` via Adaption)** specifically to:
    1. Adjudicate semantic & `WARN`-level breaking changes using spec prose/changelogs + structural context.
    2. Predict concrete downstream consumer impact and **abstain** (`INSUFFICIENT_EVIDENCE`) when static consumer evidence is incomplete or dynamic.
    3. Synthesize evidence-cited migration patches validated inside an isolated execution sandbox.
