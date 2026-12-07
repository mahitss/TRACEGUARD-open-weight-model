# TRACEGUARD — MVP Requirements & Scope Boundaries (M001)

**Document ID:** TG-M001-07  
**Status:** M001 Architecture Proposal (Awaiting Approval)  
**Date:** 2026-12-07  

---

## 1. MVP Product Objective

- **`[Engineering recommendation]`** Deliver a focused, end-to-end **single-workspace API Evolution & Consumer Impact Auditor** that clearly separates **deterministic verification** from **AI-assisted reasoning**, never executes untrusted consumer repositories automatically, and validates suggested migration patches strictly inside an isolated offline sandbox.

---

## 2. MVP Workflow & Deterministic vs. AI Responsibility Boundary

| Step | Workflow Stage | Mechanism & Provenance | Output / Safety Contract |
|---|---|---|---|
| **1. Import Contracts** | Upload or provide `spec_v1` and `spec_v2` (OpenAPI 2.0 / 3.0 / 3.1 JSON or YAML), plus optional release notes / migration markdown and read-only consumer repository archive or pinned local directory. | **Deterministic** ingestion validator (size limits, YAML safe-loader, zero remote `$ref` auto-fetch). | Immutable versioned `AnalysisRun` + SHA-256 content hashes. |
| **2. Parse & Normalize** | Normalize Swagger 2.0 -> OAS 3.0 structure (or enforce OAS 3.x canonical schema), inline **local-only** `$ref`s with recursion/depth limits, normalize path parameter names positionally (`{id}` vs `{user_id}`), and mark external `$ref`s as unresolved gaps. | **Deterministic** parser (`prance`/`openapi-core` or canonical Python AST normalizer + `oasdiff`). | Canonical intermediate representation (`ContractIR`) + explicit parse warnings. |
| **3. Structural Diff** | Compare `spec_v1` and `spec_v2` to detect all syntactic additions, removals, type shifts, requiredness changes, enum reductions, and deprecations. | **Deterministic** (`oasdiff` CLI invoked with strict arguments/timeout, JSON output parsed into Pydantic models). | Structured `StructuralDelta[]` tagged strictly as `RULE_ERROR`, `RULE_WARN`, or `RULE_INFO`. |
| **4. Static Consumer Scan** | Parse consumer repository (MVP scope: **Python** `httpx`/`requests`/`fastapi-client` and **TypeScript/JavaScript** `fetch`/`axios` via **Tree-sitter AST**, NO execution) to locate API client call sites, endpoint URLs/templates, query params, payload keys, and response field accesses. | **Deterministic** static AST + symbol matcher (zero `eval`, zero `import` execution, zero subprocess builds of user code). | Grounded `ConsumerSite[]` (`file_path`, `start_line`, `end_line`, `matched_endpoint`, `accessed_fields[]`, `confidence`: `exact \| heuristic \| dynamic_unresolvable`). |
| **5. Semantic & Impact Reasoning** | Feed bounded slices (`StructuralDelta` + surrounding spec/changelog prose + matched `ConsumerSite` AST context) to the custom open-weight model (`Qwen/Qwen3.5-4B` LoRA served via local `vLLM`). | **AI-Generated (Probabilistic)** — strictly labeled `AI_INFERENCE` in UI & JSON. | Per-finding `SemanticAssessment`: `semantic_breaking_verdict`, `severity` (`critical\|high\|medium\|low\|none\|abstain`), `consumer_impact_prediction`, `cited_evidence_ids[]`, `rationale`, `confidence`. |
| **6. Evidence-Backed Report** | Render unified report separating **Verified Deterministic Facts** (left/top) from **AI Reasoning & Predicted Impact** (annotated with clickable links to exact OpenAPI JSONPaths and consumer `file:line` snippets). Flag unresolvable dynamic calls explicitly as `ABSTAIN / MANUAL_REVIEW`. | **Deterministic** citation verifier checks that every `file:line` and JSONPath cited by the model actually exists in the input artifacts; invalid citations trigger automatic downgrade to `UNVERIFIED_CITATION`. | Exportable JSON / Markdown / Interactive UI report. |
| **7. Migration Patch Proposal** | For impacted consumer sites with sufficient static context, model generates candidate unified diff (`git diff` format) updating endpoint paths, parameter names, request payloads, or response field accessors. | **AI-Generated (UNVALIDATED)** — clearly badged `UNVALIDATED_AI_PATCH`. | Unified diff preview + per-hunk explanation; **never auto-applied**. |
| **8. Isolated Patch Validation** | Optional user-triggered action: copy candidate patch + minimal consumer test scope into an **ephemeral, network-disabled, non-root, read-only-base container** with CPU/RAM/timeout caps; run syntax check (`ast.parse`/`tsc --noEmit`), linter/typecheck, and consumer unit/mock-contract tests (if provided). | **Deterministic Sandbox Execution** (explicit opt-in button, never automatic on upload). | `PatchValidationResult`: `PASS_SYNTAX`, `PASS_TYPECHECK`, `PASS_MOCK_TESTS`, `FAIL`, or `NOT_RUN_NO_TESTS`. **Never claims runtime safety against live production APIs.** |

---

## 3. Explicit Non-Goals (Out of Scope for MVP)

- **`[Engineering recommendation]`** To preserve feasibility within a hackathon timeline and prevent security/reliability bloat:
  1. **No multi-language consumer ASTs beyond Python & TypeScript/JS in MVP** (Go/Java/Rust consumers deferred to post-MVP).
  2. **No automatic GitHub PR auto-merging or write access to production repositories.**
  3. **No automatic execution of live external provider APIs or unisolated `npm install`/`pip install` on arbitrary uploaded repos.**
  4. **No full-repo multi-million-token brute-force prompting** — always slice deterministically to changed endpoints + matched AST spans.
  5. **No GraphQL / gRPC / AsyncAPI support in MVP** (OpenAPI 2.0 / 3.0 / 3.1 REST contracts only).
  6. **No multi-tenant SaaS billing, RBAC enterprise SSO, or Kubernetes microservices** — single modular monolith + local/self-hosted model server.

---

## 4. Acceptance Criteria for MVP Done (Future Milestones)

1. End-to-end deterministic diff + AST consumer scan runs with zero AI calls when model server is offline (graceful degradation).
2. Citation verifier achieves 100% rejection of hallucinated file paths / line numbers in UI reports.
3. Custom Adaption-trained `Qwen/Qwen3.5-4B` checkpoint demonstrably outperforms base `Qwen/Qwen3.5-4B` on held-out `TraceBench` API families (or failure is documented honestly).
4. Zero untrusted code execution outside explicit user-triggered, network-disabled sandbox validation.
