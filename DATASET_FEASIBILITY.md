# TRACEGUARD — Dataset Feasibility Audit & Acquisition Plan (M001)

**Document ID:** TG-M001-04  
**Status:** M001 Research Deliverable  
**Date:** 2026-12-07  

---

## 1. Audit of the Routebase OpenAPI Corpus (`routebase-dev/openapi-corpus-study`)

- **`[Verified fact]`** **Repository & Purpose:** `https://github.com/routebase-dev/openapi-corpus-study` is companion research data for Routebase's September 24, 2026 study (*"Three Years Later: What Happened to 1,927 Public API Specs"*) ([GitHub Repo](https://github.com/routebase-dev/openapi-corpus-study), [Routebase Blog](https://routebase.dev/blog/public-api-specs-three-years-later/)).
- **`[Verified fact]`** **Exact Contents & Schema (Directly Inspected):**
  - Repository total size is ~3 MB (`2,996 KB` via GitHub API) and contains `README.md`, `LICENSE`, `aggregate.py`, `tables/tables-2026-09-14.md`, and three gzipped JSONL feature files:
    - `data/snapshot.jsonl.gz`: **2,523 rows** (preferred 2023 specs from `APIs-guru/openapi-directory`, commit `f04b8d0bcd39c52e1cf3ad7a5fe744709832ae49`).
    - `data/history.jsonl.gz`: **106,083 rows** (consecutive commit pairs per spec file across 2015–2024 in `APIs-guru/openapi-directory`).
    - `data/refetch.jsonl.gz`: **1,927 rows** (origin URL re-fetches on 2026-09-14 vs. 2023 snapshot).
  - **CRITICAL FINDING:** As documented in `README.md` and verified in raw JSONL records, every provider is replaced by a pseudonym (`p0001`…) and **every key, path, URL, commit hash, version string, and parser message was stripped** ([README.md](https://github.com/routebase-dev/openapi-corpus-study/blob/main/README.md)).
- **`[Verified fact]`** **License:** Data and tables in `routebase-dev/openapi-corpus-study` are **CC BY 4.0**; `aggregate.py` is **MIT** ([README.md](https://github.com/routebase-dev/openapi-corpus-study/blob/main/README.md), [LICENSE](https://github.com/routebase-dev/openapi-corpus-study/blob/main/LICENSE)).
- **`[Engineering recommendation]`** **Usability Verdict for Routebase Repo:** **NOT usable as raw text/spec training data** because it contains zero OpenAPI YAML/JSON payloads, zero endpoint/schema strings, and zero consumer repositories. It **IS** directly usable as an empirical calibration reference (breaking-change rule frequencies, SemVer failure rates, provider-skew benchmarks).

---

## 2. Audit of Underlying `APIs-guru/openapi-directory` & Public Spec Corpora

- **`[Verified fact]`** **Availability & Scale:** `https://github.com/APIs-guru/openapi-directory` (`~784 MB` repo size, live `https://api.apis.guru/v2/list.json` reporting **2,529 APIs** on 2026-12-07) holds OpenAPI 2.0/3.0/3.1 specs and full Git commit history (`106,083` consecutive commit pairs from 2015–2024; spec update automation stopped changing specs on **2023-04-21**) ([APIs-guru GitHub](https://github.com/APIs-guru/openapi-directory), [Routebase README](https://github.com/routebase-dev/openapi-corpus-study/blob/main/README.md)).
- **`[Verified fact]`** **Quality & Usable Version-Pair Realities:**
  - Out of 106,083 consecutive commit pairs in `APIs-guru/openapi-directory`: **69,697 (65.7%)** parse on both sides, **67,883** are comparable without external `$ref`s, **18,127 (26.7%)** contain structural contract edits, and **5,576 (30.8% of structural changes)** have breaking changes ([Tables 2026-09-14](https://github.com/routebase-dev/openapi-corpus-study/blob/main/tables/tables-2026-09-14.md)).
  - **Layout Artifact:** `APIs.guru` puts each declared version in its own subfolder, so 99.7% of commit pairs share the exact same `info.version` string (in-place edits rather than formal version-to-version migrations). Cross-version directory pairs (e.g., `v1` vs. `v2` folders of the same API) must also be harvested explicitly!
  - **External `$ref` Failures:** 345 of 838 parseable 2026 re-fetch pairs (41.2%) had external `$ref` dependencies that break single-file diffs ([Tables 2026-09-14](https://github.com/routebase-dev/openapi-corpus-study/blob/main/tables/tables-2026-09-14.md)).
- **`[Verified fact]`** **License & Legal Redistribution Risk (CRITICAL):**
  - `APIs-guru/openapi-directory` README states: *"All API definitions contributed to project by authors are covered by the CC0 1.0 license. All API definitions acquired from public sources under the Fair use principle."* ([APIs-guru README](https://github.com/APIs-guru/openapi-directory/blob/main/README.md)).
  - Direct audit of live `https://api.apis.guru/v2/list.json` (2,529 APIs) shows:
    - **`NONE` (no declared `info.license`):** **1,643 specs (65.0%)**
    - `Apache 2.0` / `Apache 2.0 License`: **382 specs**
    - `Creative Commons Attribution 3.0`: **285 specs** (primarily `googleapis.com`)
    - `MIT` / `The MIT License (MIT)`: **58 specs**
    - Custom/proprietary licenses (`eBay API License Agreement`, `Interzoid license`, etc.): **remaining specs**
  - **Verdict:** Redistributing raw third-party OpenAPI specs marked `NONE` or proprietary/fair-use inside a public Hugging Face dataset creates **copyright/redistribution liability**. Public HF datasets MUST restrict raw spec payloads to verified permissive licenses (`CC0-1.0`, `MIT`, `Apache-2.0`, `CC-BY-*`) OR publish deterministic fetch manifests (commit SHAs/URLs + diff metadata) for non-permissive entries.
- **`[Verified fact]`** **Severe Provider Skew & Data Leakage Risk:**
  - Live `list.json` version counts confirm Routebase's mega-provider warning: **`azure.com` (1,829 versions)**, **`googleapis.com` (464)**, **`amazonaws.com` (286)**, and **`apisetu.gov.in` (181)** dominate the corpus (over half of all specs across 676 providers).
  - Any naive random train/test split across commit pairs will leak provider conventions, shared schema definitions, and identical API templates between train and test.

---

## 3. Provenance of Breaking Labels & Missing Consumer-Impact Ground Truth

- **`[Verified fact]`** **Existing Labels:** Breaking-change labels in Routebase's dataset are **tool-generated** from Routebase's internal parser and rule set—not human-verified consumer outage reports ([Routebase README](https://github.com/routebase-dev/openapi-corpus-study/blob/main/README.md)).
- **`[Verified fact]`** **Zero Consumer Repos in APIs.guru / Routebase:** Neither `routebase-dev/openapi-corpus-study` nor `APIs-guru/openapi-directory` contains downstream client repositories, SDK call sites, or runtime failure logs. **Large spec corpora do NOT automatically provide consumer-impact ground truth.**

---

## 4. Permissively Licensed Spec + Consumer Repository Pairs (Feasible Ground Truth!)

Direct GitHub API verification confirms several actively maintained, **permissively licensed** OpenAPI specification repositories with rich version histories **paired with official open-source SDK/consumer repositories**:

| API Family | OpenAPI Spec Repo & License | Version History Verified | Official / Consumer Repo & License | Ground Truth Potential |
|---|---|---|---|---|
| **Stripe** | [`stripe/openapi`](https://github.com/stripe/openapi) (`MIT`) | 100+ tagged releases (`v2603`, `v2602`, …) | [`stripe/stripe-python`](https://github.com/stripe/stripe-python) (`MIT`), OSS Stripe clients | High — explicit date-versioned spec tags + rich SDK/consumer usage. |
| **GitHub REST** | [`github/rest-api-description`](https://github.com/github/rest-api-description) (`MIT`) | 18+ tagged releases (`v1.1.2`–`v2.1.0`) + full git commits | [`octokit/octokit.js`](https://github.com/octokit/octokit.js) (`MIT`), OSS GitHub API clients | High — massive real-world OSS consumer base across Python/TS. |
| **Twilio** | [`twilio/twilio-oai`](https://github.com/twilio/twilio-oai) (`MIT`) | 100+ tagged releases (up to `2.12.0`) | [`twilio/twilio-python`](https://github.com/twilio/twilio-python) (`MIT`) | High — multi-service specs + typed Python SDK & callers. |
| **DigitalOcean** | [`digitalocean/openapi`](https://github.com/digitalocean/openapi) (`Apache-2.0`) | Continuous git commits on `main` | Open-source `digitalocean/pydo` (`Apache-2.0`) & Terraform/CLI clients | Medium-High — clean Apache-2.0 specs + consumers. |
| **Kubernetes** | [`kubernetes/kubernetes`](https://github.com/kubernetes/kubernetes) (`Apache-2.0`) | Multi-year `v1.x` OpenAPI specs | Python/Go Kubernetes OSS clients (`Apache-2.0`) | Medium — huge schemas requiring aggressive chunking/sub-spec slicing. |

- **`[Unverified assumption]`** Mining arbitrary third-party GitHub consumer repos using these APIs requires checking per-repo permissive licenses (`MIT`/`Apache-2.0`/`BSD`) and filtering out autogenerated SDK boilerplate vs. genuine application call sites; exact usable yield (e.g., how many non-trivial consumer call sites break per historical spec release) will be measured empirically in M002.

---

## 5. Realistic Multi-Tier Dataset Acquisition Plan

1. **Tier A — Structural & Semantic Diff Corpus (Training Diversity + Pre-Alignment, Permissive Only):**
   - Harvest `APIs-guru/openapi-directory` git pairs **filtered to verifiable `CC0-1.0` / `Apache-2.0` / `MIT` / `CC-BY` specs**, PLUS multi-version pairs from `stripe/openapi`, `github/rest-api-description`, `twilio/twilio-oai`, and `digitalocean/openapi`.
   - Cap mega-providers (`<= 50` pairs per provider) and enforce strict **`api_family_id` grouping**.
   - Run `oasdiff` + normalization deterministically to generate verified structural diffs, and ingest matching release-note/changelog docs through **Adaption Forge** (unstructured document extraction) to capture semantic/behavioral changes.
2. **Tier B — Consumer-Impact & Migration Patch Corpus (Gold Ground Truth):**
   - Pair versioned spec diffs ($S_{v1}, S_{v2}$) from MIT/Apache-2.0 APIs with real OSS Python/TypeScript consumer code slices (and controlled minimal reproducible client test suites built against v1 vs. v2 OpenAPI contracts).
   - **Execution-Verified Labels (in isolated sandbox):** A consumer snippet's breakage label is verified by running an isolated v1 contract/mock test (must PASS) vs. v2 contract/mock test (FAILS -> confirmed break; PASSES -> non-breaking for this consumer). A gold migration patch must pass syntax/type checks AND pass the v2 test suite!
   - Include **Abstention Negatives**: examples with incomplete dynamic URL construction, obfuscated wrappers, or missing consumer context where ground truth is `ABSTAIN` (`INSUFFICIENT_EVIDENCE`).
3. **Dataset Verdict:** **FEASIBLE WITH SCOPED RE-DESIGN.** Routebase's repo alone is *not* viable as raw training data, and APIs.guru lacks consumer repos and clean blanket redistribution rights. Combining license-filtered APIs.guru + permissive versioned OpenAPI/SDK ecosystems (`stripe`, `github`, `twilio`, `digitalocean`) + execution-verified sandbox consumer fixtures provides a legally redistributable, scientifically sound, leakage-free acquisition path.
