# TRACEGUARD M003.5.1 — Level-C Artifact Authenticity Architecture (`H-01`)

**Milestone:** M003.5.1  
**Branch:** `fix/m003-5-1-level-c-artifact-authenticity`  
**Base (`origin/main`):** `277e631cd2b4e7f511b64479f3d61f41fd2be3f8`  
**Status:** Implemented (Deterministic Only; NO-GO on training)  
**Cost Spent:** ₹0

---

## 1. Trust Gap Closed (`H-01`)

Independent review of M003.5 identified a critical authenticity gap in `packages/dataset/level_c_verifier.py`: passing raw `artifact_bytes` whose locally computed SHA-256 matched `candidate.failure_artifact_sha256` allowed `verify_level_c_breakage()` to mark an artifact as accessible and causally linked without verifying that the excerpt came from an authentic upstream GitHub issue or GitHub Actions workflow run response. A self-consistent hash on locally supplied text does not prove external provenance.

M003.5.1 closes this gap across:
- `packages/domain/models.py`: added `ArtifactAuthenticityStatus`, `LevelCArtifactProvenance`, and `CausalEvidenceReference`, and extended `LevelCBreakageCandidate` and `LevelCBreakageVerificationResult`.
- `packages/dataset/github_client.py`: added `GitHubHttpStatusError` and `ResilientGitHubClient.get_raw_bytes_and_json()` with explicit `follow_redirects=False` allowlist checks (`UNTRUSTED_REDIRECT` on `301`/`302`/`303`/`307`/`308` targeting untrusted hosts) and `max_blob_bytes` size enforcement (`SOURCE_BLOB_TOO_LARGE`).
- `packages/dataset/level_c_auth.py`: added GitHub issue/comment and CI run authenticators and integrity-sidecar offline archive cache read/write helpers.
- `packages/dataset/level_c_verifier.py`: updated `_evaluate_artifact_authenticity()` and `verify_level_c_breakage()` so local text/bytes alone always evaluate to `ArtifactAuthenticityStatus.UNAUTHENTICATED`.

---

## 2. Explicit Authenticity States

`ArtifactAuthenticityStatus` defines five explicit states:

| Status | Meaning | Eligible for `VERIFIED_LEVEL_C` |
|---|---|---|
| `AUTHENTICATED` | Canonical upstream GitHub REST API HTTP 200 payload retrieved (live or sidecar-verified offline archive), repo/issue/run/commit identity matches, raw & extracted SHA-256 verified, and excerpt verified inside retrieved bytes | Yes |
| `AUTHENTICATED_WITH_LIMITATIONS` | Upstream response authenticated with explicit scope caveats | No |
| `UNAUTHENTICATED` | Local-only text/hash (`retrieval_method="local_text_only"`), non-canonical URL, HTTP 403, or missing API structure | No |
| `UNAVAILABLE` | Offline cache absent under `offline_only=True`, HTTP 404, rate limit, or network failure | No |
| `CONTRADICTORY` | Repo/issue number/head commit mismatch, missing target comment ID, excerpt absent from retrieved API payload, corrupt `.raw.json`/`.meta.json`, untrusted redirect, malformed JSON, or size violation | No |

### Pydantic Model Enforcement

`LevelCArtifactProvenance` enforces an `@model_validator(mode="after")` rejecting any attempt to construct an `AUTHENTICATED` or `AUTHENTICATED_WITH_LIMITATIONS` record when:
- `retrieval_method == "local_text_only"`
- `http_status != 200`
- any of `raw_response_sha256`, `canonical_extracted_content_sha256`, `excerpt_sha256` is not 64 lowercase hex characters
- `canonical_api_url` does not start with `https://api.github.com/`
- `immutable_artifact_identity` or `content_range_or_comment_id` is blank
- `excerpt_verified_in_retrieved_bytes` is `False`

---

## 3. GitHub Issue & CI Artifact Authentication Flow

1. **GitHub Issues (`authenticate_github_issue_artifact`)**:
   - Parses canonical URLs via `parse_github_issue_url()` (`https://github.com/<owner>/<repo>/issues/<n>[#issuecomment-<id>]`).
   - Rejects repo mismatches (`url_repo != expected_repo` -> `CONTRADICTORY`).
   - Fetches `repos/{url_repo}/issues/{issue_number}` and, when `comments > 0` or a comment fragment is cited, `repos/{url_repo}/issues/{issue_number}/comments?per_page=50`.
   - Verifies returned `issue_obj["number"]`, `issue_obj["html_url"]`, and `issue_obj["repository_url"]`.
   - Checks `_excerpt_contained_in_source()` against `{title}\n\n{body}` or the targeted comment `body` (rejecting excerpts under 8 characters).
   - Writes `.raw.json`, `.comments.json`, and integrity sidecar `.meta.json` via `write_level_c_authenticated_cache()`.
2. **Offline Replay (`load_level_c_authenticated_cache`)**:
   - Verifies SHA-256 of `.raw.json` and `.comments.json` against `.meta.json`, checks matching `repository_identity` and `artifact_url`, rejects `local_text_only`, and requires `http_status == 200`.
3. **GitHub Actions CI Runs (`authenticate_github_ci_artifact`)**:
   - Parses canonical URLs (`https://github.com/<owner>/<repo>/actions/runs/<run_id>[/job[s]/<job_id>]`).
   - Verifies returned `run_obj["id"]`, `run_obj["repository"]["full_name"]`, `run_obj["head_sha"]` against `claimed_commit` when provided, and job excerpt containment.
