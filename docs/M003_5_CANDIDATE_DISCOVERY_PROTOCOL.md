# M003.5 Bounded Candidate Discovery Protocol

Implemented in `packages/dataset/candidate_discovery.py` and `packages/dataset/github_client.py` (CLI: `scripts/mine_m003_5_evidence.py`).

## 1. Zero-Token Resilience & Bounded Acquisition

- **Token-optional execution**: `ResilientGitHubClient` works with `allow_gh_cli_token=True` when run interactively by a developer or **completely unauthenticated** without any secret/token required in CI.
- **Rate-limit safe-stop (`GitHubRateLimitError`)**: Checks `X-RateLimit-Remaining`, HTTP `403`/`429`, and exponential backoff; halts cleanly (`rate_limited_stopped=True`) and serializes partial discovery ledgers rather than looping or failing closed mid-sweep.
- **Strict request & candidate caps**: `max_candidates_total` and `per_query_limit` prevent broad uncurated scraping.

## 2. Fail-Closed Licensing, Fork & Provenance Gates

For every discovered commit/issue candidate, `verify_consumer_repo_license_and_origin()` in `packages/dataset/registry.py` enforces:

1. **Fork exclusion**: Any repository with `fork=True` is immediately marked `REJECTED_FORK_OR_MIRROR`.
2. **SPDX allowlist**: Only explicitly verified permissive licenses pass; `MISSING`, `NOASSERTION`, copyleft (`GPL-*`, `AGPL-*`), or unrecognized licenses are rejected as `REJECTED_LICENSE`.
3. **Commit & file diff completeness**: Candidates lacking a verifiable modified source path in `.py`, `.js`, or `.ts` or lacking a parent commit SHA are recorded honestly as `DOWNGRADED_UNCERTAIN`.
4. **Secret/token scrubbing**: Exception formatting and artifact excerpts pass through `scan_and_redact_secrets` so tokens (`ghp_*`, `Authorization: Bearer ...`) never persist in logs or discovery JSON.

## 3. Bounded Online Run Ledger (`data/manifests/discovery_candidates_v1_5.json`)

Executed via `uv run python scripts/mine_m003_5_evidence.py --online --max-candidates 35`:

- `total_candidates_discovered`: `15` (`requests_total = 35`, `rate_limited_stopped = false`)
- `ACCEPTED` (`1`): `floweralicee/animclaw_desktop` (`MIT`, commit `4e5c8d78c439793c305bbb00923c4ec675616d3f` migrating `apps/web/lib/usage.ts`, admitted into full strict Level-D audit).
- `DOWNGRADED_UNCERTAIN` (`7`): Candidates lacking clean source diffs or complete causal issue metadata (e.g., `MakFly/stripe-cashier-bundle`, `bascikdev/bascik#354`).
- `REJECTED_FORK_OR_MIRROR` (`1`): Forked repository automatically excluded.
- `REJECTED_LICENSE` (`6`): Repositories with `MISSING` / non-allowlisted SPDX licenses (`nairdrie/keystoneweb`, `basezero-projects/whisker-gateway`, `benjyb1/HousePost`, `JibrilMohamud/cove`, etc.) rejected fail-closed.
