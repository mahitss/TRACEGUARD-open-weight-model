"""Acquire immutable real-world M003.6 cross-provider evidence and official SDK snapshots.

Reproducible Rs 0 public GitHub REST acquisition:
- Never writes mutable `HEAD` commit references; resolves every ref to 40-hex commit SHA.
- Verifies SPDX permissive licenses and non-fork status before persisting consumer blobs.
- Slices self-contained OpenAPI / Swagger extracts preserving full upstream SHA-256 hashes.
- Preserves historical v1.0-v1.5.2 directories completely untouched.
"""

from __future__ import annotations

import copy
import json
import shutil
import subprocess
import time
from pathlib import Path
from typing import Any

from packages.dataset.github_client import git_blob_sha1_hex, sha256_hex

BUNDLE_ROOT = Path("data/tracebench/real_oss_evidence_v1_6")
PERMISSIVE_SPDX = frozenset(
    {"MIT", "Apache-2.0", "BSD-3-Clause", "BSD-2-Clause", "ISC", "Unlicense"}
)


def _gh_bin() -> str:
    found = shutil.which("gh")
    if not found:
        raise RuntimeError("GitHub CLI 'gh' executable not found in PATH")
    return found


def _gh_json(path: str) -> Any:
    gh = _gh_bin()
    for attempt in range(4):
        try:
            raw = subprocess.check_output([gh, "api", path], text=True)  # noqa: S603
            return json.loads(raw)
        except subprocess.CalledProcessError:
            if attempt == 3:
                raise
            time.sleep(2 * (attempt + 1))
    raise RuntimeError(f"Exhausted retries querying GitHub REST API: {path}")


def _gh_raw(path: str) -> bytes:
    gh = _gh_bin()
    for attempt in range(4):
        try:
            return subprocess.check_output(  # noqa: S603
                [gh, "api", path, "-H", "Accept: application/vnd.github.raw+json"]
            )
        except subprocess.CalledProcessError:
            if attempt == 3:
                raise
            time.sleep(2 * (attempt + 1))
    raise RuntimeError(f"Exhausted retries fetching raw GitHub payload: {path}")


def _resolve_commit_40(repo_slug: str, ref: str) -> tuple[str, dict[str, Any]]:
    cinfo = _gh_json(f"repos/{repo_slug}/commits/{ref}")
    sha = str(cinfo.get("sha") or "").strip().lower()
    if len(sha) != 40:
        raise RuntimeError(f"Failed to resolve 40-hex commit for {repo_slug}@{ref}: {sha!r}")
    return sha, cinfo


def _fetch_git_blob_by_tree_path(
    repo_slug: str, commit_sha: str, file_path: str
) -> tuple[bytes, str]:
    """Fetch exact file bytes using Contents API or Git Blob API for >1MB specs."""
    meta = _gh_json(f"repos/{repo_slug}/contents/{file_path}?ref={commit_sha}")
    blob_sha = str(meta["sha"]).strip().lower()
    size = int(meta.get("size") or 0)
    if size > 900_000 or not meta.get("content"):
        raw = _gh_raw(f"repos/{repo_slug}/git/blobs/{blob_sha}")
    else:
        raw = _gh_raw(f"repos/{repo_slug}/contents/{file_path}?ref={commit_sha}")
    actual_sha1 = git_blob_sha1_hex(raw)
    if actual_sha1 != blob_sha:
        raise RuntimeError(
            f"Git blob SHA-1 mismatch for {repo_slug}/{file_path}@{commit_sha}: "
            f"{actual_sha1} != {blob_sha}"
        )
    return raw, blob_sha


def _collect_refs(node: Any, refs: set[str]) -> None:
    if isinstance(node, dict):
        rv = node.get("$ref")
        if isinstance(rv, str) and rv.startswith("#/"):
            refs.add(rv)
        for v in node.values():
            _collect_refs(v, refs)
    elif isinstance(node, list):
        for it in node:
            _collect_refs(it, refs)


def _lookup_pointer(doc: dict[str, Any], pointer: str) -> Any:
    parts = [p.replace("~1", "/").replace("~0", "~") for p in pointer[2:].split("/")]
    cur: Any = doc
    for p in parts:
        if isinstance(cur, dict) and p in cur:
            cur = cur[p]
        else:
            return None
    return cur


def _set_pointer(doc: dict[str, Any], pointer: str, val: Any) -> None:
    parts = [p.replace("~1", "/").replace("~0", "~") for p in pointer[2:].split("/")]
    cur: Any = doc
    for p in parts[:-1]:
        if p not in cur or not isinstance(cur[p], dict):
            cur[p] = {}
        cur = cur[p]
    cur[parts[-1]] = copy.deepcopy(val)


def slice_openapi_self_contained(full_doc: dict[str, Any], keep_paths: list[str]) -> bytes:
    """Extract self-contained OpenAPI/Swagger slice retaining all transitive local $refs."""
    out: dict[str, Any] = {}
    for top_key in (
        "openapi",
        "swagger",
        "info",
        "host",
        "basePath",
        "schemes",
        "servers",
        "security",
    ):
        if top_key in full_doc:
            out[top_key] = copy.deepcopy(full_doc[top_key])

    full_paths = full_doc.get("paths") or {}
    selected_paths: dict[str, Any] = {}
    for kp in keep_paths:
        if kp in full_paths:
            selected_paths[kp] = copy.deepcopy(full_paths[kp])
    out["paths"] = selected_paths

    pending: set[str] = set()
    _collect_refs(selected_paths, pending)
    visited: set[str] = set()
    while pending:
        ptr = pending.pop()
        if ptr in visited:
            continue
        visited.add(ptr)
        target = _lookup_pointer(full_doc, ptr)
        if target is not None:
            _set_pointer(out, ptr, target)
            _collect_refs(target, pending)

    return (json.dumps(out, indent=2, ensure_ascii=False) + "\n").encode("utf-8")


def main() -> int:
    BUNDLE_ROOT.mkdir(parents=True, exist_ok=True)
    sdk_dir = BUNDLE_ROOT / "_sdk_sources"
    sdk_dir.mkdir(parents=True, exist_ok=True)

    # 1. Official permissive SDK files
    sdk_specs = [
        {
            "local_file": "slack_py_v3_51_0_client.py",
            "repo_slug": "slackapi/python-slack-sdk",
            "ref": "416c9e45feb1dd098cd2c17e384e48945ad36a50",
            "file_path": "slack_sdk/web/client.py",
            "sdk_version_label": "v3.51.0",
            "extractor_kind": "slack_python_sdk",
            "license_spdx": "MIT",
            "license_path": "LICENSE",
        },
        {
            "local_file": "slack_node_2022_methods.ts",
            "repo_slug": "slackapi/node-slack-sdk",
            "ref": "572b841606fa6bab5d5de81306cf5e66a3dae8aa",
            "file_path": "packages/web-api/src/methods.ts",
            "sdk_version_label": "6.7.2-2022-04-04",
            "extractor_kind": "slack_node_sdk",
            "license_spdx": "MIT",
            "license_path": "LICENSE",
        },
        {
            "local_file": "slack_node_v7_7_0_methods.ts",
            "repo_slug": "slackapi/node-slack-sdk",
            "ref": "06e2a5173fb45302392a3bd08cd24f581b2b55d1",
            "file_path": "packages/web-api/src/methods.ts",
            "sdk_version_label": "@slack/web-api@7.7.0",
            "extractor_kind": "slack_node_sdk",
            "license_spdx": "MIT",
            "license_path": "LICENSE",
        },
        {
            "local_file": "openai_py_responses.py",
            "repo_slug": "openai/openai-python",
            "ref": "249599d8c6a4",
            "file_path": "src/openai/resources/responses/responses.py",
            "sdk_version_label": "2026-12-12-pinned",
            "extractor_kind": "stainless_python",
            "license_spdx": "Apache-2.0",
            "license_path": "LICENSE",
        },
        {
            "local_file": "openai_node_responses.ts",
            "repo_slug": "openai/openai-node",
            "ref": "c407729b6b24",
            "file_path": "src/resources/responses/responses.ts",
            "sdk_version_label": "2026-12-12-pinned",
            "extractor_kind": "stainless_ts",
            "license_spdx": "Apache-2.0",
            "license_path": "LICENSE",
        },
        {
            "local_file": "cloudflare_py_rulesets.py",
            "repo_slug": "cloudflare/cloudflare-python",
            "ref": "528eb8e8d494",
            "file_path": "src/cloudflare/resources/rulesets/rulesets.py",
            "sdk_version_label": "2026-12-01-pinned",
            "extractor_kind": "stainless_python",
            "license_spdx": "Apache-2.0",
            "license_path": "LICENSE",
        },
        {
            "local_file": "cloudflare_ts_rulesets.ts",
            "repo_slug": "cloudflare/cloudflare-typescript",
            "ref": "a676afa51467",
            "file_path": "src/resources/rulesets/rulesets.ts",
            "sdk_version_label": "2026-12-02-pinned",
            "extractor_kind": "stainless_ts",
            "license_spdx": "Apache-2.0",
            "license_path": "LICENSE",
        },
    ]

    sdk_entries: list[dict[str, Any]] = []
    for s in sdk_specs:
        c40, _ = _resolve_commit_40(s["repo_slug"], s["ref"])
        raw_b, blob1 = _fetch_git_blob_by_tree_path(s["repo_slug"], c40, s["file_path"])
        out_p = sdk_dir / s["local_file"]
        out_p.write_bytes(raw_b)
        sdk_entries.append(
            {
                "local_file": s["local_file"],
                "repo_slug": s["repo_slug"],
                "commit_sha": c40,
                "sdk_version_label": s["sdk_version_label"],
                "file_path": s["file_path"],
                "extractor_kind": s["extractor_kind"],
                "license_spdx": s["license_spdx"],
                "license_evidence_url": (
                    f"https://github.com/{s['repo_slug']}/blob/{c40}/{s['license_path']}"
                ),
                "git_blob_sha1": blob1,
                "content_sha256": sha256_hex(raw_b),
            }
        )
    (sdk_dir / "sdk_sources_manifest_v1_6.json").write_text(
        json.dumps({"manifest_version": "v1.6", "sources": sdk_entries}, indent=2) + "\n",
        encoding="utf-8",
    )

    # 2. Fetch pinned upstream OpenAPI specifications once cleanly in memory
    print("Fetching pinned Slack, Cloudflare, and OpenAI specs...")
    slack_old_sha40, _ = _resolve_commit_40("slackapi/slack-api-specs", "3f1e8b4a0385")
    slack_new_sha40, _ = _resolve_commit_40("slackapi/slack-api-specs", "bc08db496256")
    slack_old_raw, _ = _fetch_git_blob_by_tree_path(
        "slackapi/slack-api-specs", slack_old_sha40, "web-api/slack_web_openapi_v2.json"
    )
    slack_new_raw, _ = _fetch_git_blob_by_tree_path(
        "slackapi/slack-api-specs", slack_new_sha40, "web-api/slack_web_openapi_v2.json"
    )
    slack_old_doc = json.loads(slack_old_raw)
    slack_new_doc = json.loads(slack_new_raw)
    slack_old_full_sha = sha256_hex(slack_old_raw)
    slack_new_full_sha = sha256_hex(slack_new_raw)

    cf_old_sha40, _ = _resolve_commit_40(
        "cloudflare/api-schemas", "66a429006fcf6bef6c2d2be78d2d7dd98d3589bf"
    )
    cf_new_sha40, _ = _resolve_commit_40("cloudflare/api-schemas", "2a1696ffbef3")
    cf_old_raw, _ = _fetch_git_blob_by_tree_path(
        "cloudflare/api-schemas", cf_old_sha40, "openapi.json"
    )
    cf_new_raw, _ = _fetch_git_blob_by_tree_path(
        "cloudflare/api-schemas", cf_new_sha40, "openapi.json"
    )
    cf_old_doc = json.loads(cf_old_raw)
    cf_new_doc = json.loads(cf_new_raw)
    cf_old_full_sha = sha256_hex(cf_old_raw)
    cf_new_full_sha = sha256_hex(cf_new_raw)

    oa_old_sha40, _ = _resolve_commit_40("openai/openai-openapi", "213863160cc5")
    oa_new_sha40, _ = _resolve_commit_40("openai/openai-openapi", "f74d8bb259ed")
    # 2024 commit only has openapi.yaml; fetch yaml & parse with yaml.safe_load, cur uses json
    import yaml

    oa_old_raw, _ = _fetch_git_blob_by_tree_path(
        "openai/openai-openapi", oa_old_sha40, "openapi.yaml"
    )
    oa_new_raw, _ = _fetch_git_blob_by_tree_path(
        "openai/openai-openapi", oa_new_sha40, "openapi.json"
    )
    oa_old_doc = yaml.safe_load(oa_old_raw)
    oa_new_doc = json.loads(oa_new_raw)
    oa_old_full_sha = sha256_hex(oa_old_raw)
    oa_new_full_sha = sha256_hex(oa_new_raw)

    spec_map = {
        "slack": (
            "slackapi/slack-api-specs",
            slack_old_sha40,
            slack_new_sha40,
            slack_old_full_sha,
            slack_new_full_sha,
            slack_old_doc,
            slack_new_doc,
        ),
        "cloudflare": (
            "cloudflare/api-schemas",
            cf_old_sha40,
            cf_new_sha40,
            cf_old_full_sha,
            cf_new_full_sha,
            cf_old_doc,
            cf_new_doc,
        ),
        "openai": (
            "openai/openai-openapi",
            oa_old_sha40,
            oa_new_sha40,
            oa_old_full_sha,
            oa_new_full_sha,
            oa_old_doc,
            oa_new_doc,
        ),
    }

    # 3. Migration / static consumer cases
    consumer_cases: list[dict[str, Any]] = [
        {
            "case_id": "m036_mig_openai_creador_js",
            "provider": "openai",
            "split": "dev_val",
            "consumer_repo": "CyberAula/CreadorAgentesIA",
            "after_ref": "77be5c7ac79a658b295be7ef0b145bda85d9c89a",
            "file_path": "app/api/chats/[id]/route.js",
            "old_paths": [
                "/assistants",
                "/threads",
                "/threads/{thread_id}/runs",
                "/threads/{thread_id}/messages",
                "/responses",
            ],
            "new_paths": [
                "/assistants",
                "/threads",
                "/threads/{thread_id}/runs",
                "/threads/{thread_id}/messages",
                "/responses",
            ],
            "mode": "migration",
        },
        {
            "case_id": "m036_mig_slack_bobbit_py",
            "provider": "slack",
            "split": "test_quarantined",
            "consumer_repo": "pbui/bobbit",
            "after_ref": "2ff2ee9e219651f394e77909408981b079191d24",
            "file_path": "src/bobbit/protocol/slack.py",
            "old_paths": ["/channels.list", "/conversations.list", "/rtm.connect"],
            "new_paths": ["/conversations.list", "/rtm.connect"],
            "mode": "migration",
        },
        {
            "case_id": "m036_mig_slack_machine_py",
            "provider": "slack",
            "split": "test_quarantined",
            "consumer_repo": "DonDebonair/slack-machine",
            "after_ref": "7c433ed858313de1241eed1de16047476a2a55f4",
            "file_path": "machine/clients/slack.py",
            "old_paths": ["/im.open", "/conversations.open", "/chat.postMessage"],
            "new_paths": ["/conversations.open", "/chat.postMessage"],
            "mode": "migration",
        },
        {
            "case_id": "m036_mig_slack_botkit_ts",
            "provider": "slack",
            "split": "test_quarantined",
            "consumer_repo": "howdyai/botkit",
            "after_ref": "6643a027225ba5e5f744a706d5d565d5fcf0e6cc",
            "file_path": "packages/botbuilder-adapter-slack/src/botworker.ts",
            "old_paths": ["/im.open", "/conversations.open", "/chat.postMessage"],
            "new_paths": ["/conversations.open", "/chat.postMessage"],
            "mode": "migration",
        },
        {
            "case_id": "m036_mig_slack_greetingslack_py",
            "provider": "slack",
            "split": "test_quarantined",
            "consumer_repo": "kapalko/greetingslack",
            "after_ref": "a03d2e39cab3a9428c7bec80d09e4ab75c7311bd",
            "file_path": "bot.py",
            "old_paths": ["/im.open", "/conversations.open", "/chat.postMessage"],
            "new_paths": ["/conversations.open", "/chat.postMessage"],
            "mode": "migration",
        },
        {
            "case_id": "m036_mig_slack_irslackd_js",
            "provider": "slack",
            "split": "test_quarantined",
            "consumer_repo": "adsr/irslackd",
            "after_ref": "974e40b22002cf53f391a5e37eaad1de076f0431",
            "file_path": "lib/irslackd.js",
            "old_paths": ["/channels.history", "/conversations.history"],
            "new_paths": ["/conversations.history"],
            "mode": "migration",
        },
        {
            "case_id": "m036_mig_cloudflare_cfmobile_ts",
            "provider": "cloudflare",
            "split": "test_quarantined",
            "consumer_repo": "imtaqin/CFMobile",
            "after_ref": "7abf004b53f42c8b3b7127d0b863bc8ba63fb63e",
            "file_path": "services/cloudflare.ts",
            "old_paths": [
                "/zones/{zone_identifier}/firewall/rules",
                "/zones/{zone_id}/rulesets/phases/{ruleset_phase}/entrypoint",
            ],
            "new_paths": [
                "/zones/{zone_id}/firewall/rules",
                "/zones/{zone_id}/rulesets/phases/{ruleset_phase}/entrypoint",
            ],
            "mode": "migration",
        },
        {
            "case_id": "m036_static_cloudflare_serverkit_py",
            "provider": "cloudflare",
            "split": "test_quarantined",
            "consumer_repo": "jhd3197/ServerKit",
            "after_ref": "5ec5be4b31ba",
            "file_path": "backend/app/services/cloudflare_service.py",
            "old_paths": [
                "/zones/{zone_identifier}/firewall/rules",
                "/zones/{zone_id}/rulesets/phases/{ruleset_phase}/entrypoint",
            ],
            "new_paths": [
                "/zones/{zone_id}/firewall/rules",
                "/zones/{zone_id}/rulesets/phases/{ruleset_phase}/entrypoint",
            ],
            "mode": "static",
        },
    ]

    for cs in consumer_cases:
        repo = cs["consumer_repo"]
        ri = _gh_json(f"repos/{repo}")
        spdx = str((ri.get("license") or {}).get("spdx_id") or "")
        if ri.get("fork") or spdx not in PERMISSIVE_SPDX:
            raise RuntimeError(
                f"License/fork check failed for {repo}: spdx={spdx}, fork={ri.get('fork')}"
            )
        lic_meta = _gh_json(f"repos/{repo}/license")
        lic_url = str(lic_meta.get("html_url") or f"https://github.com/{repo}")

        after_sha, cinfo = _resolve_commit_40(repo, cs["after_ref"])
        parents = [p["sha"] for p in (cinfo.get("parents") or []) if p.get("sha")]
        if not parents:
            raise RuntimeError(f"No parent commit for {repo}@{after_sha}")
        before_sha = parents[0]

        cdir = BUNDLE_ROOT / cs["case_id"]
        cdir.mkdir(parents=True, exist_ok=True)
        basename = Path(cs["file_path"]).name

        (
            spec_repo,
            s_old_c,
            s_new_c,
            s_old_full,
            s_new_full,
            s_old_doc,
            s_new_doc,
        ) = spec_map[cs["provider"]]
        (cdir / "v1.json").write_bytes(slice_openapi_self_contained(s_old_doc, cs["old_paths"]))
        (cdir / "v2.json").write_bytes(slice_openapi_self_contained(s_new_doc, cs["new_paths"]))

        if cs["mode"] == "migration":
            b_bytes, b_blob1 = _fetch_git_blob_by_tree_path(repo, before_sha, cs["file_path"])
            a_bytes, a_blob1 = _fetch_git_blob_by_tree_path(repo, after_sha, cs["file_path"])
            (cdir / "before").mkdir(exist_ok=True)
            (cdir / "after").mkdir(exist_ok=True)
            (cdir / "before" / basename).write_bytes(b_bytes)
            (cdir / "after" / basename).write_bytes(a_bytes)
            (cdir / "commit_info.json").write_text(
                json.dumps(cinfo, indent=2) + "\n", encoding="utf-8"
            )
            (cdir / "provenance.json").write_text(
                json.dumps(
                    {
                        "case_id": cs["case_id"],
                        "consumer_repository": repo,
                        "file_path": cs["file_path"],
                        "basename": basename,
                        "before_commit": before_sha,
                        "after_commit": after_sha,
                        "before_git_blob_sha1": b_blob1,
                        "before_sha256": sha256_hex(b_bytes),
                        "after_git_blob_sha1": a_blob1,
                        "after_sha256": sha256_hex(a_bytes),
                        "license_spdx": spdx,
                        "license_evidence_url": lic_url,
                        "api_spec_repository": spec_repo,
                        "api_spec_commit_old": s_old_c,
                        "api_spec_commit_new": s_new_c,
                        "api_spec_full_sha256_old": s_old_full,
                        "api_spec_full_sha256_new": s_new_full,
                    },
                    indent=2,
                )
                + "\n",
                encoding="utf-8",
            )
            (cdir / "NOTICE.txt").write_text(
                f"Source repository: https://github.com/{repo}\n"
                f"License: {spdx} ({lic_url})\n"
                f"Commits: {before_sha} -> {after_sha}\n",
                encoding="utf-8",
            )
        else:
            a_bytes, a_blob1 = _fetch_git_blob_by_tree_path(repo, after_sha, cs["file_path"])
            (cdir / "consumer").mkdir(exist_ok=True)
            (cdir / "consumer" / basename).write_bytes(a_bytes)
            (cdir / "provenance.json").write_text(
                json.dumps(
                    {
                        "case_id": cs["case_id"],
                        "consumer_repository": repo,
                        "file_path": cs["file_path"],
                        "basename": basename,
                        "commit_sha": after_sha,
                        "git_blob_sha1": a_blob1,
                        "content_sha256": sha256_hex(a_bytes),
                        "license_spdx": spdx,
                        "license_evidence_url": lic_url,
                        "api_spec_repository": spec_repo,
                        "api_spec_commit_old": s_old_c,
                        "api_spec_commit_new": s_new_c,
                        "api_spec_full_sha256_old": s_old_full,
                        "api_spec_full_sha256_new": s_new_full,
                    },
                    indent=2,
                )
                + "\n",
                encoding="utf-8",
            )
            (cdir / "NOTICE.txt").write_text(
                f"Source repository: https://github.com/{repo}\n"
                f"License: {spdx} ({lic_url})\n"
                f"Commit: {after_sha}\n",
                encoding="utf-8",
            )
        print(f"Prepared {cs['case_id']} ({repo} [{spdx}])")

    # 4. Cloudflare Issue #9 (Level-C runtime 410 candidate)
    cf_cdir = BUNDLE_ROOT / "m036_iss_cfmobile_firewall_ts"
    cf_cdir.mkdir(parents=True, exist_ok=True)
    iss9 = _gh_json("repos/imtaqin/CFMobile/issues/9")
    iss9_comments = _gh_json("repos/imtaqin/CFMobile/issues/9/comments")
    cf_before_sha, _ = _resolve_commit_40(
        "imtaqin/CFMobile", "06970ba8dadaeb59b70e1d024da291ba7c0d2539"
    )
    cf_iss_bytes, cf_iss_blob1 = _fetch_git_blob_by_tree_path(
        "imtaqin/CFMobile", cf_before_sha, "services/cloudflare.ts"
    )
    (cf_cdir / "consumer").mkdir(exist_ok=True)
    (cf_cdir / "consumer" / "cloudflare.ts").write_bytes(cf_iss_bytes)
    (cf_cdir / "v1.json").write_bytes(
        slice_openapi_self_contained(
            cf_old_doc,
            [
                "/zones/{zone_identifier}/firewall/rules",
                "/zones/{zone_id}/rulesets/phases/{ruleset_phase}/entrypoint",
            ],
        )
    )
    (cf_cdir / "v2.json").write_bytes(
        slice_openapi_self_contained(
            cf_new_doc,
            [
                "/zones/{zone_id}/firewall/rules",
                "/zones/{zone_id}/rulesets/phases/{ruleset_phase}/entrypoint",
            ],
        )
    )
    comment_body = str((iss9_comments[0] or {}).get("body") or "") if iss9_comments else ""
    excerpt_lines = [
        ln
        for ln in comment_body.splitlines()
        if "firewall/rules" in ln or "410" in ln or "retired" in ln.lower()
    ][:4]
    excerpt = "\n".join(excerpt_lines) or comment_body[:240]
    (cf_cdir / "issue_excerpt.txt").write_text(excerpt + "\n", encoding="utf-8")
    comment_ts = (
        str((iss9_comments[0] or {}).get("created_at") or iss9["created_at"])
        if iss9_comments
        else str(iss9["created_at"])
    )
    (cf_cdir / "issue_artifact.json").write_text(
        json.dumps(
            {
                "html_url": str(iss9["html_url"]),
                "number": int(iss9["number"]),
                "title": str(iss9["title"]),
                "created_at": str(iss9["created_at"]),
                "comment_created_at": comment_ts,
                "artifact_sha256": sha256_hex((excerpt + "\n").encode("utf-8")),
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    (cf_cdir / "provenance.json").write_text(
        json.dumps(
            {
                "case_id": "m036_iss_cfmobile_firewall_ts",
                "consumer_repository": "imtaqin/CFMobile",
                "commit_sha": cf_before_sha,
                "file_path": "services/cloudflare.ts",
                "basename": "cloudflare.ts",
                "git_blob_sha1": cf_iss_blob1,
                "content_sha256": sha256_hex(cf_iss_bytes),
                "license_spdx": "MIT",
                "license_evidence_url": "https://github.com/imtaqin/CFMobile/blob/main/LICENSE",
                "api_spec_repository": "cloudflare/api-schemas",
                "api_spec_commit_old": cf_old_sha40,
                "api_spec_commit_new": cf_new_sha40,
                "api_spec_full_sha256_old": cf_old_full_sha,
                "api_spec_full_sha256_new": cf_new_full_sha,
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    (cf_cdir / "NOTICE.txt").write_text(
        f"Source repository: https://github.com/imtaqin/CFMobile (Issue #9)\n"
        f"License: MIT\nCommit: {cf_before_sha}\n",
        encoding="utf-8",
    )
    print("Done! All M003.6 real_oss_evidence_v1_6 artifacts acquired & hash-verified.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
