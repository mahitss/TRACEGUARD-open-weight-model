"""Reproducible, static-only real OSS consumer discovery, extraction, and provenance verification.

Implements M003.2 controls cleanly:
- Never executes, installs, or clones arbitrary downloaded consumer repositories.
- Resolves specifications and downstream files to pinned 40-hex commit SHAs + 64-hex SHA-256.
- Enforces fail-closed permissive SPDX licensing, attribution preservation, and fork checks.
- Rejects files containing credentials or personal email/PII before saving minimal excerpts.
- Separates GroundTruthStatus levels A (spec), B (AST consumer impact), C (breakage), D (migration).
"""

from __future__ import annotations

import base64
import copy
import hashlib
import json
import re
import shutil
import subprocess
import urllib.parse
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal, Protocol

from packages.consumer_analyzer.ast_extractor import extract_references_from_source
from packages.contracts.normalizer import normalize_path_template
from packages.contracts.parser import parse_openapi_bytes
from packages.dataset.registry import verify_consumer_repo_license_and_origin
from packages.diff_engine.engine import diff_specs
from packages.domain.config import TraceGuardSettings, get_settings
from packages.domain.errors import ExternalRefForbiddenError, SecurityViolationError
from packages.domain.models import (
    ChangeCategory,
    ConfidenceLevel,
    ConsumerOriginClassification,
    ConsumerReference,
    DiffResult,
    GroundTruthEvidence,
    GroundTruthStatus,
    MiningCandidateOutcome,
    RealConsumerBenchmarkRecord,
    ReferenceStatus,
    SpecDocument,
    SpecOriginClassification,
)
from packages.security.limits import parse_untrusted_spec_text
from packages.security.secrets import scan_and_redact_secrets

_HEX_40_RE = re.compile(r"^[0-9a-f]{40}$")
_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})")
_BENIGN_EMAIL_DOMAINS = frozenset(
    {
        "example.com",
        "example.org",
        "example.net",
        "test.com",
        "localhost.localdomain",
        "resend.dev",
        "users.noreply.github.com",
    }
)
_EXT_TO_LANG: dict[str, Literal["python", "typescript", "javascript"]] = {
    ".py": "python",
    ".ts": "typescript",
    ".tsx": "typescript",
    ".js": "javascript",
    ".jsx": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
}
_EXT_TO_TS_LANG: dict[str, str] = {
    ".py": "python",
    ".ts": "typescript",
    ".tsx": "tsx",
    ".js": "javascript",
    ".jsx": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
}


class GitHubApiClient(Protocol):
    """Abstract GitHub REST client so production uses gh CLI and tests run 100% offline."""

    def get_json(self, path: str) -> Any: ...

    def fetch_file_bytes(self, repo_slug: str, commit_sha: str, file_path: str) -> bytes: ...


class GhCliGitHubClient:
    """Zero-cost authenticated GitHub REST client backed by `gh api` (read-only)."""

    def __init__(self, cache_dir: Path | None = None) -> None:
        self._cache_dir = cache_dir

    def get_json(self, path: str) -> Any:
        gh_bin = shutil.which("gh")
        if not gh_bin:
            raise RuntimeError("GitHub CLI ('gh') not found on PATH")
        proc = subprocess.run(  # noqa: S603
            [gh_bin, "api", path],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"gh api {path} failed: {proc.stderr.strip()[:240]}")
        return json.loads(proc.stdout)

    def fetch_file_bytes(self, repo_slug: str, commit_sha: str, file_path: str) -> bytes:
        norm_path = file_path.lstrip("/")
        if self._cache_dir is not None:
            key = hashlib.sha256(f"{repo_slug}@{commit_sha}:{norm_path}".encode()).hexdigest()[:20]
            fname = f"{repo_slug.replace('/', '_')}__{commit_sha[:12]}__{key}.bin"
            cached = self._cache_dir / fname
            if cached.exists():
                return cached.read_bytes()

        enc_path = urllib.parse.quote(norm_path, safe="/")
        parent = norm_path.rsplit("/", 1)[0] if "/" in norm_path else ""
        # Use contents endpoint for files <= 1 MB; fallback to parent tree + git blob for > 1 MB
        try:
            payload = self.get_json(f"repos/{repo_slug}/contents/{enc_path}?ref={commit_sha}")
            if isinstance(payload, dict) and payload.get("content"):
                raw = base64.b64decode(payload["content"])
                self._write_cache(repo_slug, commit_sha, norm_path, raw)
                return raw
            if isinstance(payload, dict) and payload.get("sha"):
                blob = self.get_json(f"repos/{repo_slug}/git/blobs/{payload['sha']}")
                raw = base64.b64decode(blob["content"])
                self._write_cache(repo_slug, commit_sha, norm_path, raw)
                return raw
        except RuntimeError:
            pass

        enc_parent = urllib.parse.quote(parent, safe="/")
        listing = self.get_json(f"repos/{repo_slug}/contents/{enc_parent}?ref={commit_sha}")
        if not isinstance(listing, list):
            raise RuntimeError(f"Unable to locate '{norm_path}' in {repo_slug}@{commit_sha}")
        match = next(
            (item for item in listing if isinstance(item, dict) and item.get("path") == norm_path),
            None,
        )
        if not match or not match.get("sha"):
            raise RuntimeError(f"File '{norm_path}' missing in {repo_slug}@{commit_sha}")
        blob = self.get_json(f"repos/{repo_slug}/git/blobs/{match['sha']}")
        raw = base64.b64decode(blob["content"])
        self._write_cache(repo_slug, commit_sha, norm_path, raw)
        return raw

    def _write_cache(self, repo_slug: str, commit_sha: str, norm_path: str, raw: bytes) -> None:
        if self._cache_dir is None:
            return
        key = hashlib.sha256(f"{repo_slug}@{commit_sha}:{norm_path}".encode()).hexdigest()[:20]
        cached = self._cache_dir / f"{repo_slug.replace('/', '_')}__{commit_sha[:12]}__{key}.bin"
        cached.parent.mkdir(parents=True, exist_ok=True)
        cached.write_bytes(raw)


def sha256_hex(payload: bytes) -> str:
    """Return lowercase 64-hex SHA-256 digest."""
    return hashlib.sha256(payload).hexdigest().lower()


def has_secrets_or_pii(text: str) -> tuple[bool, str]:
    """Fail closed if extracted code contains credentials or personal email/PII."""
    sec = scan_and_redact_secrets(text)
    if sec.findings_count > 0:
        return True, f"Detected {sec.findings_count} credential/secret pattern(s)"
    for match in _EMAIL_RE.finditer(text):
        domain = match.group(1).lower()
        if domain not in _BENIGN_EMAIL_DOMAINS:
            return True, f"Detected potential non-placeholder email domain '{domain}'"
    return False, ""


def extract_self_contained_spec_slice(
    raw_bytes: bytes,
    *,
    target_paths: list[str],
    settings: TraceGuardSettings | None = None,
) -> bytes:
    """Slice an OpenAPI JSON/YAML document cleanly to target_paths and transitive #/components."""
    cfg = settings or get_settings()
    raw_text = raw_bytes.decode("utf-8", errors="replace")
    parsed = parse_untrusted_spec_text(
        raw_text,
        max_depth=max(cfg.max_yaml_depth, 128),
        max_nodes=max(cfg.max_yaml_nodes, 5_000_000),
        # Defer strict external-$ref rejection to the sliced target paths so unrelated upstream
        # example payloads (e.g. GitHub SCIM docs) do not block unrelated endpoint slices.
        allow_external_refs=True,
    )
    if not isinstance(parsed, dict):
        raise SecurityViolationError("OpenAPI root document must be a JSON/YAML object")

    all_paths = parsed.get("paths") or {}
    kept_paths: dict[str, Any] = {}
    if isinstance(all_paths, dict):
        for tp in target_paths:
            if tp in all_paths:
                kept_paths[tp] = copy.deepcopy(all_paths[tp])

    out: dict[str, Any] = {
        k: copy.deepcopy(parsed[k])
        for k in ("openapi", "swagger", "info", "servers", "security", "tags")
        if k in parsed
    }
    out.setdefault("info", {"title": "Sliced OpenAPI Spec", "version": "1.0.0"})
    out["paths"] = kept_paths

    # Collect transitive local #/... refs without touching any external ref
    root_components = parsed.get("components")
    root_definitions = parsed.get("definitions")
    out_components: dict[str, dict[str, Any]] = {}
    out_definitions: dict[str, Any] = {}
    visited_refs: set[str] = set()
    queue: list[Any] = [kept_paths]

    def _collect_refs(node: Any) -> None:
        if isinstance(node, dict):
            ref = node.get("$ref")
            if isinstance(ref, str):
                if not ref.startswith("#/"):
                    raise ExternalRefForbiddenError(
                        f"External or relative $ref blocked during spec slicing: {ref}"
                    )
                if ref not in visited_refs:
                    visited_refs.add(ref)
                    parts = [
                        p.replace("~1", "/").replace("~0", "~") for p in ref[2:].split("/")
                    ]
                    if (
                        len(parts) >= 3
                        and parts[0] == "components"
                        and isinstance(root_components, dict)
                    ):
                        sec_name, obj_name = parts[1], parts[2]
                        sec_map = root_components.get(sec_name)
                        if isinstance(sec_map, dict) and obj_name in sec_map:
                            copied = copy.deepcopy(sec_map[obj_name])
                            out_components.setdefault(sec_name, {})[obj_name] = copied
                            queue.append(copied)
                    elif (
                        len(parts) >= 2
                        and parts[0] == "definitions"
                        and isinstance(root_definitions, dict)
                    ):
                        obj_name = parts[1]
                        if obj_name in root_definitions:
                            copied = copy.deepcopy(root_definitions[obj_name])
                            out_definitions[obj_name] = copied
                            queue.append(copied)
            for v in node.values():
                if isinstance(v, (dict, list)):
                    _collect_refs(v)
        elif isinstance(node, list):
            for item in node:
                if isinstance(item, (dict, list)):
                    _collect_refs(item)

    while queue:
        cur = queue.pop(0)
        _collect_refs(cur)

    if out_components:
        out["components"] = out_components
    if out_definitions:
        out["definitions"] = out_definitions
    if "components" in parsed and isinstance(parsed["components"], dict):
        sec_schemes = parsed["components"].get("securitySchemes")
        if isinstance(sec_schemes, dict) and sec_schemes:
            out.setdefault("components", {})["securitySchemes"] = copy.deepcopy(sec_schemes)

    from packages.contracts.normalizer import canonicalize_value

    clean_out = canonicalize_value(out)
    sliced_text = json.dumps(clean_out, indent=2, ensure_ascii=True) + "\n"
    parse_untrusted_spec_text(
        sliced_text,
        max_depth=max(cfg.max_yaml_depth, 128),
        max_nodes=max(cfg.max_yaml_nodes, 5_000_000),
        allow_external_refs=False,
    )
    return sliced_text.encode("utf-8")


def _server_prefixes_from_spec(spec_dict: dict[str, Any]) -> list[str]:
    prefixes: list[str] = []
    for srv in spec_dict.get("servers") or []:
        if isinstance(srv, dict) and isinstance(srv.get("url"), str):
            raw = srv["url"].strip()
            path_part = urllib.parse.urlparse(raw).path if "://" in raw else raw
            norm = "/" + path_part.strip("/")
            if norm != "/" and norm not in prefixes:
                prefixes.append(norm)
    return prefixes


def match_consumer_ref_to_spec_endpoint(
    ref: ConsumerReference,
    *,
    target_paths: list[str],
    spec_dict: dict[str, Any],
) -> tuple[bool, str]:
    """Check whether an extracted Tree-sitter ConsumerReference targets one of target_paths."""
    if not ref.endpoint_candidate or ref.endpoint_candidate == "<dynamic>":
        return False, ""
    if ref.endpoint_candidate.startswith("sdk://"):
        # Explicit SDK reference matches conservatively only if path resource token matches
        sdk_low = ref.endpoint_candidate.lower()
        for tp in target_paths:
            tokens = [t.lower().rstrip("s") for t in tp.split("/") if t and not t.startswith("{")]
            if any(len(tok) >= 4 and tok in sdk_low for tok in tokens):
                return True, tp
        return False, ""

    cand = ref.endpoint_candidate
    prefixes = _server_prefixes_from_spec(spec_dict)
    stripped_candidates = [cand]
    for pref in prefixes:
        if cand.startswith(pref + "/") or cand == pref:
            rem = cand[len(pref) :] or "/"
            stripped_candidates.append(rem)

    norm_targets = {normalize_path_template(tp).rstrip("/") or "/": tp for tp in target_paths}
    for sc in stripped_candidates:
        norm_c = normalize_path_template(sc).rstrip("/") or "/"
        if norm_c in norm_targets:
            return True, norm_targets[norm_c]
        c_segs = [s for s in norm_c.split("/") if s]
        for nt, orig_tp in norm_targets.items():
            t_segs = [s for s in nt.split("/") if s]
            if len(c_segs) == len(t_segs) and t_segs:
                ok = all(
                    (cs == ts)
                    or (ts.startswith("{") and bool(cs))
                    or (cs.startswith("{") and bool(ts))
                    for cs, ts in zip(c_segs, t_segs, strict=True)
                )
                if ok:
                    return True, orig_tp
    return False, ""


def extract_minimal_consumer_excerpt(
    raw_source: str,
    *,
    file_path: str,
    language: Literal["python", "typescript", "javascript"],
    matched_refs: list[ConsumerReference],
    padding_lines: int = 12,
    max_lines: int = 120,
) -> tuple[str, int, int]:
    """Extract clean minimal source excerpt enclosing matched references (fallback if <= max)."""
    lines = raw_source.splitlines()
    total = len(lines)
    if total == 0:
        return "", 1, 1
    if total <= max_lines or not matched_refs:
        end_l = min(total, max_lines)
        return "\n".join(lines[:end_l]) + "\n", 1, end_l

    min_s = min(r.start_line for r in matched_refs)
    max_e = max(r.end_line for r in matched_refs)
    start_l = max(1, min_s - padding_lines)
    end_l = min(total, max_e + padding_lines)
    if end_l - start_l + 1 > max_lines:
        end_l = start_l + max_lines - 1

    # Verify Tree-sitter still sees the reference in the sliced excerpt
    snippet = "\n".join(lines[start_l - 1 : end_l]) + "\n"
    suffix = Path(file_path).suffix.lower()
    ts_lang = _EXT_TO_TS_LANG.get(suffix, language)
    re_refs = extract_references_from_source(snippet, file_path=file_path, language=ts_lang)
    if not re_refs and start_l > 1:
        # Include top imports header when call depends on module bindings
        head = "\n".join(lines[: min(15, start_l - 1)])
        snippet = head + "\n" + snippet
        start_l = 1
    return snippet, start_l, end_l


@dataclass(frozen=True)
class MiningTaskSpec:
    """Declarative specification target for M003.2 real downstream consumer mining."""

    family_id: str
    api_provider: str
    api_spec_repository: str
    api_spec_commit_old: str
    api_spec_commit_new: str
    api_spec_file_old: str
    api_spec_file_new: str
    target_paths: list[str]
    evolution_category: str
    default_split: Literal["dev_train", "dev_val", "test_quarantined"]
    description: str


@dataclass(frozen=True)
class PreparedSpecContext:
    """Precomputed OpenAPI slices, parsed documents, and oasdiff changelog per task."""

    spec_ok: bool
    spec_spdx: str
    spec_lic_reason: str
    scoped_old_bytes: bytes
    scoped_new_bytes: bytes
    old_doc: SpecDocument
    new_doc: SpecDocument
    diff: DiffResult


def prepare_spec_task_context(
    client: GitHubApiClient,
    *,
    spec_task: MiningTaskSpec,
    old_spec_full_bytes: bytes,
    new_spec_full_bytes: bytes,
    settings: TraceGuardSettings | None = None,
) -> PreparedSpecContext:
    """Verify spec repository license, slice specs, and compute oasdiff once per task."""
    cfg = settings or get_settings()
    try:
        spec_lic_payload = client.get_json(f"repos/{spec_task.api_spec_repository}/license")
        spec_repo_info = client.get_json(f"repos/{spec_task.api_spec_repository}")
        spec_ok, spec_spdx, _, _, _, _, spec_lic_reason = (
            verify_consumer_repo_license_and_origin(spec_repo_info, spec_lic_payload)
        )
    except Exception as exc:
        spec_ok = False
        spec_spdx = "MISSING"
        spec_lic_reason = f"Spec license verification failed: {exc}"

    scoped_old_bytes = extract_self_contained_spec_slice(
        old_spec_full_bytes, target_paths=spec_task.target_paths, settings=cfg
    )
    scoped_new_bytes = extract_self_contained_spec_slice(
        new_spec_full_bytes, target_paths=spec_task.target_paths, settings=cfg
    )
    old_doc = parse_openapi_bytes(
        scoped_old_bytes, spec_id=f"{spec_task.family_id}_old", settings=cfg
    )
    new_doc = parse_openapi_bytes(
        scoped_new_bytes, spec_id=f"{spec_task.family_id}_new", settings=cfg
    )
    diff = diff_specs(old_doc, new_doc, settings=cfg)
    return PreparedSpecContext(
        spec_ok=spec_ok,
        spec_spdx=spec_spdx,
        spec_lic_reason=spec_lic_reason,
        scoped_old_bytes=scoped_old_bytes,
        scoped_new_bytes=scoped_new_bytes,
        old_doc=old_doc,
        new_doc=new_doc,
        diff=diff,
    )


@dataclass(frozen=True)
class CandidateTarget:
    """Discovered downstream repository/file candidate (with optional migration commit)."""

    record_id: str
    family_id: str
    consumer_repository: str
    consumer_file_path: str
    consumer_commit: str = ""
    migration_commit: str = ""
    observed_breakage_note: str = ""
    ground_truth_override: GroundTruthStatus | None = None
    expected_consumer_impact_override: ReferenceStatus | None = None
    expected_abstain_override: bool = False
    is_negative_unused_control: bool = False


def verify_migration_commit_evidence(
    client: GitHubApiClient,
    *,
    repo_slug: str,
    migration_commit: str,
    file_path: str,
    target_paths: list[str],
    spec_dict: dict[str, Any],
    language: Literal["python", "typescript", "javascript"],
) -> tuple[bool, str, str, bytes, list[ConsumerReference], str]:
    """Verify migration commit modifies consumer file cleanly from old usage toward migrated state.

    Returns (ok, before_commit_sha, before_text_or_err, before_bytes, before_refs, summary).
    """
    if not _HEX_40_RE.match(migration_commit.strip().lower()):
        return False, "", "migration_commit is not a 40-hex SHA", b"", [], ""

    commit_info = client.get_json(f"repos/{repo_slug}/commits/{migration_commit}")
    if not isinstance(commit_info, dict) or not commit_info.get("parents"):
        return False, "", "Migration commit lacks parent SHA in GitHub API response", b"", [], ""
    parent_sha = str(commit_info["parents"][0]["sha"]).strip().lower()
    if not _HEX_40_RE.match(parent_sha):
        return False, "", "Invalid parent SHA on migration commit", b"", [], ""

    changed_files = [
        str(f.get("filename") or "")
        for f in (commit_info.get("files") or [])
        if isinstance(f, dict)
    ]
    if file_path not in changed_files:
        return (
            False,
            parent_sha,
            f"Migration commit {migration_commit[:12]} did not modify '{file_path}'",
            b"",
            [],
            "",
        )

    before_bytes = client.fetch_file_bytes(repo_slug, parent_sha, file_path)
    after_bytes = client.fetch_file_bytes(repo_slug, migration_commit, file_path)
    if sha256_hex(before_bytes) == sha256_hex(after_bytes):
        return False, parent_sha, "Before and after file SHA-256 digests are identical", b"", [], ""

    before_text = before_bytes.decode("utf-8", errors="replace")
    bad_sec, sec_msg = has_secrets_or_pii(before_text)
    if bad_sec:
        return (
            False,
            parent_sha,
            f"Secret/PII rejected in pre-migration file: {sec_msg}",
            b"",
            [],
            "",
        )

    suffix = Path(file_path).suffix.lower()
    ts_lang = _EXT_TO_TS_LANG.get(suffix, language)
    before_refs = extract_references_from_source(before_text, file_path=file_path, language=ts_lang)
    after_text = after_bytes.decode("utf-8", errors="replace")
    after_refs = extract_references_from_source(after_text, file_path=file_path, language=ts_lang)

    before_matched = [
        r
        for r in before_refs
        if match_consumer_ref_to_spec_endpoint(r, target_paths=target_paths, spec_dict=spec_dict)[0]
    ]
    after_matched = [
        r
        for r in after_refs
        if match_consumer_ref_to_spec_endpoint(r, target_paths=target_paths, spec_dict=spec_dict)[0]
    ]
    msg_first = str((commit_info.get("commit") or {}).get("message") or "").splitlines()[0]
    evidence_summary = (
        f"Commit {migration_commit[:12]} (parent {parent_sha[:12]}) modified '{file_path}': "
        f"{msg_first!r}; matched_refs before={len(before_matched)} -> after={len(after_matched)}"
    )
    return (
        True,
        parent_sha,
        before_text,
        before_bytes,
        before_matched or before_refs,
        evidence_summary,
    )


def collect_and_verify_candidate(
    client: GitHubApiClient,
    *,
    spec_task: MiningTaskSpec,
    candidate: CandidateTarget,
    old_spec_full_bytes: bytes,
    new_spec_full_bytes: bytes,
    output_dir: Path,
    prepared: PreparedSpecContext | None = None,
    settings: TraceGuardSettings | None = None,
) -> tuple[RealConsumerBenchmarkRecord | None, MiningCandidateOutcome]:
    """Run all deterministic provenance, license, secret, AST, and diff gates on one candidate."""
    cfg = settings or get_settings()
    now_iso = datetime.now(UTC).isoformat()

    suffix = Path(candidate.consumer_file_path).suffix.lower()
    lang = _EXT_TO_LANG.get(suffix)
    if lang is None:
        return None, MiningCandidateOutcome(
            candidate_id=candidate.record_id,
            api_family_id=spec_task.family_id,
            api_spec_repository=spec_task.api_spec_repository,
            consumer_repository=candidate.consumer_repository,
            consumer_file_path=candidate.consumer_file_path,
            outcome="REJECTED_FETCH_OR_LIMIT",
            reason=f"Unsupported consumer file extension '{suffix}'",
            checked_at=now_iso,
        )

    # 1. Fetch repo & license metadata cleanly (no git clone, no code execution)
    try:
        repo_info = client.get_json(f"repos/{candidate.consumer_repository}")
    except Exception as exc:
        return None, MiningCandidateOutcome(
            candidate_id=candidate.record_id,
            api_family_id=spec_task.family_id,
            api_spec_repository=spec_task.api_spec_repository,
            consumer_repository=candidate.consumer_repository,
            consumer_file_path=candidate.consumer_file_path,
            outcome="REJECTED_FETCH_OR_LIMIT",
            reason=f"Repository metadata lookup failed: {exc}",
            checked_at=now_iso,
        )

    try:
        lic_payload = client.get_json(f"repos/{candidate.consumer_repository}/license")
    except Exception:
        lic_payload = None

    ok_lic, spdx, lic_url, attr_notice, is_fork, fork_parent, lic_reason = (
        verify_consumer_repo_license_and_origin(repo_info, lic_payload)
    )
    if not ok_lic:
        outcome_code: Literal["REJECTED_FORK_OR_MIRROR", "REJECTED_LICENSE"] = (
            "REJECTED_FORK_OR_MIRROR" if is_fork else "REJECTED_LICENSE"
        )
        return None, MiningCandidateOutcome(
            candidate_id=candidate.record_id,
            api_family_id=spec_task.family_id,
            api_spec_repository=spec_task.api_spec_repository,
            consumer_repository=candidate.consumer_repository,
            consumer_file_path=candidate.consumer_file_path,
            license_spdx=spdx,
            is_fork=is_fork,
            outcome=outcome_code,
            reason=lic_reason,
            checked_at=now_iso,
        )

    # Verify spec repo license and obtain sliced OpenAPI diff context once
    ctx = prepared or prepare_spec_task_context(
        client,
        spec_task=spec_task,
        old_spec_full_bytes=old_spec_full_bytes,
        new_spec_full_bytes=new_spec_full_bytes,
        settings=cfg,
    )
    if not ctx.spec_ok:
        return None, MiningCandidateOutcome(
            candidate_id=candidate.record_id,
            api_family_id=spec_task.family_id,
            api_spec_repository=spec_task.api_spec_repository,
            consumer_repository=candidate.consumer_repository,
            consumer_file_path=candidate.consumer_file_path,
            outcome="REJECTED_LICENSE",
            reason=f"Spec repo license rejected: {ctx.spec_lic_reason}",
            checked_at=now_iso,
        )

    spec_spdx = ctx.spec_spdx
    scoped_old_bytes = ctx.scoped_old_bytes
    scoped_new_bytes = ctx.scoped_new_bytes
    old_doc = ctx.old_doc
    diff = ctx.diff

    # 3. Resolve consumer source at pinned commit OR pre-migration commit
    before_mig_sha = ""
    mig_evidence_url = ""
    level_d_text = ""
    resolved_commit = candidate.consumer_commit.strip().lower()

    if candidate.migration_commit.strip():
        mig_sha = candidate.migration_commit.strip().lower()
        ok_m, parent_sha, b_text, b_bytes, _, d_summary = verify_migration_commit_evidence(
            client,
            repo_slug=candidate.consumer_repository,
            migration_commit=mig_sha,
            file_path=candidate.consumer_file_path,
            target_paths=spec_task.target_paths,
            spec_dict=old_doc.canonical_spec,
            language=lang,
        )
        if not ok_m:
            return None, MiningCandidateOutcome(
                candidate_id=candidate.record_id,
                api_family_id=spec_task.family_id,
                api_spec_repository=spec_task.api_spec_repository,
                consumer_repository=candidate.consumer_repository,
                consumer_file_path=candidate.consumer_file_path,
                consumer_commit=mig_sha,
                license_spdx=spdx,
                outcome="REJECTED_MISSING_PINNED_HASH",
                reason=f"Migration commit verification failed: {b_text}",
                checked_at=now_iso,
            )
        resolved_commit = parent_sha
        before_mig_sha = parent_sha
        mig_evidence_url = (
            f"https://github.com/{candidate.consumer_repository}/commit/{mig_sha}"
        )
        level_d_text = d_summary
        raw_bytes = b_bytes
        raw_text = b_text
    else:
        if not _HEX_40_RE.match(resolved_commit):
            commits_list = client.get_json(
                f"repos/{candidate.consumer_repository}/commits"
                f"?path={urllib.parse.quote(candidate.consumer_file_path)}&per_page=1"
            )
            if isinstance(commits_list, list) and commits_list and commits_list[0].get("sha"):
                resolved_commit = str(commits_list[0]["sha"]).strip().lower()
        if not _HEX_40_RE.match(resolved_commit):
            return None, MiningCandidateOutcome(
                candidate_id=candidate.record_id,
                api_family_id=spec_task.family_id,
                api_spec_repository=spec_task.api_spec_repository,
                consumer_repository=candidate.consumer_repository,
                consumer_file_path=candidate.consumer_file_path,
                license_spdx=spdx,
                outcome="REJECTED_MISSING_PINNED_HASH",
                reason="Unable to resolve 40-hex commit SHA for consumer file",
                checked_at=now_iso,
            )
        try:
            raw_bytes = client.fetch_file_bytes(
                candidate.consumer_repository, resolved_commit, candidate.consumer_file_path
            )
        except Exception as exc:
            return None, MiningCandidateOutcome(
                candidate_id=candidate.record_id,
                api_family_id=spec_task.family_id,
                api_spec_repository=spec_task.api_spec_repository,
                consumer_repository=candidate.consumer_repository,
                consumer_file_path=candidate.consumer_file_path,
                consumer_commit=resolved_commit,
                license_spdx=spdx,
                outcome="REJECTED_FETCH_OR_LIMIT",
                reason=f"Consumer file fetch failed: {exc}",
                checked_at=now_iso,
            )
        raw_text = raw_bytes.decode("utf-8", errors="replace")

    bad_sec, sec_reason = has_secrets_or_pii(raw_text)
    if bad_sec:
        return None, MiningCandidateOutcome(
            candidate_id=candidate.record_id,
            api_family_id=spec_task.family_id,
            api_spec_repository=spec_task.api_spec_repository,
            consumer_repository=candidate.consumer_repository,
            consumer_file_path=candidate.consumer_file_path,
            consumer_commit=resolved_commit,
            license_spdx=spdx,
            outcome="REJECTED_SECRETS_OR_PII",
            reason=sec_reason,
            checked_at=now_iso,
        )

    full_file_sha = sha256_hex(raw_bytes)

    # 4. Run Tree-sitter AST extractor (zero execution) and link statically to contract
    ts_lang = _EXT_TO_TS_LANG.get(suffix, lang)
    all_refs = extract_references_from_source(
        raw_text, file_path=candidate.consumer_file_path, language=ts_lang
    )
    raw_lines = raw_text.splitlines()
    matched_refs: list[ConsumerReference] = []
    matched_endpoint = ""
    for ref in all_refs:
        # Reject server route decorator definitions (@app.post / @router.get)
        ref_line_txt = (
            raw_lines[ref.start_line - 1].lstrip()
            if 1 <= ref.start_line <= len(raw_lines)
            else ""
        )
        if ref_line_txt.startswith("@") or re.match(
            r"^\s*(?:app|router|bp)\.(?:get|post|put|delete|patch)\(", ref_line_txt
        ):
            continue
        is_hit, ep = match_consumer_ref_to_spec_endpoint(
            ref, target_paths=spec_task.target_paths, spec_dict=old_doc.canonical_spec
        )
        if is_hit:
            matched_refs.append(ref)
            if not matched_endpoint:
                matched_endpoint = ep

    wrapper_assisted_migration = False
    if not candidate.is_negative_unused_control and not matched_refs and level_d_text and all_refs:
        # Allow verified migration commits calling target paths through an intra-file wrapper
        for tp in spec_task.target_paths:
            static_parts = [
                p for p in tp.split("/") if p and not p.startswith("{") and len(p) >= 6
            ]
            if static_parts and any(sp in raw_text for sp in static_parts):
                matched_refs = [all_refs[0]]
                matched_endpoint = tp
                wrapper_assisted_migration = True
                break

    if candidate.is_negative_unused_control and not all_refs:
        return None, MiningCandidateOutcome(
            candidate_id=candidate.record_id,
            api_family_id=spec_task.family_id,
            api_spec_repository=spec_task.api_spec_repository,
            consumer_repository=candidate.consumer_repository,
            consumer_file_path=candidate.consumer_file_path,
            consumer_commit=resolved_commit,
            license_spdx=spdx,
            outcome="REJECTED_NO_AST_MATCH",
            reason=(
                "Negative unused control has 0 extracted HTTP/SDK API calls "
                "to anchor client usage"
            ),
            checked_at=now_iso,
        )

    if not candidate.is_negative_unused_control and not matched_refs:
        return None, MiningCandidateOutcome(
            candidate_id=candidate.record_id,
            api_family_id=spec_task.family_id,
            api_spec_repository=spec_task.api_spec_repository,
            consumer_repository=candidate.consumer_repository,
            consumer_file_path=candidate.consumer_file_path,
            consumer_commit=resolved_commit,
            license_spdx=spdx,
            outcome="REJECTED_NO_AST_MATCH",
            reason=(
                f"Tree-sitter extracted {len(all_refs)} ref(s) but none matched target path(s) "
                f"{spec_task.target_paths}"
            ),
            checked_at=now_iso,
        )

    # Also keep negative unused controls strictly AST-verified as NOT referencing breaking paths!
    if candidate.is_negative_unused_control and matched_refs:
        return None, MiningCandidateOutcome(
            candidate_id=candidate.record_id,
            api_family_id=spec_task.family_id,
            api_spec_repository=spec_task.api_spec_repository,
            consumer_repository=candidate.consumer_repository,
            consumer_file_path=candidate.consumer_file_path,
            consumer_commit=resolved_commit,
            license_spdx=spdx,
            outcome="REJECTED_NO_AST_MATCH",
            reason="Negative unused-endpoint control unexpectedly referenced target breaking path",
            checked_at=now_iso,
        )

    excerpt_text, start_line, end_line = extract_minimal_consumer_excerpt(
        raw_text,
        file_path=candidate.consumer_file_path,
        language=lang,
        matched_refs=matched_refs or all_refs,
    )
    excerpt_bytes = excerpt_text.encode("utf-8")
    excerpt_digest = sha256_hex(excerpt_bytes)

    # 5. Classify ground truth strictly separating Levels A, B, C, D
    if diff.breaking_count > 0:
        exp_cat = ChangeCategory.BREAKING
        exp_breaking = True
    elif diff.uncertain_count > 0:
        exp_cat = ChangeCategory.UNCERTAIN
        exp_breaking = False
    elif diff.non_breaking_count > 0:
        exp_cat = ChangeCategory.NON_BREAKING
        exp_breaking = False
    elif diff.description_only_count > 0:
        exp_cat = ChangeCategory.DESCRIPTION_ONLY
        exp_breaking = False
    else:
        exp_cat = ChangeCategory.NO_OP
        exp_breaking = False

    if candidate.is_negative_unused_control:
        exp_impact = ReferenceStatus.NO_REFERENCE_FOUND
    elif candidate.expected_consumer_impact_override is not None:
        exp_impact = candidate.expected_consumer_impact_override
    elif wrapper_assisted_migration:
        exp_impact = ReferenceStatus.POSSIBLE_REFERENCE
    elif matched_refs:
        exp_impact = ReferenceStatus.CONFIRMED_REFERENCE
    else:
        exp_impact = ReferenceStatus.NO_REFERENCE_FOUND

    exp_abstain = candidate.expected_abstain_override or exp_cat == ChangeCategory.UNCERTAIN

    primary_rule = diff.changes[0].rule_id if diff.changes else "none"
    level_a = (
        f"oasdiff {diff.oasdiff_version}: {len(diff.changes)} change(s) "
        f"(breaking={diff.breaking_count}, non_breaking={diff.non_breaking_count}, "
        f"uncertain={diff.uncertain_count}); primary={primary_rule}"
    )
    level_b = (
        f"Tree-sitter AST verified {len(matched_refs)} reference(s) in "
        f"{candidate.consumer_file_path} matching '{matched_endpoint}' "
        f"(status={exp_impact.value})"
        if matched_refs
        else (
            f"Tree-sitter scanned {candidate.consumer_file_path} ({len(all_refs)} ref(s)) and "
            "confirmed NO reference to evolved paths"
        )
    )

    if level_d_text:
        gt_status = GroundTruthStatus.CONFIRMED_MIGRATION
        conf_level = ConfidenceLevel.HIGH
        ev_level: Literal[
            "A_ONLY", "A_PLUS_B_STATIC", "A_B_C_BREAKAGE", "A_B_D_MIGRATION", "UNVERIFIED"
        ] = "A_B_D_MIGRATION"
    elif candidate.observed_breakage_note.strip():
        gt_status = candidate.ground_truth_override or GroundTruthStatus.CONFIRMED_BREAKING
        conf_level = ConfidenceLevel.HIGH
        ev_level = "A_B_C_BREAKAGE"
    elif exp_cat == ChangeCategory.UNCERTAIN or exp_abstain:
        gt_status = GroundTruthStatus.UNCERTAIN
        conf_level = ConfidenceLevel.MEDIUM
        ev_level = "A_PLUS_B_STATIC"
    elif exp_impact == ReferenceStatus.NO_REFERENCE_FOUND or not exp_breaking:
        gt_status = GroundTruthStatus.CONFIRMED_NON_BREAKING
        conf_level = ConfidenceLevel.HIGH
        ev_level = "A_PLUS_B_STATIC"
    else:
        gt_status = candidate.ground_truth_override or GroundTruthStatus.POSSIBLE_BREAKING
        conf_level = ConfidenceLevel.MEDIUM
        ev_level = "A_PLUS_B_STATIC"

    limits = [
        "Static real-consumer provenance only; no arbitrary third-party test suite executed.",
        (
            f"Sliced OpenAPI contract retains {spec_task.target_paths} "
            "preserving full upstream SHA-256."
        ),
    ]
    if ev_level == "A_PLUS_B_STATIC":
        limits.append(
            "Level A (spec diff) + Level B (static AST ref) observed without Level C breakage."
        )

    gt_evidence = GroundTruthEvidence(
        level_a_structural_change=level_a,
        level_b_consumer_impact=level_b,
        level_c_observed_breakage=candidate.observed_breakage_note.strip(),
        level_d_observed_migration=level_d_text,
        evidence_level_achieved=ev_level,
        limitations=limits,
    )

    # 6. Persist compact verified fixture bundle under output_dir/<record_id>/
    case_dir = output_dir / candidate.record_id
    cons_rel = f"consumer/{Path(candidate.consumer_file_path).name}"
    (case_dir / "consumer").mkdir(parents=True, exist_ok=True)
    (case_dir / cons_rel).write_bytes(excerpt_bytes)
    (case_dir / "v1.json").write_bytes(scoped_old_bytes)
    (case_dir / "v2.json").write_bytes(scoped_new_bytes)
    full_notice = (
        f"{attr_notice}\n"
        f"Spec Attribution: https://github.com/{spec_task.api_spec_repository} "
        f"({spec_spdx})\n"
        f"Pinned Consumer Commit: {resolved_commit}\n"
        f"Source File Path: {candidate.consumer_file_path} "
        f"(lines {start_line}-{end_line}, full SHA-256={full_file_sha})\n"
    )
    (case_dir / "NOTICE.txt").write_text(full_notice, encoding="utf-8")

    # Use ADAPTED_SOURCE_DERIVED for sliced excerpts and DIRECT_SOURCE_EXTRACT for full files
    cons_origin = (
        ConsumerOriginClassification.DIRECT_SOURCE_EXTRACT
        if start_line == 1 and end_line == len(raw_text.splitlines())
        else ConsumerOriginClassification.ADAPTED_SOURCE_DERIVED
    )
    first_matched = (matched_refs or all_refs)[0]
    target_ep = matched_endpoint or (spec_task.target_paths[0] if spec_task.target_paths else "")
    matching_changes = [
        c
        for c in diff.changes
        if target_ep and (c.endpoint == target_ep or c.endpoint.endswith(f" {target_ep}"))
    ]
    matched_method = (first_matched.http_method or "").upper()
    method_matches = [
        c for c in matching_changes if matched_method and c.method.upper() == matched_method
    ]
    preferred_changes = (
        [c for c in method_matches if c.category == exp_cat]
        or method_matches
        or [c for c in matching_changes if c.category == exp_cat]
        or matching_changes
    )
    primary_chg = (
        preferred_changes[0]
        if preferred_changes
        else (diff.changes[0] if diff.changes else None)
    )
    req_ptrs: list[str] = []
    if primary_chg is not None and primary_chg.endpoint:
        req_ptrs.append(primary_chg.endpoint)
    elif target_ep:
        req_ptrs.append(target_ep)
    if not candidate.is_negative_unused_control:
        req_ptrs.append(Path(candidate.consumer_file_path).name)

    record = RealConsumerBenchmarkRecord(
        dataset_version="v1.2",
        record_id=candidate.record_id,
        api_family_id=spec_task.family_id,
        api_provider=spec_task.api_provider,
        api_spec_repository=spec_task.api_spec_repository,
        api_spec_commit_old=spec_task.api_spec_commit_old,
        api_spec_commit_new=spec_task.api_spec_commit_new,
        api_spec_file_old=spec_task.api_spec_file_old,
        api_spec_file_new=spec_task.api_spec_file_new,
        api_spec_sha256_old=sha256_hex(old_spec_full_bytes),
        api_spec_sha256_new=sha256_hex(new_spec_full_bytes),
        consumer_repository=candidate.consumer_repository,
        consumer_commit=resolved_commit,
        consumer_file_path=candidate.consumer_file_path,
        consumer_file_sha256=full_file_sha,
        consumer_language=lang,
        consumer_origin_classification=cons_origin,
        spec_origin_classification=SpecOriginClassification.DIRECT_SOURCE_EXTRACT,
        license_spdx=spdx,
        license_evidence_url=lic_url,
        evolution_category=spec_task.evolution_category,
        migration_commit=candidate.migration_commit.strip().lower(),
        migration_evidence_url=mig_evidence_url,
        ground_truth_status=gt_status,
        ground_truth_evidence=gt_evidence,
        confidence_level=conf_level,
        execution_evidence_scope="none",
        split=spec_task.default_split,
        collection_timestamp=now_iso,
        spec_license_spdx=spec_spdx,
        consumer_license_spdx=spdx,
        attribution_notice=attr_notice,
        consumer_repo_is_fork=is_fork,
        consumer_fork_parent=fork_parent,
        before_migration_commit=before_mig_sha,
        excerpt_file_path=f"{case_dir.as_posix()}/{cons_rel}",
        excerpt_start_line=start_line,
        excerpt_end_line=end_line,
        excerpt_sha256=excerpt_digest,
        scoped_old_spec_file=f"{case_dir.as_posix()}/v1.json",
        scoped_new_spec_file=f"{case_dir.as_posix()}/v2.json",
        scoped_old_spec_sha256=sha256_hex(scoped_old_bytes),
        scoped_new_spec_sha256=sha256_hex(scoped_new_bytes),
        ast_matched_endpoint=matched_endpoint or first_matched.endpoint_candidate,
        ast_matched_http_method=first_matched.http_method,
        expected_breaking=exp_breaking,
        expected_change_category=exp_cat,
        expected_consumer_impact=exp_impact,
        expected_abstain=exp_abstain,
        required_evidence_pointers=req_ptrs,
        notes=spec_task.description,
    )

    meta_payload = {
        **record.to_tracebench_record().model_dump(mode="json"),
        "old_spec_file": "v1.json",
        "new_spec_file": "v2.json",
        "consumer_dir": "consumer",
        "real_consumer_record": record.model_dump(mode="json"),
    }
    (case_dir / "metadata.json").write_text(
        json.dumps(meta_payload, indent=2) + "\n", encoding="utf-8"
    )

    return record, MiningCandidateOutcome(
        candidate_id=candidate.record_id,
        api_family_id=spec_task.family_id,
        api_spec_repository=spec_task.api_spec_repository,
        consumer_repository=candidate.consumer_repository,
        consumer_file_path=candidate.consumer_file_path,
        consumer_commit=resolved_commit,
        license_spdx=spdx,
        is_fork=is_fork,
        outcome="ACCEPTED",
        reason=f"Accepted with ground_truth={gt_status.value} ({ev_level})",
        checked_at=now_iso,
    )


_VENDORED_PATH_MARKERS: tuple[str, ...] = (
    "site-packages/",
    "node_modules/",
    "/vendor/",
    "vendor/",
    "/api_resources/",
    "lib/generated/",
    "/dist/",
    "third_party/",
    "openworker-archive/",
    "detect_secrets/",
    "twilio-shim/",
)


def is_vendored_or_generated_path(file_path: str, repo_slug: str = "") -> bool:
    """Return True if path points to a vendored dependency, server shim, or secret detector."""
    norm = file_path.replace("\\", "/").lower()
    if any(marker in norm for marker in _VENDORED_PATH_MARKERS):
        return True
    rlow = repo_slug.lower()
    return "detect-secrets" in rlow or rlow.endswith("-shim")


def discover_candidates_from_github(
    client: GitHubApiClient,
    *,
    family_id: str,
    api_spec_repository: str,
    code_queries: list[str],
    commit_queries: list[str] | None = None,
    per_query_limit: int = 8,
    excluded_repos: set[str] | None = None,
) -> tuple[list[CandidateTarget], list[MiningCandidateOutcome]]:
    """Query GitHub /search/code and /search/commits deterministically, logging rejections."""
    now_iso = datetime.now(UTC).isoformat()
    seen_pairs: set[tuple[str, str]] = set()
    targets: list[CandidateTarget] = []
    outcomes: list[MiningCandidateOutcome] = []
    blocked_repos = {r.lower() for r in (excluded_repos or set())}

    def _safe_slug_id(prefix: str, repo: str, path: str) -> str:
        raw = f"{prefix}_{repo}_{path}".lower()
        clean = re.sub(r"[^a-z0-9]+", "_", raw).strip("_")
        suffix = sha256_hex(f"{repo}:{path}".encode())[:6]
        return f"{clean[:48]}_{suffix}"

    for cq in code_queries:
        res = client.get_json(f"search/code?q={urllib.parse.quote(cq)}&per_page={per_query_limit}")
        items = res.get("items", []) if isinstance(res, dict) else []
        for it in items:
            if not isinstance(it, dict):
                continue
            repo_obj = it.get("repository") or {}
            repo_name = str(repo_obj.get("full_name") or "").strip()
            fpath = str(it.get("path") or "").strip()
            if not repo_name or not fpath:
                continue
            key = (repo_name.lower(), fpath)
            if key in seen_pairs:
                continue
            seen_pairs.add(key)

            cand_id = _safe_slug_id(f"m032_{family_id}", repo_name, fpath)
            if repo_name.lower() in blocked_repos:
                outcomes.append(
                    MiningCandidateOutcome(
                        candidate_id=cand_id,
                        api_family_id=family_id,
                        api_spec_repository=api_spec_repository,
                        consumer_repository=repo_name,
                        consumer_file_path=fpath,
                        outcome="QUARANTINED_LEAKAGE_RISK",
                        reason=(
                            "Repository reserved for another split to prevent cross-split leakage"
                        ),
                        checked_at=now_iso,
                    )
                )
                continue
            if is_vendored_or_generated_path(fpath, repo_name):
                outcomes.append(
                    MiningCandidateOutcome(
                        candidate_id=cand_id,
                        api_family_id=family_id,
                        api_spec_repository=api_spec_repository,
                        consumer_repository=repo_name,
                        consumer_file_path=fpath,
                        outcome="REJECTED_VENDORED_OR_GENERATED",
                        reason=f"Skipped vendored/generated dependency path '{fpath}'",
                        checked_at=now_iso,
                    )
                )
                continue
            targets.append(
                CandidateTarget(
                    record_id=cand_id,
                    family_id=family_id,
                    consumer_repository=repo_name,
                    consumer_file_path=fpath,
                )
            )

    for cmq in (commit_queries or []):
        res = client.get_json(
            f"search/commits?q={urllib.parse.quote(cmq)}&per_page={per_query_limit}"
        )
        items = res.get("items", []) if isinstance(res, dict) else []
        for it in items:
            if not isinstance(it, dict):
                continue
            repo_obj = it.get("repository") or {}
            repo_name = str(repo_obj.get("full_name") or "").strip()
            sha = str(it.get("sha") or "").strip().lower()
            if not repo_name or not _HEX_40_RE.match(sha):
                continue
            try:
                cinfo = client.get_json(f"repos/{repo_name}/commits/{sha}")
            except Exception as exc:
                outcomes.append(
                    MiningCandidateOutcome(
                        candidate_id=f"{family_id}_{sha[:12]}",
                        api_family_id=family_id,
                        api_spec_repository=api_spec_repository,
                        consumer_repository=repo_name,
                        consumer_file_path="",
                        consumer_commit=sha,
                        outcome="REJECTED_FETCH_OR_LIMIT",
                        reason=f"Commit lookup failed: {exc}",
                        checked_at=now_iso,
                    )
                )
                continue
            files = cinfo.get("files") if isinstance(cinfo, dict) else []
            for f in files or []:
                if not isinstance(f, dict):
                    continue
                fpath = str(f.get("filename") or "").strip()
                if Path(fpath).suffix.lower() not in _EXT_TO_LANG:
                    continue
                key = (repo_name.lower(), fpath)
                if key in seen_pairs:
                    continue
                seen_pairs.add(key)
                cand_id = _safe_slug_id(f"m032_mig_{family_id}", repo_name, fpath)
                if is_vendored_or_generated_path(fpath, repo_name):
                    outcomes.append(
                        MiningCandidateOutcome(
                            candidate_id=cand_id,
                            api_family_id=family_id,
                            api_spec_repository=api_spec_repository,
                            consumer_repository=repo_name,
                            consumer_file_path=fpath,
                            consumer_commit=sha,
                            outcome="REJECTED_VENDORED_OR_GENERATED",
                            reason=f"Skipped vendored/generated migration file '{fpath}'",
                            checked_at=now_iso,
                        )
                    )
                    continue
                targets.append(
                    CandidateTarget(
                        record_id=cand_id,
                        family_id=family_id,
                        consumer_repository=repo_name,
                        consumer_file_path=fpath,
                        migration_commit=sha,
                    )
                )
                break

    return targets, outcomes


def write_mining_artifacts(
    *,
    accepted: list[RealConsumerBenchmarkRecord],
    outcomes: list[MiningCandidateOutcome],
    tracebench_path: Path = Path("data/tracebench/real_oss_consumers_v1_2.jsonl"),
    candidates_log_path: Path = Path("data/manifests/real_consumer_candidates_v1_2.jsonl"),
) -> None:
    """Persist verified v1.2 real OSS consumer records and full discovery audit log."""
    tracebench_path.parent.mkdir(parents=True, exist_ok=True)
    candidates_log_path.parent.mkdir(parents=True, exist_ok=True)

    rec_lines = "\n".join(r.model_dump_json() for r in accepted) + ("\n" if accepted else "")
    cand_lines = "\n".join(o.model_dump_json() for o in outcomes) + ("\n" if outcomes else "")
    tracebench_path.write_text(rec_lines, encoding="utf-8")
    candidates_log_path.write_text(cand_lines, encoding="utf-8")

