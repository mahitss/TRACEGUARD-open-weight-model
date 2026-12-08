"""Controlled fixture-only execution oracle harness (Python, TypeScript, JavaScript).

Trust boundary & non-sandbox security notice (H-01 / H-02):
- ONLY executes repository-authored, reviewed fixtures resolving strictly inside the fixed
  application-level boundary `APPROVED_ORACLE_FIXTURES_ROOT` (`tests/fixtures/execution_oracles`).
- Does NOT accept any caller override for `allowlist_root`, rejects `..` traversal, absolute
  paths, symlinks anywhere in fixture/member paths, and non-regular files.
- Arbitrary user-uploaded consumer repositories (e.g. `POST /v1/analyze`) NEVER reach this
  module and remain strictly static-analysis-only via Tree-sitter.
- Process-level network guards (Python `socket.getaddrinfo`/`connect`/`connect_ex` hooks and
  Node `globalThis.fetch` interception) are cooperative defense-in-depth helpers ONLY and are
  NOT a kernel-level sandbox: bypasses exist via native extensions (`ctypes`/C/N-API), child
  subprocesses, raw sockets (`node:net`/`http.client` quirks), or direct OS syscalls.
"""

from __future__ import annotations

import hashlib
import http.server
import json
import os
import re
import shutil
import socketserver
import stat
import subprocess
import sys
import tempfile
import threading
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Final, Literal
from urllib.parse import parse_qs, urlparse

from pydantic import BaseModel, ConfigDict, Field

from packages.domain.errors import SecurityViolationError, SubprocessExecutionError
from packages.domain.models import (
    ChangeCategory,
    ExecutionOracleStatus,
    ExecutionOracleTranscript,
    OracleStageOutcome,
)

# Fixed, non-caller-overridable repository root for approved oracle fixtures
APPROVED_ORACLE_FIXTURES_ROOT: Final[Path] = (
    Path(__file__).resolve().parents[2] / "tests" / "fixtures" / "execution_oracles"
).resolve()
DEFAULT_ORACLE_FIXTURES_ROOT: Final[Path] = APPROVED_ORACLE_FIXTURES_ROOT

ISOLATION_MODE = "temp_workspace_scrubbed_env_cooperative_host_guard_not_sandbox"
ISOLATION_LIMITATIONS: Final[list[str]] = [
    (
        "NOT a kernel/OS sandbox (no container, VM, seccomp, or AppArmor); Python/Node network "
        "hooks are cooperative process-level guards only."
    ),
    (
        "Bypass vectors exist for arbitrary untrusted code: native C/ctypes extensions, child "
        "subprocesses, alternate socket/DNS/WebSocket APIs, and direct syscalls."
    ),
    (
        "Protected strictly by non-overridable fixture allowlist (APPROVED_ORACLE_FIXTURES_ROOT); "
        "uploaded consumer repositories remain statically analyzed only and NEVER execute."
    ),
]

_PY_WRAPPER = r'''
import os, runpy, socket, sys
from pathlib import Path

_ALLOWED_HOSTS = {"127.0.0.1", "localhost", "::1"}
_orig_connect = socket.socket.connect
_orig_connect_ex = socket.socket.connect_ex
_orig_getaddrinfo = socket.getaddrinfo

def _check_host(host):
    cleaned = str(host or "").strip().lower()
    if cleaned not in _ALLOWED_HOSTS:
        raise PermissionError(
            f"Outbound network egress blocked by TRACEGUARD oracle guard: {cleaned}"
        )

def _check_addr(address):
    if isinstance(address, tuple) and address:
        _check_host(address[0])

def _guarded_getaddrinfo(host, port, family=0, type=0, proto=0, flags=0):
    _check_host(host)
    return _orig_getaddrinfo(host, port, family, type, proto, flags)

def _guarded_connect(self, address):
    _check_addr(address)
    return _orig_connect(self, address)

def _guarded_connect_ex(self, address):
    _check_addr(address)
    return _orig_connect_ex(self, address)

socket.getaddrinfo = _guarded_getaddrinfo
socket.socket.connect = _guarded_connect
socket.socket.connect_ex = _guarded_connect_ex

target = sys.argv[1]
sys.argv = [target]
sys.path.insert(0, str(Path(target).resolve().parent))
runpy.run_path(target, run_name="__main__")
'''

_NODE_GUARD_PRELOAD = r'''
const origFetch = globalThis.fetch;
globalThis.fetch = async (input, init) => {
  const url = typeof input === "string" ? input : (input && input.url) || String(input);
  let parsed;
  try {
    parsed = new URL(url);
  } catch (e) {
    throw new Error(`Invalid URL blocked by TRACEGUARD oracle guard: ${url}`);
  }
  if (!["127.0.0.1", "localhost"].includes(parsed.hostname)) {
    throw new Error(
      `Outbound network egress blocked by TRACEGUARD oracle guard: ${parsed.hostname}`
    );
  }
  return origFetch(input, init);
};
'''


class OracleRouteRule(BaseModel):
    """Deterministic HTTP mock rule representing a contract endpoint version."""

    model_config = ConfigDict(extra="forbid")

    method: str
    path: str
    status_code: int = 200
    required_query_params: list[str] = Field(default_factory=list)
    forbidden_query_params: list[str] = Field(default_factory=list)
    required_headers: dict[str, str] = Field(default_factory=dict)
    required_body_fields: list[str] = Field(default_factory=list)
    body_enums: dict[str, list[str]] = Field(default_factory=dict)
    response_body: dict[str, Any] = Field(default_factory=dict)
    inconclusive_on_unknown_param: str = ""


class OracleContractSpec(BaseModel):
    """Declarative two-version mock contract & runner specification for an oracle fixture."""

    model_config = ConfigDict(extra="forbid")

    oracle_id: str
    record_id: str
    language: Literal["python", "typescript", "javascript"]
    consumer_entrypoint: str
    migrated_entrypoint: str = ""
    expected_change_category: ChangeCategory
    inconclusive_reason: str = ""
    old_routes: list[OracleRouteRule]
    new_routes: list[OracleRouteRule]
    notes: str = ""


def _sha256_bytes(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest().lower()


def canonical_transcript_sha256(transcript: ExecutionOracleTranscript) -> str:
    """Compute canonical SHA-256 checksum excluding transcript_sha256 itself."""
    payload = transcript.model_dump(mode="json", exclude={"transcript_sha256"})
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode(
        "utf-8"
    )
    return _sha256_bytes(encoded)


def write_verified_oracle_transcript(
    transcript: ExecutionOracleTranscript,
    out_path: Path,
) -> ExecutionOracleTranscript:
    """Stamp tamper-evident SHA-256 hash onto transcript and persist atomically."""
    digest = canonical_transcript_sha256(transcript)
    stamped = transcript.model_copy(update={"transcript_sha256": digest})
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(stamped.model_dump_json(indent=2) + "\n", encoding="utf-8")
    return stamped


def load_and_verify_oracle_transcript(
    transcript_path: Path,
    *,
    expected_sha256: str | None = None,
) -> ExecutionOracleTranscript:
    """Load an oracle transcript from disk and verify its embedded SHA-256 integrity."""
    if not transcript_path.exists() or not transcript_path.is_file():
        raise SecurityViolationError(f"Execution oracle transcript missing: {transcript_path}")
    transcript = ExecutionOracleTranscript.model_validate_json(
        transcript_path.read_text(encoding="utf-8")
    )
    computed = canonical_transcript_sha256(transcript)
    if not transcript.transcript_sha256 or transcript.transcript_sha256.lower() != computed:
        raise SecurityViolationError(
            f"Oracle transcript checksum mismatch for {transcript_path.name}",
            details={"stored": transcript.transcript_sha256, "computed": computed},
        )
    if expected_sha256 and expected_sha256.strip().lower() != computed:
        raise SecurityViolationError(
            f"Oracle transcript hash differs from manifest expectation for {transcript_path.name}",
            details={"expected": expected_sha256.lower(), "actual": computed},
        )
    return transcript


def _get_approved_oracle_root() -> Path:
    """Return fixed application-level oracle fixtures boundary (no caller overrides)."""
    return APPROVED_ORACLE_FIXTURES_ROOT.resolve()


def _reject_symlinks_to_root(target: Path, approved_root: Path) -> None:
    """Verify neither target nor any intermediate parent down to approved_root is a symlink."""
    cur = target
    while True:
        if cur.is_symlink():
            raise SecurityViolationError(
                f"Symlink path rejected by execution oracle boundary: {cur}"
            )
        try:
            if cur.resolve() == approved_root:
                break
        except OSError:
            pass
        parent = cur.parent
        if parent == cur:
            break
        cur = parent


def _resolve_approved_fixture_dir(fixture_dir: Path) -> Path:
    """Resolve fixture_dir strictly inside non-overridable APPROVED_ORACLE_FIXTURES_ROOT."""
    if "\x00" in str(fixture_dir):
        raise SecurityViolationError("Null byte rejected in fixture directory path")
    approved_root = _get_approved_oracle_root()
    candidate = (
        fixture_dir
        if fixture_dir.is_absolute()
        else (Path.cwd() / fixture_dir)
    )
    if fixture_dir.is_symlink():
        raise SecurityViolationError(f"Symlink oracle fixture rejected: {fixture_dir}")
    target_resolved = candidate.resolve()
    if approved_root not in target_resolved.parents or target_resolved == approved_root:
        raise SecurityViolationError(
            "Execution oracle refuses paths outside fixed approved fixture boundary",
            details={
                "fixture_dir": str(target_resolved),
                "approved_root": str(approved_root),
            },
        )
    _reject_symlinks_to_root(candidate, approved_root)
    if not target_resolved.is_dir():
        raise SecurityViolationError(f"Oracle fixture directory does not exist: {target_resolved}")
    return target_resolved


def _resolve_fixture_member(
    fixture_dir: Path,
    rel_path_str: str,
    *,
    require_regular_file: bool = True,
) -> Path:
    """Canonically resolve an entrypoint or spec path strictly inside an individual fixture dir."""
    raw = rel_path_str.strip()
    if not raw or "\x00" in raw:
        raise SecurityViolationError("Empty or null-containing fixture member path rejected")
    if raw.startswith(("/", "\\")) or Path(raw).is_absolute():
        raise SecurityViolationError(
            f"Absolute path forbidden inside oracle fixture manifest: {rel_path_str}"
        )
    # Detect Windows drive letters even on POSIX or vice versa
    if len(raw) >= 2 and raw[1] == ":" and raw[0].isalpha():
        raise SecurityViolationError(
            f"Drive-prefixed path forbidden inside oracle fixture manifest: {rel_path_str}"
        )

    parts = [p for p in re.split(r"[\\/]+", raw) if p]
    if not parts or any(p in (".", "..") for p in parts):
        raise SecurityViolationError(
            f"Path traversal segment forbidden inside oracle fixture manifest: {rel_path_str}"
        )

    cur = fixture_dir
    for part in parts:
        cur = cur / part
        if cur.is_symlink():
            raise SecurityViolationError(
                f"Symlink component rejected inside oracle fixture: {rel_path_str}"
            )

    fixture_resolved = fixture_dir.resolve()
    target_resolved = cur.resolve()
    if fixture_resolved not in target_resolved.parents:
        raise SecurityViolationError(
            f"Resolved path escapes fixture directory boundary: {rel_path_str}",
            details={"fixture_dir": str(fixture_resolved), "target": str(target_resolved)},
        )

    if not cur.exists():
        raise SecurityViolationError(
            f"Declared fixture member file does not exist: {rel_path_str}"
        )
    if require_regular_file:
        st = cur.lstat()
        if not stat.S_ISREG(st.st_mode):
            raise SecurityViolationError(
                f"Fixture member must be a regular non-symlink file: {rel_path_str}"
            )
    return target_resolved


def _node_major_minor(node_bin: str) -> tuple[int, int]:
    proc = subprocess.run(  # noqa: S603
        [node_bin, "--version"],
        capture_output=True,
        text=True,
        timeout=5,
        check=False,
    )
    match = re.search(r"v?(\d+)\.(\d+)", proc.stdout.strip())
    if not match:
        return (0, 0)
    return int(match.group(1)), int(match.group(2))


class _ReusableLoopbackServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True


def _serve_routes(
    routes: list[OracleRouteRule],
) -> tuple[_ReusableLoopbackServer, threading.Thread, str, dict[str, Any]]:
    last_observed: dict[str, Any] = {"status": None}

    class _Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:
            return

        def _handle(self, method: str) -> None:
            parsed = urlparse(self.path)
            query = parse_qs(parsed.query, keep_blank_values=True)
            content_len = int(self.headers.get("Content-Length") or "0")
            raw_body = self.rfile.read(min(content_len, 1_048_576)) if content_len > 0 else b""
            body_json: dict[str, Any] = {}
            if raw_body:
                try:
                    loaded = json.loads(raw_body.decode("utf-8"))
                    if isinstance(loaded, dict):
                        body_json = loaded
                except json.JSONDecodeError:
                    self._send_json(400, {"error": "invalid_json"})
                    return

            matched = next(
                (r for r in routes if r.method.upper() == method and r.path == parsed.path),
                None,
            )
            if matched is None:
                self._send_json(404, {"error": "endpoint_not_found", "path": parsed.path})
                return

            if (
                matched.inconclusive_on_unknown_param
                and matched.inconclusive_on_unknown_param in query
            ):
                self._send_json(
                    200,
                    {"oracle_inconclusive": True, "param": matched.inconclusive_on_unknown_param},
                )
                return

            for q in matched.required_query_params:
                if q not in query or not any(v.strip() for v in query[q]):
                    self._send_json(400, {"error": "missing_required_query_param", "param": q})
                    return

            for fq in matched.forbidden_query_params:
                if fq in query:
                    self._send_json(400, {"error": "unknown_query_param_rejected", "param": fq})
                    return

            for hk, hv in matched.required_headers.items():
                actual = self.headers.get(hk, "")
                if actual != hv:
                    self._send_json(401, {"error": "missing_or_invalid_auth", "header": hk})
                    return

            for bf in matched.required_body_fields:
                if bf not in body_json:
                    self._send_json(400, {"error": "missing_required_body_field", "field": bf})
                    return

            for field, allowed in matched.body_enums.items():
                if field in body_json and str(body_json[field]) not in allowed:
                    self._send_json(
                        422,
                        {"error": "enum_value_rejected", "field": field, "allowed": allowed},
                    )
                    return

            self._send_json(matched.status_code, matched.response_body)

        def _send_json(self, status_code: int, payload: dict[str, Any]) -> None:
            last_observed["status"] = status_code
            encoded = json.dumps(payload, ensure_ascii=True).encode("utf-8")
            self.send_response(status_code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(encoded)))
            self.end_headers()
            self.wfile.write(encoded)

        def do_GET(self) -> None:
            self._handle("GET")

        def do_POST(self) -> None:
            self._handle("POST")

        def do_PUT(self) -> None:
            self._handle("PUT")

        def do_PATCH(self) -> None:
            self._handle("PATCH")

        def do_DELETE(self) -> None:
            self._handle("DELETE")

    srv = _ReusableLoopbackServer(("127.0.0.1", 0), _Handler)
    port = int(srv.server_address[1])
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    return srv, thread, f"http://127.0.0.1:{port}", last_observed


def _sanitized_oracle_env(base_url: str) -> dict[str, str]:
    allow = ("PATH", "PATHEXT", "SYSTEMROOT", "COMSPEC", "TEMP", "TMP", "HOME", "LANG")
    env = {k: v for k in allow if (v := os.environ.get(k)) is not None}
    env["TRACEGUARD_ORACLE_BASE_URL"] = base_url
    env["PYTHONNOUSERSITE"] = "1"
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["HTTP_PROXY"] = ""
    env["HTTPS_PROXY"] = ""
    env["ALL_PROXY"] = ""
    env["NO_PROXY"] = "127.0.0.1,localhost"
    return env


def _classify_error_class(returncode: int, http_status: int | None, stderr: str) -> str:
    if returncode == 0:
        return ""
    if "blocked by TRACEGUARD oracle guard" in stderr or "PermissionError" in stderr:
        return "NetworkGuardBlocked"
    if "KeyError" in stderr:
        return "KeyError"
    if "TypeError" in stderr:
        return "TypeError"
    if "ValueError" in stderr:
        return "ValueError"
    if "HTTPError" in stderr or (http_status is not None and http_status >= 400):
        return f"HTTP_{http_status or 400}"
    if "AssertionError" in stderr or "Error:" in stderr:
        return "AssertionOrRuntimeError"
    return f"ExitCode_{returncode}"


def _run_stage_subprocess(
    *,
    stage_name: Literal[
        "old_contract_old_consumer",
        "new_contract_unchanged_consumer",
        "new_contract_migrated_consumer",
    ],
    language: Literal["python", "typescript", "javascript"],
    script_rel: str,
    fixture_dir: Path,
    routes: list[OracleRouteRule],
    timeout_seconds: int = 15,
    max_output_bytes: int = 16_384,
) -> OracleStageOutcome:
    src_script = _resolve_fixture_member(fixture_dir, script_rel, require_regular_file=True)

    with tempfile.TemporaryDirectory(prefix="tg_oracle_") as tmp_dir_str:
        tmp_dir = Path(tmp_dir_str)
        target_script = tmp_dir / src_script.name
        # Copy raw bytes from verified regular file without following symlinks
        target_script.write_bytes(src_script.read_bytes())

        srv, thread, base_url, observed = _serve_routes(routes)
        t0 = time.monotonic()
        try:
            env = _sanitized_oracle_env(base_url)
            if language == "python":
                wrapper = tmp_dir / "_tg_py_runner.py"
                wrapper.write_text(_PY_WRAPPER, encoding="utf-8")
                cmd = [sys.executable, "-I", str(wrapper), str(target_script)]
            else:
                node_bin = shutil.which("node")
                if not node_bin:
                    raise SubprocessExecutionError("Node.js runtime not found for JS/TS oracle")
                if language == "typescript":
                    maj, min_v = _node_major_minor(node_bin)
                    if (maj, min_v) < (22, 6):
                        raise SubprocessExecutionError(
                            f"Node >= 22.6 required for TS type-stripping; found {maj}.{min_v}"
                        )
                guard_file = tmp_dir / "_tg_node_guard.mjs"
                guard_file.write_text(_NODE_GUARD_PRELOAD, encoding="utf-8")
                cmd = [node_bin, "--import", guard_file.as_uri(), str(target_script)]

            proc = subprocess.run(  # noqa: S603
                cmd,
                cwd=str(tmp_dir),
                env=env,
                shell=False,
                capture_output=True,
                timeout=timeout_seconds,
                check=False,
            )
            elapsed_ms = int((time.monotonic() - t0) * 1000)
            stdout = (proc.stdout or b"")[:max_output_bytes].decode("utf-8", errors="replace")
            stderr = (proc.stderr or b"")[:max_output_bytes].decode("utf-8", errors="replace")
            http_status: int | None = observed.get("status")
            outcome: Literal["PASS", "FAIL", "INCONCLUSIVE"] = (
                "PASS" if proc.returncode == 0 else "FAIL"
            )
            return OracleStageOutcome(
                stage_name=stage_name,
                outcome=outcome,
                exit_code=proc.returncode,
                http_status=http_status,
                error_class=_classify_error_class(proc.returncode, http_status, stderr),
                stdout_excerpt=stdout.strip()[-400:],
                stderr_excerpt=stderr.strip()[-400:],
                duration_ms=max(0, elapsed_ms),
            )
        finally:
            srv.shutdown()
            srv.server_close()
            thread.join(timeout=2)


def run_execution_oracle_fixture(
    fixture_dir: Path,
    *,
    timeout_seconds: int = 15,
) -> ExecutionOracleTranscript:
    """Execute a repository-authored fixture confined to APPROVED_ORACLE_FIXTURES_ROOT."""
    resolved_dir = _resolve_approved_fixture_dir(fixture_dir)
    spec_path = _resolve_fixture_member(resolved_dir, "oracle_spec.json", require_regular_file=True)

    spec = OracleContractSpec.model_validate_json(spec_path.read_text(encoding="utf-8"))
    consumer_file = _resolve_fixture_member(
        resolved_dir, spec.consumer_entrypoint, require_regular_file=True
    )
    if spec.migrated_entrypoint.strip():
        _resolve_fixture_member(
            resolved_dir, spec.migrated_entrypoint, require_regular_file=True
        )

    consumer_sha = _sha256_bytes(consumer_file.read_bytes())

    runtime_ver = (
        f"python {sys.version.split()[0]}"
        if spec.language == "python"
        else f"node v{'.'.join(str(x) for x in _node_major_minor(shutil.which('node') or 'node'))}"
    )

    stage1 = _run_stage_subprocess(
        stage_name="old_contract_old_consumer",
        language=spec.language,
        script_rel=spec.consumer_entrypoint,
        fixture_dir=resolved_dir,
        routes=spec.old_routes,
        timeout_seconds=timeout_seconds,
    )

    if spec.expected_change_category == ChangeCategory.UNCERTAIN or spec.inconclusive_reason:
        stage2 = OracleStageOutcome(
            stage_name="new_contract_unchanged_consumer",
            outcome="INCONCLUSIVE",
            exit_code=0,
            http_status=None,
            error_class="UNRESOLVED_SERVER_BEHAVIOR",
            stdout_excerpt="",
            stderr_excerpt=spec.inconclusive_reason[:400],
            duration_ms=0,
        )
        overall = ExecutionOracleStatus.INCONCLUSIVE
        stage3: OracleStageOutcome | None = None
    else:
        stage2 = _run_stage_subprocess(
            stage_name="new_contract_unchanged_consumer",
            language=spec.language,
            script_rel=spec.consumer_entrypoint,
            fixture_dir=resolved_dir,
            routes=spec.new_routes,
            timeout_seconds=timeout_seconds,
        )
        stage3 = None
        if spec.migrated_entrypoint:
            stage3 = _run_stage_subprocess(
                stage_name="new_contract_migrated_consumer",
                language=spec.language,
                script_rel=spec.migrated_entrypoint,
                fixture_dir=resolved_dir,
                routes=spec.new_routes,
                timeout_seconds=timeout_seconds,
            )

        if stage1.outcome != "PASS":
            overall = ExecutionOracleStatus.INCONCLUSIVE
        elif stage2.outcome == "FAIL":
            overall = (
                ExecutionOracleStatus.MIGRATED_PASS
                if stage3 and stage3.outcome == "PASS"
                else ExecutionOracleStatus.FAIL_BREAKING
            )
        elif stage2.outcome == "PASS":
            overall = ExecutionOracleStatus.PASS_COMPATIBLE
        else:
            overall = ExecutionOracleStatus.INCONCLUSIVE

    transcript = ExecutionOracleTranscript(
        oracle_id=spec.oracle_id,
        record_id=spec.record_id,
        language=spec.language,
        runtime_version=runtime_ver,
        isolation_mode=ISOLATION_MODE,
        isolation_limitations=list(ISOLATION_LIMITATIONS),
        executed_at=datetime.now(UTC).isoformat(),
        fixture_consumer_sha256=consumer_sha,
        stage_old_contract_old_consumer=stage1,
        stage_new_contract_unchanged_consumer=stage2,
        stage_new_contract_migrated_consumer=stage3,
        overall_status=overall,
        expected_change_category=spec.expected_change_category,
        notes=spec.notes,
        transcript_sha256="",
    )
    return transcript.model_copy(
        update={"transcript_sha256": canonical_transcript_sha256(transcript)}
    )
