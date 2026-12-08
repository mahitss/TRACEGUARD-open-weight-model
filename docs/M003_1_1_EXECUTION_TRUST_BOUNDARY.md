# TRACEGUARD — M003.1.1 Execution Trust Boundary & Security Specification

**Milestone:** M003.1.1  
**Target Modules:** [apps/api/main.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/apps/api/main.py), [packages/execution_oracle/runner.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/packages/execution_oracle/runner.py)

---

## 1. Security Boundary Architecture (Verified Separation)

TRACEGUARD maintains a strict **static-vs-execution split**:

| Trust Domain | Input Origin | Execution Permitted? | Analysis & Guard Mechanism | Verification Source |
|---|---|---|---|---|
| **Untrusted Production API Requests (`POST /v1/analyze`)** | Arbitrary user-uploaded OpenAPI YAML/JSON specs and consumer repository `.zip` archives | **`[Verified fact]` NEVER (`0` code execution)** | Streaming chunked upload limits (`H001`), safe YAML/JSON limits + `oasdiff` CLI/parser, safe ZIP traversal/bomb limits, Tree-sitter static AST parsing, redaction & citation verification. AST check proves `apps/api/main.py` has zero imports of `packages.execution_oracle`. | [main.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/apps/api/main.py), [test_api_and_eval.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/tests/integration/test_api_and_eval.py) |
| **Reviewed Offline Benchmark Fixtures (`ora_01`–`ora_15`)** | Git-tracked, human-reviewed synthetic fixture bundles committed under `tests/fixtures/execution_oracles/` | **`[Verified fact]` Controlled offline fixture execution ONLY** | Fixed `APPROVED_ORACLE_FIXTURES_ROOT`, no caller `allowlist_root` override, traversal/symlink/drive/regular-file canonical checks, scrubbed subprocess env, temp workspace byte copy, local loopback `127.0.0.1` mock server, cooperative Python `socket` + Node `globalThis.fetch` hooks, bounded timeout (`15s`). | [runner.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/packages/execution_oracle/runner.py), [test_execution_oracle.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/tests/unit/test_execution_oracle.py) |

---

## 2. Hardened Path & Boundary Controls (`H-01`)

1. **`[Verified fact]` Non-Overridable Fixture Root:** `run_execution_oracle_fixture(fixture_dir: Path, *, timeout_seconds: int = 15)` no longer exposes an `allowlist_root` parameter. The boundary is fixed internally to `APPROVED_ORACLE_FIXTURES_ROOT` (`Path(__file__).resolve().parents[2] / "tests" / "fixtures" / "execution_oracles"`).
2. **`[Verified fact]` Approved Directory Resolution (`_resolve_approved_fixture_dir`):**
   - Rejects null bytes (`\x00`).
   - Rejects symlinks on `fixture_dir` and intermediate components up to `APPROVED_ORACLE_FIXTURES_ROOT` via `_reject_symlinks_to_root()`.
   - Verifies resolved path is a strict proper subdirectory (`APPROVED_ORACLE_FIXTURES_ROOT in target_resolved.parents` and `target_resolved != APPROVED_ORACLE_FIXTURES_ROOT`).
3. **`[Verified fact]` Manifest Member Resolution (`_resolve_fixture_member`):**
   - Applied identically to `oracle_spec.json`, `consumer_entrypoint`, and optional `migrated_entrypoint`.
   - Rejects empty/whitespace/null strings, leading `/` or `\`, `Path.is_absolute()`, Windows drive prefixes (`C:...`), `.` and `..` segments anywhere in path parts, any symlink segment (`Path.is_symlink()`), resolved escape outside `fixture_dir`, missing targets, and non-regular files (`not stat.S_ISREG(lstat.st_mode)`).
4. **`[Verified fact]` Non-Symlink-Following Staging Copy:** Subprocess staging reads raw bytes (`src_script.read_bytes()`) after validation and writes them to an ephemeral `tempfile.TemporaryDirectory`.

---

## 3. Non-Sandbox Reality & Explicit Bypass Vectors (`H-02`)

- **`[Verified fact]` Declared Mode:** `ISOLATION_MODE = "temp_workspace_scrubbed_env_cooperative_host_guard_not_sandbox"`.
- **`[Known limitation]` NOT a Security Sandbox:** Python `socket` monkey-patching (`getaddrinfo`, `connect`, `connect_ex`) and Node `globalThis.fetch` interception are **cooperative process-level guards**, NOT a kernel/OS sandbox (no container namespace, VM, seccomp-BPF filter, AppArmor/SELinux profile, or Windows Job Object network restriction).
- **`[Known limitation]` Concrete Bypass Vectors if Untrusted Code Were Ever Executed:**
  1. **Native Extensions / FFI:** Python `ctypes`/`cffi`/compiled C extensions or Node N-API/native `.node` addons calling OS `connect()`/`WSAConnect()` directly without going through patched Python `socket` methods or `globalThis.fetch`.
  2. **Child Subprocesses:** Any script spawning a child process (`subprocess.run`, `os.system`, `node:child_process`, `curl`, PowerShell, binaries) outside the parent wrapper or using alternate Node core HTTP modules (`node:http`, `node:https`, `node:net`, `node:tls`, `node:dgram`, `undici` lower-level sockets).
  3. **Alternate Network & IPC Channels:** Raw sockets, WebSockets, UDP DNS probes outside `socket.getaddrinfo`, or UNIX domain sockets/named pipes on the host.
  4. **Localhost Loopback Exposure:** Loopback (`127.0.0.1`, `localhost`, `::1`) is intentionally permitted so the script can talk to the ephemeral mock server; sibling host services listening on loopback during that window are reachable.
  5. **Host Filesystem & Resource Access:** Beyond scrubbed env vars and temp CWD, subprocesses run under the current OS user permissions without cgroup memory/CPU caps or seccomp filesystem restrictions (guarded only by `timeout_seconds` and fixture code review).

---

## 4. Requirements Before Executing Untrusted or Real-World Repositories (`[Engineering recommendation]` / `[Unresolved risk]`)

1. **Mandatory PR Review Gate:** Every addition or edit under `tests/fixtures/execution_oracles/` requires explicit security review treating fixture code as trusted repository test code.
2. **Future Containerized Sandbox Prerequisite (M003.2+):** Executing real upstream third-party SDK test suites or arbitrary code MUST NOT reuse `packages/execution_oracle/runner.py` directly on the host; it requires an isolated ephemeral Linux container or microVM with `--network=none` (or private veth to an isolated mock sidecar), `--read-only`, `--cap-drop=ALL`, non-root UID, PID/memory/CPU limits, and seccomp profile.
3. **`[Unresolved risk]` Test Monkeypatch Scope:** Regression tests in [test_execution_oracle.py](file:///c:/Users/pc/OneDrive/Desktop/TRACEGUARD/tests/unit/test_execution_oracle.py) verify blocked behavior inside `tmp_path` by monkeypatching internal `_get_approved_oracle_root`; production code contains no caller parameter to replicate that override.
