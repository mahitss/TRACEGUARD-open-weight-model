"""FastAPI modular monolith entrypoint for TRACEGUARD M002."""

from __future__ import annotations

import re
import subprocess
import tempfile
import threading
import time
import uuid
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Annotated, Any

from fastapi import Depends, FastAPI, File, Form, Request, UploadFile
from fastapi.responses import JSONResponse
from packages.consumer_analyzer.analyzer import analyze_consumer_workspace
from packages.contracts.parser import parse_openapi_bytes
from packages.diff_engine.engine import diff_specs
from packages.diff_engine.oasdiff_runner import OasdiffRunner
from packages.domain.config import (
    LEGACY_UNASSIGNED_TENANT_ID,
    CredentialConfigurationError,
    TraceGuardSettings,
    get_settings,
)
from packages.domain.errors import (
    BinaryIntegrityError,
    NotFoundError,
    SubprocessExecutionError,
    TraceGuardError,
)
from packages.domain.logging import configure_logging, get_logger
from packages.domain.models import (
    AnalysisReport,
    ConsumerScanResult,
    Finding,
    SemanticConfidenceLevel,
    SpecEvidenceSource,
)
from packages.evidence.builder import build_findings
from packages.evidence.graph import build_and_verify_evidence_graph
from packages.evidence.validator import (
    spec_evidence_from_document,
    validate_report_citations,
)
from packages.inference.providers import create_inference_provider
from packages.security.archive import safe_extract_zip
from packages.security.limits import read_bounded_async_upload, validate_consumer_repo_id
from pydantic import BaseModel, Field, model_validator

from apps.api.auth import (
    AuthenticationError,
    AuthPrincipal,
    CredentialStore,
    InMemorySettingsCredentialStore,
    require_auth_principal,
)
from apps.api.storage import RunRepository, validate_run_id

logger = get_logger(__name__)

DEFAULT_HEALTH_PROBE_TTL_SECONDS = 30.0
MAX_CITATION_FINDINGS = 500
MAX_CITATION_CONSUMER_FILES = 200
MAX_CITATION_FILE_KEY_CHARS = 512
MAX_CITATION_FILE_CONTENT_BYTES = 2_097_152  # 2 MiB per consumer file
MAX_CITATION_TOTAL_CONTENT_BYTES = 10_485_760  # 10 MiB total consumer files
MAX_CITATION_SPEC_TEXT_BYTES = 10_485_760  # 10 MiB raw spec text per side
MAX_CITATION_SPEC_ID_CHARS = 256
_VERSION_TOKEN_RE = re.compile(r"\b\d+\.\d+(?:\.\d+)?(?:-[A-Za-z0-9._-]+)?\b")


class _RequestBodyTooLarge(Exception):
    """Internal control-flow signal raised when streamed body exceeds limit."""


class RequestBodySizeLimitMiddleware:
    """Pure ASGI middleware enforcing ``max_request_body_bytes`` without buffering.

    Handles:
    - Fast-path rejection of declared ``Content-Length`` exceeding the limit.
    - Rejection of malformed/negative/duplicate ``Content-Length`` headers.
    - Incremental byte counting on ``http.request`` chunks so spoofed
      ``Content-Length`` headers and chunked transfer encodings cannot bypass
      the limit.
    """

    def __init__(self, app: Any, *, default_settings: TraceGuardSettings | None = None) -> None:
        self._app = app
        self._default_settings = default_settings

    def _effective_max_bytes(self, scope: dict[str, Any]) -> int:
        asgi_app = scope.get("app")
        state = getattr(asgi_app, "state", None)
        cfg: TraceGuardSettings | None = getattr(state, "settings", None)
        if cfg is None:
            cfg = self._default_settings
        if cfg is not None:
            return int(cfg.max_request_body_bytes)
        return 62_914_560

    @staticmethod
    async def _send_json_error(
        send: Callable[[dict[str, Any]], Any],
        *,
        status_code: int,
        code: str,
        message: str,
        details: dict[str, Any] | None = None,
    ) -> None:
        import json as _json

        payload = _json.dumps(
            {"error": {"code": code, "message": message, "details": details or {}}}
        ).encode("utf-8")
        await send(
            {
                "type": "http.response.start",
                "status": status_code,
                "headers": [
                    (b"content-type", b"application/json"),
                    (b"content-length", str(len(payload)).encode("ascii")),
                ],
            }
        )
        await send({"type": "http.response.body", "body": payload})

    async def __call__(
        self,
        scope: dict[str, Any],
        receive: Callable[[], Any],
        send: Callable[[dict[str, Any]], Any],
    ) -> None:
        if scope.get("type") != "http":
            await self._app(scope, receive, send)
            return

        max_bytes = self._effective_max_bytes(scope)
        raw_headers = scope.get("headers") or []
        cl_values = [val for key, val in raw_headers if key.lower() == b"content-length"]

        if len(cl_values) > 1:
            await self._send_json_error(
                send,
                status_code=400,
                code="INVALID_CONTENT_LENGTH",
                message="duplicate content-length header",
            )
            return

        if len(cl_values) == 1:
            try:
                declared = int(cl_values[0].decode("ascii").strip())
            except (UnicodeDecodeError, ValueError):
                await self._send_json_error(
                    send,
                    status_code=400,
                    code="INVALID_CONTENT_LENGTH",
                    message="invalid content-length header",
                )
                return
            if declared < 0:
                await self._send_json_error(
                    send,
                    status_code=400,
                    code="INVALID_CONTENT_LENGTH",
                    message="invalid content-length header",
                )
                return
            if declared > max_bytes:
                await self._send_json_error(
                    send,
                    status_code=413,
                    code="RESOURCE_LIMIT_EXCEEDED",
                    message="request body exceeds maximum allowed size",
                    details={"max_bytes": max_bytes},
                )
                return

        bytes_seen = 0
        response_started = False

        async def _bounded_receive() -> dict[str, Any]:
            nonlocal bytes_seen
            message: dict[str, Any] = await receive()
            if message.get("type") == "http.request":
                chunk = message.get("body", b"")
                bytes_seen += len(chunk)
                if bytes_seen > max_bytes:
                    raise _RequestBodyTooLarge()
            return message

        async def _tracking_send(message: dict[str, Any]) -> None:
            nonlocal response_started
            if message.get("type") == "http.response.start":
                response_started = True
            await send(message)

        try:
            await self._app(scope, _bounded_receive, _tracking_send)
        except _RequestBodyTooLarge:
            if not response_started:
                await self._send_json_error(
                    send,
                    status_code=413,
                    code="RESOURCE_LIMIT_EXCEEDED",
                    message="request body exceeds maximum allowed size",
                    details={"max_bytes": max_bytes},
                )
            else:
                raise


@dataclass(frozen=True, slots=True)
class OasdiffProbeResult:
    """Sanitized, cacheable result of probing the pinned oasdiff binary."""

    ready: bool
    version: str
    status: str
    checked_at: float


def _sanitize_version(raw_output: str, expected_version: str) -> str:
    if not isinstance(raw_output, str):
        return ""
    match = _VERSION_TOKEN_RE.search(raw_output)
    if match is not None:
        return match.group(0)[:32]
    if expected_version and expected_version in raw_output:
        return expected_version[:32]
    return ""


class OasdiffHealthProbe:
    """Thread-safe TTL-cached health probe that never exposes paths or stderr."""

    def __init__(
        self,
        settings: TraceGuardSettings,
        *,
        cache_ttl_seconds: float = DEFAULT_HEALTH_PROBE_TTL_SECONDS,
        runner_fn: Callable[[], tuple[Any, Any, str]] | None = None,
    ) -> None:
        self._settings = settings
        self._cache_ttl_seconds = max(0.0, float(cache_ttl_seconds))
        self._runner_fn = runner_fn
        self._lock = threading.Lock()
        self._cached: OasdiffProbeResult | None = None

    def check(self, *, force: bool = False) -> OasdiffProbeResult:
        """Return cached probe result or execute a bounded sanitized probe."""
        now = time.monotonic()
        with self._lock:
            if (
                not force
                and self._cached is not None
                and (now - self._cached.checked_at) < self._cache_ttl_seconds
            ):
                return self._cached

            result = self._execute_probe(now)
            self._cached = result
            return result

    def _execute_probe(self, checked_at: float) -> OasdiffProbeResult:
        try:
            if self._runner_fn is not None:
                _, _, raw_ver = self._runner_fn()
            else:
                _, _, raw_ver = OasdiffRunner(self._settings).resolve_and_verify_binary()
            safe_ver = _sanitize_version(raw_ver, self._settings.oasdiff_version)
            if not safe_ver:
                logger.warning(
                    "Health probe returned unexpected version format",
                    extra={"event": "health_probe_failed", "probe_status": "error"},
                )
                return OasdiffProbeResult(
                    ready=False,
                    version="",
                    status="error",
                    checked_at=checked_at,
                )
            return OasdiffProbeResult(
                ready=True,
                version=safe_ver,
                status="ok",
                checked_at=checked_at,
            )
        except subprocess.TimeoutExpired:
            status = "timeout"
            error_type = "TimeoutExpired"
        except SubprocessExecutionError as exc:
            status = "timeout" if "timed out" in exc.message.lower() else "error"
            error_type = type(exc).__name__
        except BinaryIntegrityError as exc:
            status = "missing" if "not found" in exc.message.lower() else "integrity_error"
            error_type = type(exc).__name__
        except Exception as exc:
            status = "error"
            error_type = type(exc).__name__

        logger.warning(
            "Health probe failed",
            extra={
                "event": "health_probe_failed",
                "probe_status": status,
                "error_type": error_type,
            },
        )
        return OasdiffProbeResult(
            ready=False,
            version="",
            status=status,
            checked_at=checked_at,
        )

    def clear(self) -> None:
        """Clear cached probe state on shutdown."""
        with self._lock:
            self._cached = None


def _require_app_started(request: Request) -> None:
    if not getattr(request.app.state, "started", False):
        raise TraceGuardError(
            "service unavailable",
            code="SERVICE_UNAVAILABLE",
            status_code=503,
        )


def _get_active_settings(request: Request) -> TraceGuardSettings:
    _require_app_started(request)
    cfg: TraceGuardSettings | None = getattr(request.app.state, "settings", None)
    if cfg is None:
        raise TraceGuardError("service unavailable", code="SERVICE_UNAVAILABLE", status_code=503)
    return cfg


def _get_active_repository(request: Request) -> RunRepository:
    _require_app_started(request)
    repo: RunRepository | None = getattr(request.app.state, "run_repository", None)
    if repo is None:
        raise TraceGuardError("service unavailable", code="SERVICE_UNAVAILABLE", status_code=503)
    return repo


class CitationValidationRequest(BaseModel):
    """Bounded payload for validating citations against consumer and spec evidence sources."""

    findings: list[Finding] = Field(max_length=MAX_CITATION_FINDINGS)
    consumer_files: dict[str, str] = Field(default_factory=dict)
    old_spec: SpecEvidenceSource | None = None
    new_spec: SpecEvidenceSource | None = None
    strict: bool = False

    @model_validator(mode="after")
    def _validate_bounds(self) -> CitationValidationRequest:
        if len(self.consumer_files) > MAX_CITATION_CONSUMER_FILES:
            raise ValueError(
                f"consumer_files exceeds maximum entry count ({MAX_CITATION_CONSUMER_FILES})"
            )
        total_bytes = 0
        for file_key, content in self.consumer_files.items():
            if not file_key or len(file_key) > MAX_CITATION_FILE_KEY_CHARS or "\x00" in file_key:
                raise ValueError("invalid consumer_files key")
            size = len(content.encode("utf-8"))
            if size > MAX_CITATION_FILE_CONTENT_BYTES:
                raise ValueError(
                    f"consumer file exceeds maximum size ({MAX_CITATION_FILE_CONTENT_BYTES} bytes)"
                )
            total_bytes += size
            if total_bytes > MAX_CITATION_TOTAL_CONTENT_BYTES:
                raise ValueError(
                    f"consumer_files total size exceeds limit ({MAX_CITATION_TOTAL_CONTENT_BYTES})"
                )
        for spec_src in (self.old_spec, self.new_spec):
            if spec_src is not None:
                if len(spec_src.spec_id) > MAX_CITATION_SPEC_ID_CHARS:
                    raise ValueError(
                        f"spec_id exceeds maximum length ({MAX_CITATION_SPEC_ID_CHARS})"
                    )
                if len(spec_src.raw_text.encode("utf-8")) > MAX_CITATION_SPEC_TEXT_BYTES:
                    raise ValueError(
                        f"spec raw_text exceeds maximum size ({MAX_CITATION_SPEC_TEXT_BYTES} bytes)"
                    )
        return self


def create_app(
    settings: TraceGuardSettings | None = None,
    *,
    credential_store: CredentialStore | None = None,
    run_repository: RunRepository | None = None,
    oasdiff_probe: OasdiffHealthProbe | None = None,
    health_probe_ttl_seconds: float = DEFAULT_HEALTH_PROBE_TTL_SECONDS,
    oasdiff_probe_fn: Callable[[], tuple[Any, Any, str]] | None = None,
) -> FastAPI:
    """Build configured FastAPI application instance with managed lifespan.

    Side-effect guarantee (WP-2C):
    - Calling ``create_app()`` does not open databases, reconfigure logging, or
      execute subprocesses. Startup validation, repository initialization, and
      the initial sanitized ``oasdiff`` health probe run strictly inside the
      FastAPI ``lifespan`` handler.
    - Only resources created by this app instance are disposed on shutdown or
      startup rollback. Caller-injected resources remain caller-owned.
    - Public: ``GET /health`` (cached, sanitized status).
    - Protected (requires verified ``AuthPrincipal``): all ``/v1/*`` routes.
      Persistence is tenant-scoped via ``principal.tenant_id`` (WP-2B).
    """

    @asynccontextmanager
    async def lifespan(application: FastAPI) -> AsyncIterator[None]:
        application.state.started = False
        owned_repo: RunRepository | None = None
        active_probe: OasdiffHealthProbe | None = None
        owns_repo = run_repository is None
        owns_probe = oasdiff_probe is None
        shut_down = False

        try:
            # 1. Resolve effective settings & configure logging
            cfg = settings if settings is not None else get_settings()
            configure_logging(cfg.log_level)

            # 2-4. Validate startup policy, production credentials, and tenant IDs
            cfg.validate_for_api_startup()

            # 5. Initialize or validate credential store
            store: CredentialStore = (
                credential_store
                if credential_store is not None
                else InMemorySettingsCredentialStore(settings=cfg)
            )
            store_records = store.get_records()
            if any(rec.tenant_id == LEGACY_UNASSIGNED_TENANT_ID for rec in store_records):
                raise CredentialConfigurationError("reserved tenant identifier is forbidden")

            # 6. Initialize repository (owned unless caller-injected)
            if owns_repo:
                owned_repo = RunRepository(
                    cfg.sqlite_db_path,
                    busy_timeout_ms=cfg.sqlite_busy_timeout_ms,
                )
                active_repo = owned_repo
            else:
                assert run_repository is not None
                active_repo = run_repository

            # 7. Initialize cached sanitized health probe and run startup check
            if owns_probe:
                active_probe = OasdiffHealthProbe(
                    cfg,
                    cache_ttl_seconds=health_probe_ttl_seconds,
                    runner_fn=oasdiff_probe_fn,
                )
            else:
                active_probe = oasdiff_probe
            if active_probe is not None:
                active_probe.check(force=True)

            # 8. Publish initialized resources to app.state
            application.state.settings = cfg
            application.state.credential_store = store
            application.state.run_repository = active_repo
            application.state.oasdiff_probe = active_probe
            application.state.started = True
        except Exception:
            application.state.started = False
            if owns_repo and owned_repo is not None:
                try:
                    owned_repo.dispose()
                except Exception as cleanup_exc:
                    logger.warning(
                        "Failed to dispose repository during startup rollback",
                        extra={
                            "event": "startup_cleanup_error",
                            "error_type": type(cleanup_exc).__name__,
                        },
                    )
                finally:
                    owned_repo = None
            if owns_probe and active_probe is not None:
                active_probe.clear()
            application.state.settings = None
            application.state.credential_store = None
            application.state.run_repository = None
            application.state.oasdiff_probe = None
            raise

        try:
            yield
        finally:
            if not shut_down:
                shut_down = True
                application.state.started = False
                if owns_repo and owned_repo is not None:
                    try:
                        owned_repo.dispose()
                    except Exception as cleanup_exc:
                        logger.warning(
                            "Failed to dispose repository during shutdown",
                            extra={
                                "event": "shutdown_cleanup_error",
                                "error_type": type(cleanup_exc).__name__,
                            },
                        )
                    finally:
                        owned_repo = None
                if owns_probe and active_probe is not None:
                    active_probe.clear()
                application.state.settings = None
                application.state.credential_store = None
                application.state.run_repository = None
                application.state.oasdiff_probe = None

    app = FastAPI(
        title="TRACEGUARD API",
        version="0.2.0",
        description=(
            "Deterministic OpenAPI evolution analysis, Tree-sitter AST "
            "consumer grounding, and evidence validation."
        ),
        lifespan=lifespan,
    )
    app.add_middleware(RequestBodySizeLimitMiddleware, default_settings=settings)
    app.state.started = False
    app.state.settings = None
    app.state.credential_store = None
    app.state.run_repository = None
    app.state.oasdiff_probe = None

    @app.exception_handler(AuthenticationError)
    async def authentication_error_handler(
        _request: Request, exc: AuthenticationError
    ) -> JSONResponse:
        return JSONResponse(
            status_code=exc.status_code,
            content={"error": {"code": exc.code, "message": exc.message}},
            headers={"WWW-Authenticate": "Bearer"},
        )

    @app.exception_handler(TraceGuardError)
    async def traceguard_error_handler(_request: Request, exc: TraceGuardError) -> JSONResponse:
        logger.warning(
            "TraceGuard domain error",
            extra={"error_code": exc.code, "status_code": exc.status_code, "details": exc.details},
        )
        return JSONResponse(
            status_code=exc.status_code,
            content={"error": {"code": exc.code, "message": exc.message, "details": exc.details}},
        )

    @app.get("/health")
    def health(request: Request) -> JSONResponse:
        if not getattr(request.app.state, "started", False):
            return JSONResponse(
                status_code=503,
                content={
                    "status": "unavailable",
                    "oasdiff_ready": False,
                    "oasdiff_version": "",
                    "oasdiff_status": "unavailable",
                    "inference_mode": "unknown",
                    "inference_available": False,
                },
            )
        cfg: TraceGuardSettings = request.app.state.settings
        probe: OasdiffHealthProbe = request.app.state.oasdiff_probe
        probe_res = probe.check()
        provider = create_inference_provider(cfg)
        inf_health = provider.check_health()

        return JSONResponse(
            status_code=200,
            content={
                "status": "ok" if probe_res.ready else "degraded",
                "oasdiff_ready": probe_res.ready,
                "oasdiff_version": probe_res.version,
                "oasdiff_status": probe_res.status,
                "inference_mode": inf_health.mode,
                "inference_available": inf_health.available,
            },
        )

    @app.post("/v1/analyze", response_model=AnalysisReport)
    async def analyze_specs(
        request: Request,
        old_spec: Annotated[UploadFile, File(...)],
        new_spec: Annotated[UploadFile, File(...)],
        principal: Annotated[AuthPrincipal, Depends(require_auth_principal)],
        consumer_repo_id: Annotated[str, Form()] = "uploaded_consumer",
        consumer_zip: Annotated[UploadFile | None, File()] = None,
    ) -> AnalysisReport:
        cfg = _get_active_settings(request)
        repo = _get_active_repository(request)
        clean_consumer_repo_id = validate_consumer_repo_id(consumer_repo_id)
        consumer_repo_id = clean_consumer_repo_id
        try:
            old_bytes = await read_bounded_async_upload(
                old_spec,
                max_bytes=cfg.max_spec_bytes,
                label="old_spec",
            )
            old_doc = parse_openapi_bytes(
                old_bytes, spec_id=old_spec.filename or "old_spec", settings=cfg
            )
            del old_bytes

            new_bytes = await read_bounded_async_upload(
                new_spec,
                max_bytes=cfg.max_spec_bytes,
                label="new_spec",
            )
            new_doc = parse_openapi_bytes(
                new_bytes, spec_id=new_spec.filename or "new_spec", settings=cfg
            )
            del new_bytes

            diff_res = diff_specs(old_doc, new_doc, settings=cfg)

            files_map: dict[str, str] = {}
            if consumer_zip is not None:
                zip_bytes = await read_bounded_async_upload(
                    consumer_zip,
                    max_bytes=cfg.max_archive_bytes,
                    label="consumer_zip",
                )
                try:
                    with tempfile.TemporaryDirectory(prefix="traceguard_consumer_") as tmpdir:
                        extract_dir = Path(tmpdir) / "repo"
                        safe_extract_zip(
                            zip_bytes,
                            extract_dir,
                            max_files=cfg.max_archive_files,
                            max_uncompressed_bytes=cfg.max_archive_bytes,
                        )
                        del zip_bytes
                        scan_res, files_map = analyze_consumer_workspace(
                            extract_dir,
                            consumer_repo_id=consumer_repo_id,
                            settings=cfg,
                        )
                except Exception:
                    zip_bytes = b""
                    raise
            else:
                scan_res = ConsumerScanResult(consumer_repo_id=consumer_repo_id)
        finally:
            await old_spec.close()
            await new_spec.close()
            if consumer_zip is not None:
                await consumer_zip.close()

        old_ev = spec_evidence_from_document(old_doc)
        new_ev = spec_evidence_from_document(new_doc)
        findings = validate_report_citations(
            build_findings(
                diff_res,
                scan_res,
                files_map,
                old_spec=old_doc,
                new_spec=new_doc,
                max_schema_ref_depth=cfg.max_schema_ref_depth,
            ),
            files_map,
            old_spec=old_ev,
            new_spec=new_ev,
            strict=False,
        )
        ev_graph, findings = build_and_verify_evidence_graph(
            findings,
            files_map,
            old_spec=old_ev,
            new_spec=new_ev,
        )
        provider = create_inference_provider(cfg)
        run_id = f"run-{uuid.uuid4().hex[:12]}"
        report = AnalysisReport(
            schema_version="1.4",
            run_id=run_id,
            old_spec_sha256=old_doc.canonical_sha256,
            new_spec_sha256=new_doc.canonical_sha256,
            consumer_repo_id=consumer_repo_id,
            oasdiff_version=diff_res.oasdiff_version,
            inference_mode=provider.mode,
            findings=findings,
            unsupported_files=scan_res.unsupported_files,
            warnings=old_doc.warnings + new_doc.warnings + scan_res.resource_warnings,
            operation_summary={
                "total_findings": len(findings),
                "operation_findings": sum(1 for f in findings if f.operation_identity is not None),
                "confirmed_breaking_operations": sum(
                    1
                    for f in findings
                    if f.operation_identity is not None
                    and f.change_category.value == "BREAKING"
                    and f.confidence_status.value == "CONFIRMED_REFERENCE"
                ),
                "ambiguous_or_unsupported_findings": sum(
                    1
                    for f in findings
                    if f.confidence_status.value in ("POSSIBLE_REFERENCE", "ANALYSIS_UNSUPPORTED")
                ),
                "method_mismatch_exclusions": sum(
                    f.method_mismatch_skipped_count for f in findings
                ),
            },
            semantic_summary={
                "confirmed_findings": sum(
                    1
                    for f in findings
                    if f.semantic_confidence == SemanticConfidenceLevel.CONFIRMED
                ),
                "possible_findings": sum(
                    1 for f in findings if f.semantic_confidence == SemanticConfidenceLevel.POSSIBLE
                ),
                "uncertain_findings": sum(
                    1
                    for f in findings
                    if f.semantic_confidence == SemanticConfidenceLevel.UNCERTAIN
                ),
                "unsupported_findings": sum(
                    1
                    for f in findings
                    if f.semantic_confidence == SemanticConfidenceLevel.UNSUPPORTED
                ),
                "no_impact_findings": sum(
                    1
                    for f in findings
                    if f.semantic_confidence == SemanticConfidenceLevel.NO_IMPACT
                ),
                "consumer_breaking_findings": sum(
                    1
                    for f in findings
                    if f.schema_assessment is not None and f.schema_assessment.consumer_breaking
                ),
                "structurally_breaking_findings": sum(
                    1
                    for f in findings
                    if f.schema_assessment is not None and f.schema_assessment.structurally_breaking
                ),
                "request_expressions_resolved": len(scan_res.resolved_requests),
                "response_usages_consumed": sum(
                    1 for u in scan_res.response_usages if u.actually_consumed
                ),
                "evidence_unique_files": ev_graph.unique_source_files,
                "evidence_unique_hashes": ev_graph.unique_source_hashes,
                "evidence_unique_pointers": ev_graph.unique_json_pointers,
                "evidence_duplicate_citations": ev_graph.duplicate_citations_count,
                "evidence_orphan_nodes": len(ev_graph.orphan_node_ids),
            },
            evidence_graph=ev_graph,
        )
        repo.save_report(report, tenant_id=principal.tenant_id)
        logger.info(
            "Completed deterministic analysis run",
            extra={
                "run_id": run_id,
                "tenant_id": principal.tenant_id,
                "key_id": principal.key_id,
            },
        )
        return report

    @app.get("/v1/runs/{run_id}", response_model=AnalysisReport)
    def get_run(
        request: Request,
        run_id: str,
        principal: Annotated[AuthPrincipal, Depends(require_auth_principal)],
    ) -> AnalysisReport:
        repo = _get_active_repository(request)
        clean_run_id = validate_run_id(run_id)
        report = repo.get_report(clean_run_id, tenant_id=principal.tenant_id)
        if report is None:
            raise NotFoundError("Analysis run not found")
        return report

    @app.post("/v1/evidence/validate", response_model=list[Finding])
    def validate_evidence(
        request: Request,
        payload: CitationValidationRequest,
        _principal: Annotated[AuthPrincipal, Depends(require_auth_principal)],
    ) -> list[Finding]:
        _require_app_started(request)
        return validate_report_citations(
            payload.findings,
            payload.consumer_files,
            old_spec=payload.old_spec,
            new_spec=payload.new_spec,
            strict=payload.strict,
        )

    return app


_lazy_app: FastAPI | None = None


def __getattr__(name: str) -> Any:
    """Lazily construct module-level ``app`` to avoid import-time side effects."""
    global _lazy_app
    if name == "app":
        if _lazy_app is None:
            _lazy_app = create_app()
        return _lazy_app
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
