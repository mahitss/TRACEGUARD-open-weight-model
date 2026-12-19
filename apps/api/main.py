"""FastAPI modular monolith entrypoint for TRACEGUARD M002."""

from __future__ import annotations

import tempfile
import uuid
from pathlib import Path
from typing import Annotated, Any

from fastapi import Depends, FastAPI, File, Form, Request, UploadFile
from fastapi.responses import JSONResponse
from packages.consumer_analyzer.analyzer import analyze_consumer_workspace
from packages.contracts.parser import parse_openapi_bytes
from packages.diff_engine.engine import diff_specs
from packages.diff_engine.oasdiff_runner import OasdiffRunner
from packages.domain.config import TraceGuardSettings, get_settings
from packages.domain.errors import NotFoundError, TraceGuardError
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
from packages.security.limits import read_bounded_async_upload
from pydantic import BaseModel, Field

from apps.api.auth import (
    AuthenticationError,
    AuthPrincipal,
    CredentialStore,
    InMemorySettingsCredentialStore,
    require_auth_principal,
)
from apps.api.storage import RunRepository, validate_run_id

logger = get_logger(__name__)


class CitationValidationRequest(BaseModel):
    """Payload for validating citations against consumer and spec evidence sources."""

    findings: list[Finding]
    consumer_files: dict[str, str] = Field(default_factory=dict)
    old_spec: SpecEvidenceSource | None = None
    new_spec: SpecEvidenceSource | None = None
    strict: bool = False


def create_app(
    settings: TraceGuardSettings | None = None,
    *,
    credential_store: CredentialStore | None = None,
) -> FastAPI:
    """Build configured FastAPI application instance.

    Route policy (WP-2A):
    - Public: ``GET /health`` (operational health check; sanitization deferred
      to WP-2C / Phase 5).
    - Protected (requires verified ``AuthPrincipal``): all ``/v1/*`` routes.
      Persistence is tenant-scoped via ``principal.tenant_id`` (WP-2B).
    """
    cfg = settings or get_settings()
    configure_logging(cfg.log_level)
    store: CredentialStore = (
        credential_store
        if credential_store is not None
        else InMemorySettingsCredentialStore(settings=cfg)
    )

    app = FastAPI(
        title="TRACEGUARD API",
        version="0.2.0",
        description=(
            "Deterministic OpenAPI evolution analysis, Tree-sitter AST "
            "consumer grounding, and evidence validation."
        ),
    )
    app.state.settings = cfg
    app.state.credential_store = store
    repo = RunRepository(cfg.sqlite_db_path, busy_timeout_ms=cfg.sqlite_busy_timeout_ms)
    app.state.run_repository = repo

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
    def health() -> dict[str, Any]:
        provider = create_inference_provider(cfg)
        inf_health = provider.check_health()
        oasdiff_ok = False
        oasdiff_ver = ""
        try:
            _, _, oasdiff_ver = OasdiffRunner(cfg).resolve_and_verify_binary()
            oasdiff_ok = True
        except TraceGuardError as exc:
            oasdiff_ver = exc.message

        return {
            "status": "ok" if oasdiff_ok else "degraded",
            "oasdiff_ready": oasdiff_ok,
            "oasdiff_version": oasdiff_ver,
            "inference_mode": inf_health.mode,
            "inference_available": inf_health.available,
        }

    @app.post("/v1/analyze", response_model=AnalysisReport)
    async def analyze_specs(
        old_spec: Annotated[UploadFile, File(...)],
        new_spec: Annotated[UploadFile, File(...)],
        principal: Annotated[AuthPrincipal, Depends(require_auth_principal)],
        consumer_repo_id: Annotated[str, Form()] = "uploaded_consumer",
        consumer_zip: Annotated[UploadFile | None, File()] = None,
    ) -> AnalysisReport:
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
        run_id: str,
        principal: Annotated[AuthPrincipal, Depends(require_auth_principal)],
    ) -> AnalysisReport:
        clean_run_id = validate_run_id(run_id)
        report = repo.get_report(clean_run_id, tenant_id=principal.tenant_id)
        if report is None:
            raise NotFoundError("Analysis run not found")
        return report

    @app.post("/v1/evidence/validate", response_model=list[Finding])
    def validate_evidence(
        payload: CitationValidationRequest,
        _principal: Annotated[AuthPrincipal, Depends(require_auth_principal)],
    ) -> list[Finding]:
        return validate_report_citations(
            payload.findings,
            payload.consumer_files,
            old_spec=payload.old_spec,
            new_spec=payload.new_spec,
            strict=payload.strict,
        )

    return app


app = create_app()
