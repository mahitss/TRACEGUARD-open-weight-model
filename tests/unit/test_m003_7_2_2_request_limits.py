"""Adversarial request-body limit and input-validation tests for M003.7.2.2 WP-2D."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from apps.api.main import (
    MAX_CITATION_CONSUMER_FILES,
    MAX_CITATION_FILE_CONTENT_BYTES,
    MAX_CITATION_FINDINGS,
    MAX_CITATION_SPEC_ID_CHARS,
    MAX_CITATION_SPEC_TEXT_BYTES,
    CitationValidationRequest,
    RequestBodySizeLimitMiddleware,
    create_app,
)
from fastapi.testclient import TestClient
from packages.domain.config import (
    ApiKeyRecord,
    TraceGuardSettings,
    generate_api_key,
    hash_api_key,
)
from packages.domain.errors import SecurityViolationError
from packages.domain.models import SpecEvidenceSource
from packages.security.limits import validate_consumer_repo_id
from pydantic import ValidationError

pytestmark = pytest.mark.security

_VALID_SPEC = b'{"openapi":"3.0.3","info":{"title":"T","version":"1"},"paths":{}}'


def _ok_probe() -> tuple[Path, str, str]:
    return Path("bin/oasdiff"), "0" * 64, "oasdiff version 1.42.0"


def _make_auth(tmp_path: Path, db_name: str, **kwargs: Any) -> tuple[TraceGuardSettings, str]:
    raw_key = generate_api_key("test")
    now = datetime.now(UTC)
    rec = ApiKeyRecord(
        key_id="k-wp2d",
        tenant_id="tenant-wp2d",
        environment="test",
        sha256_digest=hash_api_key(raw_key),
        created_at=now - timedelta(hours=1),
        expires_at=now + timedelta(days=1),
    )
    cfg = TraceGuardSettings(
        _env_file=None,  # type: ignore[call-arg]
        env="test",
        sqlite_db_path=tmp_path / db_name,
        api_keys=(rec,),
        **kwargs,
    )
    return cfg, raw_key


def _make_finding(idx: int) -> dict[str, Any]:
    return {
        "finding_id": f"f-{idx}",
        "source_document_hash": "a:b",
        "old_spec_ref": "old:$",
        "new_spec_ref": "new:$",
        "affected_endpoint": "GET /v1/x",
        "change_category": "BREAKING",
        "evidence_location": "old:$",
        "consumer_repo_id": "demo",
        "consumer_citations": [],
        "spec_citations": [],
        "analysis_method": "oasdiff",
        "confidence_status": "NO_REFERENCE_FOUND",
        "summary": "x",
        "uncertain_reasons": [],
    }


# ---------------------------------------------------------------------------
# 1. Outer RequestBodySizeLimitMiddleware
# ---------------------------------------------------------------------------


def test_outer_body_limit_enforced_on_json_and_multipart(tmp_path: Path) -> None:
    cfg, raw_key = _make_auth(tmp_path, "body.db", max_request_body_bytes=1024)
    app = create_app(cfg, oasdiff_probe_fn=_ok_probe)
    hdrs = {"Authorization": f"Bearer {raw_key}", "Content-Type": "application/json"}
    with TestClient(app) as client:
        # Exact limit succeeds
        prefix = b'{"findings":[],"consumer_files":{"a":"'
        suffix = b'"}}'
        pad = 1024 - len(prefix) - len(suffix)
        assert pad >= 0
        exact = prefix + (b"x" * pad) + suffix
        assert len(exact) == 1024
        assert client.post("/v1/evidence/validate", headers=hdrs, content=exact).status_code == 200

        # Limit + 1 byte rejected cleanly with 413
        over = prefix + (b"x" * (pad + 1)) + suffix
        resp = client.post("/v1/evidence/validate", headers=hdrs, content=over)
        assert resp.status_code == 413
        assert resp.json()["error"]["code"] == "RESOURCE_LIMIT_EXCEEDED"

        # Oversized multipart upload blocked by outer middleware
        big_spec = b'{"openapi":"3.0.3","info":{"title":"T","version":"1"},"paths":{},"p":"' + (
            b"z" * 1200
        ) + b'"}'
        mp_resp = client.post(
            "/v1/analyze",
            headers={"Authorization": f"Bearer {raw_key}"},
            files={
                "old_spec": ("v1.json", big_spec, "application/json"),
                "new_spec": ("v2.json", _VALID_SPEC, "application/json"),
            },
        )
        assert mp_resp.status_code == 413
        assert mp_resp.json()["error"]["code"] == "RESOURCE_LIMIT_EXCEEDED"


@pytest.mark.asyncio
async def test_middleware_handles_spoofed_chunked_duplicate_and_malformed_cl(
    tmp_path: Path,
) -> None:
    cfg, _ = _make_auth(tmp_path, "mw.db", max_request_body_bytes=1024)

    async def _echo_app(
        _scope: dict[str, Any],
        receive: Any,
        send: Any,
    ) -> None:
        while True:
            msg = await receive()
            if not msg.get("more_body", False):
                break
        await send(
            {
                "type": "http.response.start",
                "status": 200,
                "headers": [(b"content-type", b"text/plain")],
            }
        )
        await send({"type": "http.response.body", "body": b"ok"})

    mw = RequestBodySizeLimitMiddleware(_echo_app, default_settings=cfg)

    async def _invoke(
        headers: list[tuple[bytes, bytes]],
        chunks: list[bytes],
    ) -> tuple[int, bytes]:
        sent: list[dict[str, Any]] = []
        idx = 0

        async def _recv() -> dict[str, Any]:
            nonlocal idx
            if idx < len(chunks):
                chunk = chunks[idx]
                idx += 1
                return {"type": "http.request", "body": chunk, "more_body": idx < len(chunks)}
            return {"type": "http.request", "body": b"", "more_body": False}

        async def _send(msg: dict[str, Any]) -> None:
            sent.append(msg)

        scope: dict[str, Any] = {"type": "http", "headers": headers}
        await mw(scope, _recv, _send)
        start = next(m for m in sent if m["type"] == "http.response.start")
        body = b"".join(m.get("body", b"") for m in sent if m["type"] == "http.response.body")
        return int(start["status"]), body

    # 1. Spoofed small Content-Length cannot bypass streaming byte count
    status, body = await _invoke([(b"content-length", b"10")], [b"a" * 600, b"b" * 500])
    assert status == 413
    assert json.loads(body)["error"]["code"] == "RESOURCE_LIMIT_EXCEEDED"

    # 2. Chunked / missing Content-Length exceeding limit -> 413
    status, body = await _invoke([], [b"a" * 700, b"b" * 400])
    assert status == 413
    assert json.loads(body)["error"]["code"] == "RESOURCE_LIMIT_EXCEEDED"

    # 3. Duplicate Content-Length -> 400
    status, body = await _invoke(
        [(b"content-length", b"10"), (b"content-length", b"10")],
        [b"0123456789"],
    )
    assert status == 400
    assert json.loads(body)["error"]["code"] == "INVALID_CONTENT_LENGTH"

    # 4. Malformed & negative Content-Length -> 400
    for bad_cl in (b"not-a-num", b"-5", b"\xff"):
        status, body = await _invoke([(b"content-length", bad_cl)], [b"hi"])
        assert status == 400
        assert json.loads(body)["error"]["code"] == "INVALID_CONTENT_LENGTH"

    # 5. Valid chunked body within limit -> 200
    status, body = await _invoke([], [b"a" * 512, b"b" * 512])
    assert status == 200
    assert body == b"ok"

    # 6. Non-HTTP scope passes through untouched
    passed = False

    async def _ws_app(_s: dict[str, Any], _r: Any, _sn: Any) -> None:
        nonlocal passed
        passed = True

    await RequestBodySizeLimitMiddleware(_ws_app, default_settings=cfg)(
        {"type": "websocket"}, lambda: None, lambda _m: None
    )
    assert passed is True


# ---------------------------------------------------------------------------
# 2. CitationValidationRequest bounds
# ---------------------------------------------------------------------------


def test_citation_validation_request_bounds() -> None:
    # Valid baseline
    req = CitationValidationRequest(
        findings=[_make_finding(0)],  # type: ignore[list-item]
        consumer_files={"src/app.py": "x = 1\n"},
    )
    assert len(req.findings) == 1

    # Too many findings
    with pytest.raises(ValidationError):
        CitationValidationRequest(
            findings=[_make_finding(i) for i in range(MAX_CITATION_FINDINGS + 1)]  # type: ignore[list-item]
        )

    # Too many consumer_files entries
    with pytest.raises(ValidationError, match="maximum entry count"):
        CitationValidationRequest(
            findings=[],
            consumer_files={f"f{i}.py": "a" for i in range(MAX_CITATION_CONSUMER_FILES + 1)},
        )

    # Invalid consumer_files keys
    for bad_key in ("", "a" * 513, "bad\x00key.py"):
        with pytest.raises(ValidationError, match="invalid consumer_files key"):
            CitationValidationRequest(findings=[], consumer_files={bad_key: "x"})

    # Single consumer file > 2 MiB
    with pytest.raises(ValidationError, match="maximum size"):
        CitationValidationRequest(
            findings=[],
            consumer_files={"big.py": "a" * (MAX_CITATION_FILE_CONTENT_BYTES + 1)},
        )

    # Total consumer files > 10 MiB (6 * 1.9 MiB)
    chunk_size = 1_900_000
    with pytest.raises(ValidationError, match="total size exceeds"):
        CitationValidationRequest(
            findings=[],
            consumer_files={f"f{i}.py": "a" * chunk_size for i in range(6)},
        )

    # spec_id > 256 chars
    with pytest.raises(ValidationError, match="spec_id exceeds"):
        CitationValidationRequest(
            findings=[],
            old_spec=SpecEvidenceSource(
                spec_id="s" * (MAX_CITATION_SPEC_ID_CHARS + 1),
                spec_sha256="a" * 64,
            ),
        )

    # raw_text > 10 MiB
    with pytest.raises(ValidationError, match="raw_text exceeds"):
        CitationValidationRequest(
            findings=[],
            new_spec=SpecEvidenceSource(
                spec_id="new",
                spec_sha256="b" * 64,
                raw_text="z" * (MAX_CITATION_SPEC_TEXT_BYTES + 1),
            ),
        )


# ---------------------------------------------------------------------------
# 3. consumer_repo_id validation
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "valid_id",
    ["payments-svc", "uploaded_consumer", "org/app", "svc.v1:prod", "A", "a" * 128],
)
def test_validate_consumer_repo_id_accepts_valid_values(valid_id: str) -> None:
    assert validate_consumer_repo_id(valid_id) == valid_id


@pytest.mark.parametrize(
    "bad_id",
    [
        "",
        "   ",
        "../evil",
        "org/../escape",
        ".hidden",
        "/abs",
        "bad space",
        "bad;cmd",
        "x" * 129,
        "repo-\u00e9",
        "a\nb",
    ],
)
def test_validate_consumer_repo_id_rejects_invalid_values(bad_id: str) -> None:
    with pytest.raises(SecurityViolationError) as exc:
        validate_consumer_repo_id(bad_id)
    assert exc.value.code == "INVALID_CONSUMER_REPO_ID"


def test_api_analyze_rejects_invalid_consumer_repo_id_without_echoing(tmp_path: Path) -> None:
    cfg, raw_key = _make_auth(tmp_path, "repo_id.db")
    app = create_app(cfg, oasdiff_probe_fn=_ok_probe)
    malicious = "../../etc/passwd;rm"
    with TestClient(app) as client:
        resp = client.post(
            "/v1/analyze",
            headers={"Authorization": f"Bearer {raw_key}"},
            data={"consumer_repo_id": malicious},
            files={
                "old_spec": ("v1.json", _VALID_SPEC, "application/json"),
                "new_spec": ("v2.json", _VALID_SPEC, "application/json"),
            },
        )
    assert resp.status_code == 400
    assert resp.json()["error"]["code"] == "INVALID_CONSUMER_REPO_ID"
    assert malicious not in resp.text
