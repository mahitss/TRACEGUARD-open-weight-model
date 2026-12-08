"""Unit tests for OpenAPI 2.0, 3.0, and 3.1 safe parsing and canonical normalization."""

from __future__ import annotations

import json

import pytest
from packages.contracts.normalizer import normalize_path_template
from packages.contracts.parser import parse_openapi_bytes
from packages.domain.errors import MalformedSpecError
from packages.domain.models import OpenAPIVersion


def test_parse_swagger_2_0_and_upconvert_to_openapi_3() -> None:
    swagger2 = {
        "swagger": "2.0",
        "info": {"title": "LegacySvc", "version": "1.0.0"},
        "host": "api.example.com",
        "basePath": "/v1",
        "schemes": ["https"],
        "definitions": {
            "Order": {
                "type": "object",
                "required": ["id"],
                "properties": {"id": {"type": "string"}},
            }
        },
        "paths": {
            "/orders": {
                "post": {
                    "parameters": [
                        {
                            "in": "body",
                            "name": "body",
                            "required": True,
                            "schema": {"$ref": "#/definitions/Order"},
                        }
                    ],
                    "responses": {
                        "201": {
                            "description": "created",
                            "schema": {"$ref": "#/definitions/Order"},
                        }
                    },
                }
            }
        },
    }
    doc = parse_openapi_bytes(json.dumps(swagger2).encode("utf-8"), spec_id="legacy")
    assert doc.normalized_version == OpenAPIVersion.OPENAPI_2_0
    assert doc.endpoint_count == 1
    assert doc.schema_count == 1
    oas3 = doc.normalized_openapi3_spec
    assert oas3["openapi"] == "3.0.3"
    assert "schemas" in oas3["components"]
    assert "requestBody" in oas3["paths"]["/orders"]["post"]
    schema_obj = oas3["paths"]["/orders"]["post"]["requestBody"]["content"]["application/json"]
    ref_out = schema_obj["schema"]["$ref"]
    assert ref_out == "#/components/schemas/Order"


def test_parse_openapi_3_1_nullable_and_webhooks() -> None:
    oas31 = {
        "openapi": "3.1.0",
        "info": {"title": "ModernAPI", "version": "2.0.0"},
        "webhooks": {"orderPaid": {"post": {"responses": {"200": {"description": "ok"}}}}},
        "paths": {
            "/items": {
                "get": {
                    "responses": {
                        "200": {
                            "description": "ok",
                            "content": {
                                "application/json": {"schema": {"type": ["object", "null"]}}
                            },
                        }
                    }
                }
            }
        },
    }
    doc = parse_openapi_bytes(json.dumps(oas31).encode("utf-8"))
    assert doc.normalized_version == OpenAPIVersion.OPENAPI_3_1
    assert doc.endpoint_count == 1


def test_canonical_hash_invariant_to_key_reordering() -> None:
    s1 = (
        '{"openapi":"3.0.3","info":{"title":"A","version":"1"},'
        '"paths":{"/x":{"get":{"responses":{"200":{"description":"ok"}}}}}}'
    )
    s2 = (
        '{"paths":{"/x":{"get":{"responses":{"200":{"description":"ok"}}}}},'
        '"info":{"version":"1","title":"A"},"openapi":"3.0.3"}'
    )
    d1 = parse_openapi_bytes(s1.encode("utf-8"))
    d2 = parse_openapi_bytes(s2.encode("utf-8"))
    assert d1.canonical_sha256 == d2.canonical_sha256
    assert d1.raw_sha256 != d2.raw_sha256


@pytest.mark.parametrize(
    "bad_payload",
    [
        b"",
        b"not: [valid: yaml",
        b'{"openapi": "4.0.0", "info": {"title": "X", "version": "1"}, "paths": {}}',
        b'{"swagger": "1.2", "info": {"title": "X", "version": "1"}, "paths": {}}',
        b'{"openapi": "3.0.3", "paths": {}}',
        b'{"openapi": "3.0.3", "info": {"title": "X", "version": "1"}, "paths": {"no_slash": {}}}',
    ],
)
def test_malformed_specs_rejected(bad_payload: bytes) -> None:
    with pytest.raises(MalformedSpecError):
        parse_openapi_bytes(bad_payload)


def test_normalize_path_template_positional() -> None:
    assert (
        normalize_path_template("/users/{id}/orders/{orderId}")
        == "/users/{param_1}/orders/{param_2}"
    )
    assert (
        normalize_path_template("/users/{user_id}/orders/{oid}")
        == "/users/{param_1}/orders/{param_2}"
    )


def test_parse_yaml_with_iso_dates_canonicalizes_cleanly() -> None:
    yaml_spec = (
        b"openapi: '3.0.3'\n"
        b"info:\n"
        b"  title: DateExampleSpec\n"
        b"  version: 2026-12-08\n"
        b"paths:\n"
        b"  /emails:\n"
        b"    post:\n"
        b"      responses:\n"
        b"        '200':\n"
        b"          description: ok\n"
        b"          content:\n"
        b"            application/json:\n"
        b"              example:\n"
        b"                created_at: 2026-12-08T01:02:03Z\n"
    )
    doc = parse_openapi_bytes(yaml_spec, spec_id="date_yaml")
    assert doc.endpoint_count == 1
    assert doc.api_version == "2026-12-08"
    assert len(doc.canonical_sha256) == 64
