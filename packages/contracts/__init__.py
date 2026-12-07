"""OpenAPI 2.0, 3.0, and 3.1 safe parsing, validation, and canonical normalization."""

from packages.contracts.normalizer import (
    canonicalize_spec,
    convert_swagger2_to_openapi3,
    normalize_path_template,
)
from packages.contracts.parser import parse_openapi_bytes, parse_openapi_file

__all__ = [
    "canonicalize_spec",
    "convert_swagger2_to_openapi3",
    "normalize_path_template",
    "parse_openapi_bytes",
    "parse_openapi_file",
]
