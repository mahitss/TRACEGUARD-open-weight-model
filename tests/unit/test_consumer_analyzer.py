"""Unit tests for Tree-sitter Python, TypeScript, and JavaScript consumer analysis."""

from __future__ import annotations

from pathlib import Path

from packages.consumer_analyzer.analyzer import (
    analyze_consumer_workspace,
    match_change_to_references,
)
from packages.consumer_analyzer.ast_extractor import extract_references_from_source
from packages.domain.models import ChangeCategory, ContractChange, ReferenceStatus


def test_python_ast_extraction_and_no_execution(tmp_path: Path) -> None:
    marker = tmp_path / "should_not_exist.txt"
    code = f"""
import requests
Path_hack = open({str(marker)!r}, "w")  # Top-level side effect MUST NEVER execute

def fetch_order(order_id: str, limit: int):
    url = f"https://api.example.com/v1/orders/{{order_id}}"
    resp = requests.get(url, params={{"limit": limit}})
    data = resp.json()
    return data["total_cents"]
"""
    (tmp_path / "orders.py").write_text(code, encoding="utf-8")
    scan, files_map = analyze_consumer_workspace(tmp_path, consumer_repo_id="py-demo")
    assert not marker.exists()
    assert "orders.py" in files_map
    assert scan.scanned_files == 1
    assert len(scan.references) == 1
    ref = scan.references[0]
    assert ref.http_method == "GET"
    assert ref.endpoint_candidate == "/v1/orders/{order_id}"
    assert "limit" in ref.query_params
    assert "total_cents" in ref.response_fields
    assert ref.status == ReferenceStatus.CONFIRMED_REFERENCE


def test_typescript_and_javascript_extraction() -> None:
    ts_code = """
import axios from "axios";
export async function updateItem(itemId: string) {
  const res = await axios.put(`/v1/items/${itemId}`, { quantity: 5 });
  const { sku, stock } = res.data;
  return { sku, stock };
}
"""
    refs = extract_references_from_source(ts_code, file_path="src/items.ts", language="typescript")
    assert len(refs) == 1
    r = refs[0]
    assert r.http_method == "PUT"
    assert r.endpoint_candidate == "/v1/items/{itemId}"
    assert "quantity" in r.request_body_fields
    assert "sku" in r.response_fields
    assert "stock" in r.response_fields


def test_distinguishes_confirmed_possible_none_and_unsupported(tmp_path: Path) -> None:
    ws_mixed = tmp_path / "mixed"
    ws_mixed.mkdir()
    (ws_mixed / "client.py").write_text(
        'import requests\n'
        'def a():\n    return requests.get("/v1/users")\n'
        'def b(fn):\n    return requests.post(fn())\n',
        encoding="utf-8",
    )
    (ws_mixed / "worker.go").write_text("package main\nfunc main() {}\n", encoding="utf-8")

    scan, _ = analyze_consumer_workspace(ws_mixed)
    assert "worker.go" in scan.unsupported_files

    chg_confirmed = ContractChange(
        change_id="1",
        rule_id="api-path-removed-without-deprecation",
        category=ChangeCategory.BREAKING,
        severity="error",
        endpoint="GET /v1/users",
        method="GET",
        message="removed",
        analysis_method="oasdiff_deterministic",
    )
    st1, refs1, _ = match_change_to_references(chg_confirmed, scan)
    assert st1 == ReferenceStatus.CONFIRMED_REFERENCE
    assert refs1[0].file_path == "client.py"

    chg_possible = ContractChange(
        change_id="2",
        rule_id="api-path-removed-without-deprecation",
        category=ChangeCategory.BREAKING,
        severity="error",
        endpoint="POST /v1/hooks",
        method="POST",
        message="removed",
        analysis_method="oasdiff_deterministic",
    )
    st2, _, _ = match_change_to_references(chg_possible, scan)
    assert st2 == ReferenceStatus.POSSIBLE_REFERENCE

    chg_none = ContractChange(
        change_id="3",
        rule_id="api-path-removed-without-deprecation",
        category=ChangeCategory.BREAKING,
        severity="error",
        endpoint="DELETE /v1/unused",
        method="DELETE",
        message="removed",
        analysis_method="oasdiff_deterministic",
    )
    st3, _, _ = match_change_to_references(chg_none, scan)
    assert st3 == ReferenceStatus.NO_REFERENCE_FOUND

    ws_eval = tmp_path / "dynamic_eval"
    ws_eval.mkdir()
    (ws_eval / "dyn.py").write_text("def c(code):\n    return eval(code)\n", encoding="utf-8")
    scan_eval, _ = analyze_consumer_workspace(ws_eval)
    st4, _, _ = match_change_to_references(chg_none, scan_eval)
    assert st4 == ReferenceStatus.ANALYSIS_UNSUPPORTED
