"""Configurable tenant context function (manifest.context_function), v0.1.2."""

from __future__ import annotations

from dataclasses import replace

import pytest
from helpers import EXAMPLES, SCHEMAS, clean_snapshot, load, manifest
from jsonschema import Draft202012Validator
from pydantic import ValidationError

from btv_rls_kit.canonical import sha256_hex
from btv_rls_kit.evaluator import FunctionState, evaluate
from btv_rls_kit.models import DEFAULT_CONTEXT_FUNCTION, Manifest
from btv_rls_kit.render import render_sql

CHECKED_AT = "2026-12-24T12:00:00Z"
SCHEMA = load(SCHEMAS / "btv.rls.manifest.v1.schema.json")
BROWNFIELD = EXAMPLES / "manifest.brownfield.json"
BAD_VALUES = [
    "app_current_tenant",
    "public.f(); DROP TABLE orders",
    "Public.app_current_tenant",
    "public.app_current_tenant()",
    "public. app_current_tenant",
    "a.b.c",
    "",
    "public.",
    ".fn",
    "public." + "x" * 64,
]


def _brownfield(**changes) -> Manifest:
    return Manifest.model_validate({**load(BROWNFIELD), **changes})


def _report(m: Manifest, *functions: FunctionState):
    snapshot = replace(clean_snapshot(m), functions=tuple(functions))
    return evaluate(m, snapshot, checked_at=CHECKED_AT, probes_executed=True)


def _codes(report) -> set[str]:
    return {f.code for f in report.findings}


def test_default_context_function_and_hash_are_preserved():
    m = manifest()
    assert m.context_function == DEFAULT_CONTEXT_FUNCTION
    assert m.context_parts == ("btv_rls", "current_tenant_id")
    assert m.manifest_hash() == sha256_hex(load(EXAMPLES / "manifest.text.json"))


def test_custom_context_function_is_accepted():
    m = manifest("manifest.brownfield.json")
    assert m.context_function == "public.app_current_tenant"
    assert m.context_parts == ("public", "app_current_tenant")
    assert m.manifest_hash() == sha256_hex(load(BROWNFIELD))


@pytest.mark.parametrize("value", BAD_VALUES)
def test_malformed_context_function_is_rejected_by_schema_and_model(value):
    doc = {**load(BROWNFIELD), "context_function": value}
    assert list(Draft202012Validator(SCHEMA).iter_errors(doc))
    with pytest.raises(ValidationError):
        Manifest.model_validate(doc)


def test_default_render_keeps_the_btv_rls_function():
    sql = render_sql(manifest())
    assert "CREATE OR REPLACE FUNCTION btv_rls.current_tenant_id()" in sql
    assert '"tenant_id" = btv_rls.current_tenant_id()' in sql


def test_custom_render_uses_declared_function_and_emits_no_function_ddl():
    sql = render_sql(_brownfield())
    assert '"tenant_id" = public.app_current_tenant()' in sql
    assert "CREATE OR REPLACE FUNCTION" not in sql
    assert "btv_rls" not in sql


def test_custom_render_adds_support_schema_only_for_append_only_tables():
    doc = load(BROWNFIELD)
    doc["tables"].append(
        {
            "schema": "public",
            "table": "events",
            "classification": "tenant_append_only",
            "require_force_rls": True,
        }
    )
    sql = render_sql(Manifest.model_validate(doc))
    assert 'CREATE SCHEMA IF NOT EXISTS btv_rls AUTHORIZATION "app_owner";' in sql
    assert "btv_rls.prevent_mutation()" in sql
    assert "CREATE OR REPLACE FUNCTION btv_rls.current_tenant_id" not in sql


def test_render_rejects_reserved_prefix_in_declared_function():
    with pytest.raises(ValueError):
        render_sql(_brownfield(context_function="public.pg_sleep_for"))


def test_declared_function_present_and_pinned_passes():
    m = _brownfield()
    report = _report(m, FunctionState("public", "app_current_tenant", False, True))
    assert report.verdict == "pass"
    assert report.findings == ()


def test_default_function_does_not_satisfy_a_custom_declaration():
    m = _brownfield()
    report = _report(m, FunctionState("btv_rls", "current_tenant_id", False, True))
    missing = [f for f in report.findings if f.code == "MISSING_CONTEXT_FUNCTION"]
    assert len(missing) == 1
    assert missing[0].target.schema_name == "public"
    assert "public.app_current_tenant()" in missing[0].message
    assert report.verdict == "fail"


def test_missing_declared_function_names_the_real_target():
    m = _brownfield(context_function="public.nonexistent_fn")
    report = _report(m, FunctionState("public", "app_current_tenant", False, True))
    missing = [f for f in report.findings if f.code == "MISSING_CONTEXT_FUNCTION"]
    assert len(missing) == 1
    assert "public.nonexistent_fn()" in missing[0].message


def test_unpinned_declared_function_is_reported():
    m = _brownfield()
    report = _report(m, FunctionState("public", "app_current_tenant", False, False))
    found = [f for f in report.findings if f.code == "INSECURE_SEARCH_PATH"]
    assert len(found) == 1
    assert found[0].target.schema_name == "public"


def test_unpinned_default_named_function_is_ignored_when_not_declared():
    m = _brownfield()
    report = _report(
        m,
        FunctionState("public", "app_current_tenant", False, True),
        FunctionState("btv_rls", "current_tenant_id", False, False),
    )
    assert "INSECURE_SEARCH_PATH" not in _codes(report)
