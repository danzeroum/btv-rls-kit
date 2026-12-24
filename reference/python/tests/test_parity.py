"""Schema <-> Pydantic parity: both must agree on every valid and invalid example."""

from __future__ import annotations

from typing import get_args

import pytest
from helpers import EXAMPLES, SCHEMAS, load
from jsonschema import Draft202012Validator
from pydantic import ValidationError

from btv_rls_kit.models import FINDING_CODES, MODELS, Classification, ProbeClassification

VALID = sorted(EXAMPLES.glob("*.json"))
INVALID = sorted((EXAMPLES / "invalid").glob("*.json"))
SCHEMA_BY_KIND = {p.name.split(".")[2]: load(p) for p in SCHEMAS.glob("btv.rls.*.v1.schema.json")}


def _kind(path) -> str:
    return path.name.split(".")[0]


def test_examples_exist():
    assert len(VALID) >= 8 and len(INVALID) >= 6


@pytest.mark.parametrize("path", VALID, ids=lambda p: p.name)
def test_valid_example_is_accepted_by_schema_and_model(path):
    doc = load(path)
    assert not list(Draft202012Validator(SCHEMA_BY_KIND[_kind(path)]).iter_errors(doc))
    MODELS[_kind(path)].model_validate(doc)


@pytest.mark.parametrize("path", INVALID, ids=lambda p: p.name)
def test_invalid_example_is_rejected_by_schema_and_model(path):
    doc = load(path)
    assert list(Draft202012Validator(SCHEMA_BY_KIND[_kind(path)]).iter_errors(doc))
    with pytest.raises(ValidationError):
        MODELS[_kind(path)].model_validate(doc)


def test_finding_codes_match_schema_enum():
    enum = SCHEMA_BY_KIND["finding"]["properties"]["code"]["enum"]
    assert list(FINDING_CODES) == enum


def test_classification_enums_match_schemas():
    manifest_enum = SCHEMA_BY_KIND["manifest"]["properties"]["tables"]["items"]["properties"][
        "classification"
    ]["enum"]
    probe_enum = SCHEMA_BY_KIND["probe_plan"]["properties"]["targets"]["items"]["properties"][
        "classification"
    ]["enum"]
    assert list(get_args(Classification)) == manifest_enum
    assert list(get_args(ProbeClassification)) == probe_enum


def _plan(**changes):
    doc = load(EXAMPLES / "probe_plan.text.json")
    doc.update(changes)
    return doc


def test_probe_plan_rejects_equal_tenants():
    doc = _plan(tenant_b=load(EXAMPLES / "probe_plan.text.json")["tenant_a"])
    with pytest.raises(ValidationError):
        MODELS["probe_plan"].model_validate(doc)


def test_probe_plan_uuid_requires_uuid_format():
    doc = load(EXAMPLES / "probe_plan.uuid.json")
    doc["tenant_a"] = "not-a-uuid"
    with pytest.raises(ValidationError):
        MODELS["probe_plan"].model_validate(doc)


def test_probe_plan_rejects_non_boolean_flag():
    with pytest.raises(ValidationError):
        MODELS["probe_plan"].model_validate(_plan(test_pool_bleed="yes"))


@pytest.mark.parametrize("value", [True, 2.0, -1, "3"])
def test_audit_counts_are_strict_non_negative_integers(value):
    doc = load(EXAMPLES / "audit.pass_text.json")
    doc["tables_inspected"] = value
    with pytest.raises(ValidationError):
        MODELS["audit"].model_validate(doc)


def test_audit_rejects_inconsistent_counts_and_verdict():
    doc = load(EXAMPLES / "audit.fail_uuid.json")
    bad_count = {**doc, "findings_count": doc["findings_count"] + 1}
    bad_verdict = {**doc, "verdict": "pass"}
    for candidate in (bad_count, bad_verdict):
        with pytest.raises(ValidationError):
            MODELS["audit"].model_validate(candidate)


def test_finding_target_requires_one_field():
    doc = load(EXAMPLES / "finding.missing_force_rls.json")
    doc["target"] = {}
    with pytest.raises(ValidationError):
        MODELS["finding"].model_validate(doc)


def test_models_are_frozen_and_forbid_extras():
    model = MODELS["finding"].model_validate(load(EXAMPLES / "finding.missing_force_rls.json"))
    with pytest.raises(ValidationError):
        model.severity = "low"
