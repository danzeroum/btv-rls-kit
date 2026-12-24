"""Shared synthetic fixtures for the unit tests (no database, no real data)."""

from __future__ import annotations

import json
import pathlib
from dataclasses import replace

from btv_rls_kit.evaluator import (
    CatalogSnapshot,
    FunctionState,
    GrantState,
    HbaRule,
    PolicyState,
    RoleState,
    TableState,
)
from btv_rls_kit.models import Manifest

ROOT = pathlib.Path(__file__).resolve().parents[3]
EXAMPLES = ROOT / "examples"
SCHEMAS = ROOT / "schemas"


def load(path: pathlib.Path) -> dict:
    return json.loads(pathlib.Path(path).read_text(encoding="utf-8"))


def manifest(name: str = "manifest.text.json") -> Manifest:
    return Manifest.model_validate(load(EXAMPLES / name))


def _table_state(spec, app: str) -> TableState:
    s, t = spec.schema_name, spec.table
    if spec.classification == "tenant_scoped":
        policy = PolicyState("p_all", "ALL", (app,), True, "tenant match", "tenant match")
        grants = tuple(GrantState(app, p) for p in ("SELECT", "INSERT", "UPDATE", "DELETE"))
        return TableState(s, t, True, True, (policy,), grants, False)
    if spec.classification == "tenant_append_only":
        policies = (
            PolicyState("p_sel", "SELECT", (app,), True, "tenant match", None),
            PolicyState("p_ins", "INSERT", (app,), True, None, "tenant match"),
        )
        grants = (GrantState(app, "SELECT"), GrantState(app, "INSERT"))
        return TableState(s, t, True, True, policies, grants, True)
    if spec.classification == "global_reference":
        return TableState(s, t, False, False, (), (GrantState(app, "SELECT"),), False)
    return TableState(s, t, False, False, (), (), False)


def clean_snapshot(m: Manifest) -> CatalogSnapshot:
    roles = m.expected_roles
    names = [roles.owner_role, roles.app_role] + (
        [roles.service_role] if roles.service_role else []
    )
    return CatalogSnapshot(
        tables=tuple(_table_state(t, roles.app_role) for t in m.tables),
        roles=tuple(RoleState(n, False, False) for n in names),
        functions=(
            FunctionState("btv_rls", "current_tenant_id", False, True),
            FunctionState("btv_rls", "prevent_mutation", False, True),
        ),
        hba_rules=(HbaRule("host", "all", "all", "scram-sha-256"),),
    )


def with_table(snapshot: CatalogSnapshot, table: str, **changes) -> CatalogSnapshot:
    tables = tuple(replace(t, **changes) if t.table == table else t for t in snapshot.tables)
    return replace(snapshot, tables=tables)
