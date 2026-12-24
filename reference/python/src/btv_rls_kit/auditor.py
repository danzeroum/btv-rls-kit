"""Read-only PostgreSQL 16 auditor. The driver is imported lazily and only when used."""

from __future__ import annotations

import datetime
from collections import defaultdict
from typing import Any

from ._driver import load_psycopg
from .evaluator import (
    CatalogSnapshot,
    FunctionState,
    GrantState,
    HbaRule,
    PolicyState,
    RoleState,
    TableState,
    evaluate,
)
from .introspection import QUERIES
from .models import Manifest, ProbePlan, RlsAuditReport
from .probes import BindMode, run_probes

READ_ONLY_OPTIONS = "-c default_transaction_read_only=on"


def _rows(cur: Any, name: str, **params: Any) -> list[dict[str, Any]]:
    cur.execute(QUERIES[name], params)
    columns = [d.name for d in cur.description]
    return [dict(zip(columns, row, strict=True)) for row in cur.fetchall()]


class PgCatalogInspector:
    """``CatalogInspector`` backed by read-only catalog queries on an open connection."""

    def __init__(self, conn: Any) -> None:
        self._conn = conn

    def snapshot(self, manifest: Manifest) -> CatalogSnapshot:
        pg = load_psycopg()
        schemas = list(manifest.schemas)
        roles = manifest.expected_roles
        names = [roles.owner_role, roles.app_role] + (
            [roles.service_role] if roles.service_role else []
        )
        with self._conn.cursor() as cur:
            tables = _rows(cur, "tables_and_rls.sql", schemas=schemas)
            policies = _rows(cur, "policies.sql", schemas=schemas)
            grants = _rows(cur, "privileges.sql", schemas=schemas)
            role_rows = _rows(cur, "roles.sql", roles=names)
            fn_schemas = list(dict.fromkeys([*schemas, manifest.context_parts[0]]))
            functions = _rows(cur, "functions.sql", schemas=fn_schemas)
            try:
                hba = _rows(cur, "hba_rules.sql")
            except pg.errors.InsufficientPrivilege:
                hba = None
        pol_by: dict[tuple[str, str], list[PolicyState]] = defaultdict(list)
        for p in policies:
            pol_by[(p["schema_name"], p["table_name"])].append(
                PolicyState(
                    name=p["policy_name"],
                    command=str(p["command"]).upper(),
                    roles=tuple(p["role_names"] or ()),
                    permissive=bool(p["permissive"]),
                    using=p["using_expr"],
                    with_check=p["with_check_expr"],
                )
            )
        grant_by: dict[tuple[str, str], list[GrantState]] = defaultdict(list)
        for g in grants:
            grant_by[(g["schema_name"], g["table_name"])].append(
                GrantState(grantee=g["grantee"], privilege=g["privilege"])
            )
        return CatalogSnapshot(
            tables=tuple(
                TableState(
                    schema=t["schema_name"],
                    table=t["table_name"],
                    rls_enabled=bool(t["rls_enabled"]),
                    rls_forced=bool(t["rls_forced"]),
                    policies=tuple(pol_by[(t["schema_name"], t["table_name"])]),
                    grants=tuple(grant_by[(t["schema_name"], t["table_name"])]),
                    has_mutation_trigger=bool(t["has_mutation_trigger"]),
                )
                for t in tables
            ),
            roles=tuple(
                RoleState(r["role_name"], bool(r["superuser"]), bool(r["bypassrls"]))
                for r in role_rows
            ),
            functions=tuple(
                FunctionState(
                    f["schema_name"],
                    f["function_name"],
                    bool(f["security_definer"]),
                    bool(f["search_path_pinned"]),
                )
                for f in functions
            ),
            hba_rules=None
            if hba is None
            else tuple(
                HbaRule(h["rule_type"], h["database_list"], h["user_list"], h["auth_method"])
                for h in hba
            ),
        )


def _now() -> str:
    return datetime.datetime.now(datetime.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def audit_database(
    dsn: str,
    manifest: Manifest,
    *,
    plan: ProbePlan | None = None,
    bind_mode: BindMode = "local",
    checked_at: str | None = None,
) -> RlsAuditReport:
    """Inspect the catalog (read-only connection), optionally run probes, and evaluate."""
    pg = load_psycopg()
    if plan is not None and (
        plan.guc_name != manifest.guc_name or plan.tenant_id_type != manifest.tenant_id_type
    ):
        raise ValueError("probe plan does not match the manifest guc_name or tenant_id_type")
    with pg.connect(dsn, autocommit=True, options=READ_ONLY_OPTIONS) as conn:
        snapshot = PgCatalogInspector(conn).snapshot(manifest)
    found: list[Any] = []
    notes: list[str] = []
    if plan is not None:
        with pg.connect(dsn, autocommit=True) as conn:
            found, notes = run_probes(
                conn, plan, manifest.expected_roles.app_role, bind_mode=bind_mode
            )
    return evaluate(
        manifest,
        snapshot,
        checked_at=checked_at or _now(),
        probe_findings=found,
        probes_executed=plan is not None,
        limitations=notes,
    )
