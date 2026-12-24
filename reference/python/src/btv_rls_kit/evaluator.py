"""Pure evaluation of a catalog snapshot into an audit report (no database needed)."""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass

from .models import Finding, FindingTarget, Manifest, RlsAuditReport, TableSpec

CONTEXT_SCHEMA = "btv_rls"
CONTEXT_FUNCTION = "current_tenant_id"
WEAK_AUTH_METHODS = {"trust": "critical", "password": "high", "md5": "high", "ident": "high"}
SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
TENANT_CLASSES = ("tenant_scoped", "tenant_append_only")
PROBES_LIMITATION = "Adversarial probes were not executed; runtime isolation was not proven."
HBA_LIMITATION = "pg_hba_file_rules is not readable; authentication methods were not verified."
_IDENT_RE = re.compile(r"^[a-z_][a-z0-9_]{0,62}$")


@dataclass(frozen=True)
class PolicyState:
    name: str
    command: str  # ALL, SELECT, INSERT, UPDATE or DELETE
    roles: tuple[str, ...]  # empty tuple means PUBLIC
    permissive: bool
    using: str | None
    with_check: str | None


@dataclass(frozen=True)
class GrantState:
    grantee: str  # role name or PUBLIC
    privilege: str


@dataclass(frozen=True)
class TableState:
    schema: str
    table: str
    rls_enabled: bool
    rls_forced: bool
    policies: tuple[PolicyState, ...] = ()
    grants: tuple[GrantState, ...] = ()
    has_mutation_trigger: bool = False


@dataclass(frozen=True)
class RoleState:
    name: str
    superuser: bool
    bypassrls: bool


@dataclass(frozen=True)
class FunctionState:
    schema: str
    name: str
    security_definer: bool
    search_path_pinned: bool


@dataclass(frozen=True)
class HbaRule:
    rule_type: str
    database: str
    user: str
    auth_method: str


@dataclass(frozen=True)
class CatalogSnapshot:
    tables: tuple[TableState, ...]
    roles: tuple[RoleState, ...]
    functions: tuple[FunctionState, ...]
    hba_rules: tuple[HbaRule, ...] | None  # None means the file is not readable


def _finding(
    code: str,
    severity: str,
    message: str,
    remediation: str,
    *,
    schema: str | None = None,
    table: str | None = None,
    role: str | None = None,
) -> Finding:
    return Finding(
        schema_version=1,
        code=code,  # type: ignore[arg-type]
        severity=severity,  # type: ignore[arg-type]
        target=FindingTarget(schema_name=schema, table=table, role=role),
        message=message,
        remediation=remediation,
    )


def _is_true(expr: str | None) -> bool:
    if expr is None:
        return False
    return expr.strip().strip("()").strip().lower() == "true"


def _applies(policy: PolicyState, app_role: str) -> bool:
    roles = {r.lower() for r in policy.roles}
    return not roles or "public" in roles or app_role in roles


def _check_table(spec: TableSpec, state: TableState, app: str) -> list[Finding]:
    s, t = spec.schema_name, spec.table
    out: list[Finding] = []
    if any(g.grantee.lower() == "public" for g in state.grants):
        out.append(
            _finding(
                "PUBLIC_GRANT",
                "high",
                "The PUBLIC pseudo-role holds privileges on this table.",
                "REVOKE ALL ON the table FROM PUBLIC and grant only to the app role.",
                schema=s,
                table=t,
            )
        )
    if spec.classification == "explicitly_exempt":
        return out
    privs = {g.privilege.upper() for g in state.grants if g.grantee == app}
    banned = {
        "tenant_scoped": {"TRUNCATE"},
        "tenant_append_only": {"UPDATE", "DELETE", "TRUNCATE"},
        "global_reference": {"INSERT", "UPDATE", "DELETE", "TRUNCATE"},
    }[spec.classification]
    if privs & banned:
        out.append(
            _finding(
                "EXCESSIVE_APP_GRANT",
                "high",
                f"The app role holds more than its {spec.classification} class allows.",
                "Revoke the extra privileges from the app role.",
                schema=s,
                table=t,
                role=app,
            )
        )
    if spec.classification not in TENANT_CLASSES:
        return out
    if not state.rls_enabled:
        out.append(
            _finding(
                "MISSING_RLS",
                "critical",
                "Row-level security is not enabled on this tenant table.",
                "Run ALTER TABLE ... ENABLE ROW LEVEL SECURITY and add policies.",
                schema=s,
                table=t,
            )
        )
    elif spec.require_force_rls and not state.rls_forced:
        out.append(
            _finding(
                "MISSING_FORCE_RLS",
                "high",
                "RLS is enabled but not forced, so the table owner bypasses it.",
                "Run ALTER TABLE ... FORCE ROW LEVEL SECURITY.",
                schema=s,
                table=t,
            )
        )
    mine = [p for p in state.policies if _applies(p, app)]
    if state.rls_enabled and not mine:
        out.append(
            _finding(
                "MISSING_POLICY",
                "high",
                "RLS is enabled but no policy applies to the app role (default deny).",
                "Create tenant policies for the app role.",
                schema=s,
                table=t,
            )
        )
    if any(p.permissive and (_is_true(p.using) or _is_true(p.with_check)) for p in mine):
        out.append(
            _finding(
                "PERMISSIVE_WILDCARD_POLICY",
                "critical",
                "A permissive policy accepts every row (constant true).",
                "Replace the predicate with a tenant comparison.",
                schema=s,
                table=t,
            )
        )
    if any(p.command in ("ALL", "INSERT", "UPDATE") and p.with_check is None for p in mine):
        out.append(
            _finding(
                "MISSING_WITH_CHECK",
                "high",
                "A write policy has no explicit WITH CHECK clause.",
                "Add WITH CHECK with the same tenant predicate as USING.",
                schema=s,
                table=t,
            )
        )
    if spec.classification == "tenant_append_only" and not state.has_mutation_trigger:
        out.append(
            _finding(
                "APPEND_ONLY_MUTABLE",
                "medium",
                "No trigger blocks UPDATE, DELETE or TRUNCATE for the table owner.",
                "Install the append-only trigger.",
                schema=s,
                table=t,
            )
        )
    return out


def _check_roles(manifest: Manifest, snapshot: CatalogSnapshot) -> tuple[list[Finding], list[str]]:
    out: list[Finding] = []
    notes: list[str] = []
    roles = manifest.expected_roles
    by_name = {r.name: r for r in snapshot.roles}
    for name in filter(None, (roles.owner_role, roles.app_role, roles.service_role)):
        state = by_name.get(name)
        if state is None:
            notes.append(f"Role {name} was not found in the catalog snapshot.")
            continue
        if state.superuser:
            out.append(
                _finding(
                    "ROLE_SUPERUSER",
                    "critical",
                    "The role is a superuser and bypasses all RLS.",
                    "Use a role without SUPERUSER.",
                    role=name,
                )
            )
        if state.bypassrls:
            out.append(
                _finding(
                    "ROLE_BYPASSRLS",
                    "critical",
                    "The role has BYPASSRLS and ignores every policy.",
                    "Run ALTER ROLE ... NOBYPASSRLS.",
                    role=name,
                )
            )
    return out, notes


def _check_functions(manifest: Manifest, snapshot: CatalogSnapshot) -> list[Finding]:
    context = manifest.context_parts
    out: list[Finding] = []
    for fn in snapshot.functions:
        if fn.search_path_pinned:
            continue
        if fn.security_definer or (fn.schema, fn.name) == context:
            out.append(
                _finding(
                    "INSECURE_SEARCH_PATH",
                    "high" if fn.security_definer else "medium",
                    f"Function {fn.name} does not pin search_path.",
                    "Add SET search_path = pg_catalog (plus trusted schemas) to the function.",
                    schema=fn.schema,
                )
            )
    return out


def _check_auth(manifest: Manifest, snapshot: CatalogSnapshot) -> tuple[list[Finding], list[str]]:
    app = manifest.expected_roles.app_role
    if snapshot.hba_rules is None:
        return [
            _finding(
                "AUTH_CHECK_UNAVAILABLE",
                "medium",
                "Authentication rules could not be read, so they were not checked.",
                "Run the audit with a role that can read pg_hba_file_rules.",
                role=app,
            )
        ], [HBA_LIMITATION]
    out: list[Finding] = []
    host_rules = [r for r in snapshot.hba_rules if r.rule_type.lower().startswith("host")]
    for method in sorted({r.auth_method.lower() for r in host_rules}):
        if method in WEAK_AUTH_METHODS:
            out.append(
                _finding(
                    "WEAK_AUTH_METHOD",
                    WEAK_AUTH_METHODS[method],
                    f"An HBA rule uses the weak authentication method {method}.",
                    "Use scram-sha-256 for every host rule.",
                    role=app,
                )
            )
    return out, []


def _sort_key(f: Finding) -> tuple[int, str, str, str, str]:
    t = f.target
    return (
        SEVERITY_RANK[f.severity],
        f.code,
        t.schema_name or "",
        t.table or "",
        t.role or "",
    )


def evaluate(
    manifest: Manifest,
    snapshot: CatalogSnapshot,
    *,
    checked_at: str,
    probe_findings: Iterable[Finding] = (),
    probes_executed: bool = False,
    limitations: Iterable[str] = (),
) -> RlsAuditReport:
    """Evaluate a catalog snapshot against a manifest. Pure: no I/O, no clock, no database."""
    app = manifest.expected_roles.app_role
    states = {(t.schema, t.table): t for t in snapshot.tables}
    declared = {(t.schema_name, t.table) for t in manifest.tables}
    notes = list(limitations)
    findings: list[Finding] = []

    for key, state in states.items():
        if state.schema in manifest.schemas and key not in declared:
            findings.append(
                _finding(
                    "UNCLASSIFIED_TABLE",
                    "high",
                    "The table exists in a protected schema but is not in the manifest.",
                    "Classify the table in the manifest or mark it explicitly exempt.",
                    schema=state.schema,
                    table=state.table,
                )
            )
    for spec in manifest.tables:
        state = states.get((spec.schema_name, spec.table))
        if state is None:
            notes.append(f"Table {spec.schema_name}.{spec.table} was not found in the snapshot.")
            continue
        findings.extend(_check_table(spec, state, app))

    if any(t.classification in TENANT_CLASSES for t in manifest.tables) and not any(
        (f.schema, f.name) == manifest.context_parts for f in snapshot.functions
    ):
        findings.append(
            _finding(
                "MISSING_CONTEXT_FUNCTION",
                "high",
                f"The tenant context function {manifest.context_function}() does not exist.",
                "Install the context function template, or fix context_function in the manifest.",
                schema=manifest.context_parts[0],
            )
        )
    role_findings, role_notes = _check_roles(manifest, snapshot)
    auth_findings, auth_notes = _check_auth(manifest, snapshot)
    findings += (
        role_findings + _check_functions(manifest, snapshot) + auth_findings + list(probe_findings)
    )
    notes += role_notes + auth_notes
    if not probes_executed:
        notes.append(PROBES_LIMITATION)

    unique: dict[tuple[str, str, str, str], Finding] = {}
    for f in findings:
        t = f.target
        unique.setdefault((f.code, t.schema_name or "", t.table or "", t.role or ""), f)
    ordered = tuple(sorted(unique.values(), key=_sort_key))
    serious = sum(f.severity in ("critical", "high") for f in ordered)
    return RlsAuditReport(
        schema_version=1,
        manifest_id=manifest.manifest_id,
        manifest_hash=manifest.manifest_hash(),
        verdict="pass" if serious == 0 else "fail",
        checked_at=checked_at,
        tables_inspected=sum(t.schema in manifest.schemas for t in snapshot.tables),
        findings_count=len(ordered),
        critical_or_high_count=serious,
        probes_executed=probes_executed,
        limitations=tuple(dict.fromkeys(notes)),
        findings=ordered,
    )
