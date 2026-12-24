"""Adversarial probes against a real PostgreSQL (R7), executed on a rolled-back transaction.

The table probes seed two synthetic tenants, read and write across them, and never persist
anything: the whole block runs inside ``transaction(force_rollback=True)``. The pool-bleed probe
compares a session-level ``SET`` with a transaction-local ``set_config(..., true)`` on the same
physical connection. Connections must be in autocommit mode.
"""

from __future__ import annotations

from typing import Any, Literal

from ._driver import load_psycopg
from .models import Finding, FindingTarget, Manifest, ProbePlan, ProbeTarget
from .render import validate_guc, validate_identifier, validate_role
from .session import validate_tenant_id

BindMode = Literal["local", "session"]
BIND_LOCAL = "SELECT pg_catalog.set_config(%s, %s, true)"
BIND_SESSION = "SELECT pg_catalog.set_config(%s, %s, false)"
READ_CURRENT = "SELECT pg_catalog.current_setting(%s, true)"

DEFAULT_TEXT_TENANTS = ("probe-tenant-a", "probe-tenant-b")
DEFAULT_UUID_TENANTS = (
    "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
    "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
)


def default_plan(manifest: Manifest, *, test_pool_bleed: bool = True) -> ProbePlan:
    """Build a probe plan from every classified (non-exempt) table of a manifest."""
    a, b = DEFAULT_UUID_TENANTS if manifest.tenant_id_type == "uuid" else DEFAULT_TEXT_TENANTS
    targets = tuple(
        ProbeTarget(
            schema_name=t.schema_name,
            table=t.table,
            classification=t.classification,  # type: ignore[arg-type]
            tenant_column=t.tenant_column,
        )
        for t in manifest.tables
        if t.classification != "explicitly_exempt"
    )
    return ProbePlan(
        schema_version=1,
        tenant_id_type=manifest.tenant_id_type,
        tenant_a=a,
        tenant_b=b,
        guc_name=manifest.guc_name,
        test_pool_bleed=test_pool_bleed,
        targets=targets,
    )


def _finding(code: str, severity: str, schema: str, table: str | None, message: str) -> Finding:
    return Finding(
        schema_version=1,
        code=code,  # type: ignore[arg-type]
        severity=severity,  # type: ignore[arg-type]
        target=FindingTarget(schema_name=schema, table=table),
        message=message,
        remediation="Fix the policies or the tenant binding, then run the probes again.",
    )


def _require_autocommit(conn: Any) -> None:
    if not conn.autocommit:
        raise ValueError("probes need a connection opened with autocommit=True")


def _is_rls_violation(exc: Exception) -> bool:
    diag = getattr(exc, "diag", None)
    message = getattr(diag, "message_primary", None) or str(exc)
    return "row-level security" in message.lower()


def _is_permission_denied(exc: Exception) -> bool:
    return getattr(exc, "sqlstate", None) == "42501" and not _is_rls_violation(exc)


def _probe_table(
    conn: Any, cur: Any, target: ProbeTarget, plan: ProbePlan, pg: Any
) -> tuple[list[Finding], list[str]]:
    schema = validate_identifier(target.schema_name)
    table = validate_identifier(target.table)
    col = '"' + validate_identifier(target.tenant_column) + '"'
    ref = f'"{schema}"."{table}"'
    guc = validate_guc(plan.guc_name)
    a = validate_tenant_id(plan.tenant_a, plan.tenant_id_type)
    b = validate_tenant_id(plan.tenant_b, plan.tenant_id_type)
    name = f"{schema}.{table}"
    findings: list[Finding] = []
    notes: list[str] = []

    def bind(value: str) -> None:
        cur.execute(BIND_LOCAL, (guc, value))

    def count(where: str = "", params: tuple[str, ...] = ()) -> int:
        cur.execute(f"SELECT count(*) FROM {ref} {where}", params)
        return int(cur.fetchone()[0])

    def seed(value: str) -> bool:
        bind(value)
        try:
            with conn.transaction():
                cur.execute(f"INSERT INTO {ref} ({col}) VALUES (%s)", (value,))
            return True
        except pg.Error:
            return False

    seeded = [seed(a), seed(b)]
    if not all(seeded):
        notes.append(f"Probe rows could not be seeded in {name}; runtime read proof is partial.")

    bind(a)
    foreign = count(f"WHERE {col}::text IS DISTINCT FROM %s", (a,))
    if foreign:
        findings.append(
            _finding(
                "PERMISSIVE_WILDCARD_POLICY",
                "critical",
                schema,
                table,
                "Runtime probe: rows of another tenant were visible to the bound tenant.",
            )
        )

    unbound_values = ["", "   "] + (["not-a-uuid"] if plan.tenant_id_type == "uuid" else [])
    for value in unbound_values:
        cur.execute(BIND_LOCAL, (guc, value))
        if count():
            findings.append(
                _finding(
                    "PERMISSIVE_WILDCARD_POLICY",
                    "critical",
                    schema,
                    table,
                    "Runtime probe: rows were visible with an empty or malformed tenant.",
                )
            )
            break

    bind(a)
    try:
        with conn.transaction():
            cur.execute(f"INSERT INTO {ref} ({col}) VALUES (%s)", (b,))
        write_leak = True
    except pg.Error as exc:
        write_leak = False
        if _is_permission_denied(exc):
            notes.append(f"The app role cannot insert into {name}; write isolation was not proven.")
        elif not _is_rls_violation(exc):
            write_leak = True
    if write_leak:
        findings.append(
            _finding(
                "MISSING_WITH_CHECK",
                "high",
                schema,
                table,
                "Runtime probe: the bound tenant could write a row for another tenant.",
            )
        )
    return findings, notes


def run_table_probes(conn: Any, plan: ProbePlan, app_role: str) -> tuple[list[Finding], list[str]]:
    """Read/write isolation and fail-closed probes as the app role; always rolled back."""
    _require_autocommit(conn)
    pg = load_psycopg()
    app = validate_role(app_role)
    findings: list[Finding] = []
    notes: list[str] = []
    with conn.transaction(force_rollback=True):
        with conn.cursor() as cur:
            cur.execute(f'SET LOCAL ROLE "{app}"')
            for target in plan.targets:
                if target.classification == "global_reference":
                    continue
                f, n = _probe_table(conn, cur, target, plan, pg)
                findings += f
                notes += n
    return findings, notes


def _bleed(conn: Any, guc: str, tenant: str, mode: str) -> bool:
    """True if ``tenant`` is still visible in a later transaction on the same connection."""
    _require_autocommit(conn)
    if mode not in ("local", "session"):
        raise ValueError("bind_mode must be 'local' or 'session'")
    guc = validate_guc(guc)
    tenant = validate_tenant_id(tenant)
    try:
        with conn.cursor() as cur:
            if mode == "session":
                cur.execute(BIND_SESSION, (guc, tenant))
            else:
                with conn.transaction():
                    cur.execute(BIND_LOCAL, (guc, tenant))
            with conn.transaction():
                cur.execute(READ_CURRENT, (guc,))
                seen = cur.fetchone()[0]
        return bool(seen == tenant)
    finally:
        with conn.cursor() as cur:
            cur.execute("RESET ALL")


def pool_bleed_comparison(conn: Any, guc_name: str, tenant: str) -> dict[str, bool]:
    """Comparative proof on one physical connection: does each binding mode leak?"""
    return {
        "session": _bleed(conn, guc_name, tenant, "session"),
        "local": _bleed(conn, guc_name, tenant, "local"),
    }


def run_pool_bleed_probe(
    conn: Any, plan: ProbePlan, *, bind_mode: BindMode = "local"
) -> list[Finding]:
    """Report POOL_BLEED_DETECTED when the chosen binding mode leaks across transactions."""
    if not _bleed(conn, plan.guc_name, plan.tenant_a, bind_mode):
        return []
    return [
        _finding(
            "POOL_BLEED_DETECTED",
            "critical",
            plan.targets[0].schema_name,
            None,
            "A session-level SET kept the tenant on the connection after the transaction ended.",
        )
    ]


def run_probes(
    conn: Any, plan: ProbePlan, app_role: str, *, bind_mode: BindMode = "local"
) -> tuple[list[Finding], list[str]]:
    findings, notes = run_table_probes(conn, plan, app_role)
    if plan.test_pool_bleed:
        findings += run_pool_bleed_probe(conn, plan, bind_mode=bind_mode)
    return findings, notes
