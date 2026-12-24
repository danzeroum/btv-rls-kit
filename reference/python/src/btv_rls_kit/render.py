"""Safe SQL generator for BTV-RLS-STD-001.

Every identifier is validated against a strict pattern and a reserved-word list before it is
placed between double quotes. The GUC name is validated by pattern before it appears in a
string literal. Values never come from untrusted text without validation.
"""

from __future__ import annotations

import re

from .models import DEFAULT_CONTEXT_FUNCTION, GUC_PATTERN, IDENTIFIER_PATTERN, Manifest, TableSpec

CONTEXT_SCHEMA = "btv_rls"

_IDENT_RE = re.compile(IDENTIFIER_PATTERN)
_GUC_RE = re.compile(GUC_PATTERN)

RESERVED_WORDS = frozenset(
    {
        "all",
        "alter",
        "analyse",
        "analyze",
        "and",
        "any",
        "as",
        "check",
        "column",
        "constraint",
        "create",
        "current_catalog",
        "current_role",
        "current_schema",
        "current_user",
        "default",
        "delete",
        "drop",
        "end",
        "except",
        "false",
        "for",
        "foreign",
        "from",
        "grant",
        "group",
        "in",
        "insert",
        "intersect",
        "into",
        "not",
        "null",
        "on",
        "or",
        "order",
        "revoke",
        "select",
        "session_user",
        "table",
        "to",
        "true",
        "truncate",
        "union",
        "unique",
        "update",
        "user",
        "using",
        "where",
        "with",
    }
)

TEMPLATES: dict[str, str] = {
    "roles_template.sql": """-- Roles template. Login credentials are provisioned out of band, never in this file.
DO $do$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = '{{owner_role}}') THEN
    CREATE ROLE "{{owner_role}}" NOLOGIN NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = '{{app_role}}') THEN
    CREATE ROLE "{{app_role}}" NOLOGIN NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB;
  END IF;
END
$do$;
""",
    "context_fn_text.sql": """CREATE SCHEMA IF NOT EXISTS btv_rls AUTHORIZATION "{{owner_role}}";
CREATE OR REPLACE FUNCTION btv_rls.current_tenant_id() RETURNS text
LANGUAGE sql STABLE PARALLEL SAFE
SET search_path = pg_catalog
AS $fn$
  SELECT NULLIF(pg_catalog.btrim(pg_catalog.current_setting('{{guc_name}}', true)), '')
$fn$;
REVOKE ALL ON FUNCTION btv_rls.current_tenant_id() FROM PUBLIC;
REVOKE ALL ON SCHEMA btv_rls FROM PUBLIC;
GRANT USAGE ON SCHEMA btv_rls TO "{{app_role}}";
GRANT EXECUTE ON FUNCTION btv_rls.current_tenant_id() TO "{{app_role}}";
""",
    "context_fn_uuid.sql": """CREATE SCHEMA IF NOT EXISTS btv_rls AUTHORIZATION "{{owner_role}}";
CREATE OR REPLACE FUNCTION btv_rls.current_tenant_id() RETURNS uuid
LANGUAGE sql STABLE PARALLEL SAFE
SET search_path = pg_catalog
AS $fn$
  SELECT CASE
    WHEN s.v ~* '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
    THEN s.v::pg_catalog.uuid
  END
  FROM (
    SELECT NULLIF(pg_catalog.btrim(pg_catalog.current_setting('{{guc_name}}', true)), '') AS v
  ) AS s
$fn$;
REVOKE ALL ON FUNCTION btv_rls.current_tenant_id() FROM PUBLIC;
REVOKE ALL ON SCHEMA btv_rls FROM PUBLIC;
GRANT USAGE ON SCHEMA btv_rls TO "{{app_role}}";
GRANT EXECUTE ON FUNCTION btv_rls.current_tenant_id() TO "{{app_role}}";
""",
    "policy_template.sql": """DROP POLICY IF EXISTS "{{policy_name}}" ON "{{schema}}"."{{table}}";
CREATE POLICY "{{policy_name}}" ON "{{schema}}"."{{table}}"
  AS PERMISSIVE FOR {{command}} TO "{{app_role}}"
  {{predicates}};
""",
    "append_only_trigger_template.sql": """CREATE OR REPLACE FUNCTION btv_rls.prevent_mutation() RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog
AS $fn$
BEGIN
  RAISE EXCEPTION 'append-only table: % is not allowed', TG_OP
    USING ERRCODE = 'restrict_violation';
END
$fn$;
DROP TRIGGER IF EXISTS "{{trigger_name}}" ON "{{schema}}"."{{table}}";
CREATE TRIGGER "{{trigger_name}}" BEFORE UPDATE OR DELETE ON "{{schema}}"."{{table}}"
  FOR EACH ROW EXECUTE FUNCTION btv_rls.prevent_mutation();
DROP TRIGGER IF EXISTS "{{trigger_name}}_trunc" ON "{{schema}}"."{{table}}";
CREATE TRIGGER "{{trigger_name}}_trunc" BEFORE TRUNCATE ON "{{schema}}"."{{table}}"
  FOR EACH STATEMENT EXECUTE FUNCTION btv_rls.prevent_mutation();
""",
}

GRANTS = {
    "tenant_scoped": "SELECT, INSERT, UPDATE, DELETE",
    "tenant_append_only": "SELECT, INSERT",
    "global_reference": "SELECT",
}


def validate_identifier(value: object) -> str:
    """Return ``value`` if it is a safe, non-reserved SQL identifier, else raise ValueError."""
    if not isinstance(value, str) or _IDENT_RE.fullmatch(value) is None:
        raise ValueError("invalid identifier")
    if value in RESERVED_WORDS or value.startswith("pg_"):
        raise ValueError(f"reserved identifier: {value}")
    return value


def validate_role(value: object) -> str:
    name = validate_identifier(value)
    if name == "public":
        raise ValueError("role name 'public' is reserved")
    return name


def validate_guc(value: object) -> str:
    if not isinstance(value, str) or _GUC_RE.fullmatch(value) is None:
        raise ValueError("invalid GUC name")
    return value


def fill(template: str, **values: str) -> str:
    """Replace ``{{key}}`` placeholders with already-validated values."""
    out = template
    for key, value in values.items():
        out = out.replace("{{" + key + "}}", value)
    if "{{" in out:
        raise ValueError("unresolved placeholder in template")
    return out


def _qi(value: str) -> str:
    return '"' + validate_identifier(value) + '"'


def context_call(manifest: Manifest) -> str:
    """Validated ``schema.function()`` call text for the tenant context function."""
    schema, name = manifest.context_parts
    return f"{validate_identifier(schema)}.{validate_identifier(name)}()"


def render_roles(manifest: Manifest) -> str:
    roles = manifest.expected_roles
    return fill(
        TEMPLATES["roles_template.sql"],
        owner_role=validate_role(roles.owner_role),
        app_role=validate_role(roles.app_role),
    )


def render_context_function(manifest: Manifest) -> str:
    if manifest.context_function != DEFAULT_CONTEXT_FUNCTION:
        out = (
            f"-- Tenant context function {context_call(manifest)} is declared by the host;\n"
            "-- no DDL is generated for it.\n"
        )
        if any(t.classification == "tenant_append_only" for t in manifest.tables):
            owner = validate_role(manifest.expected_roles.owner_role)
            app = validate_role(manifest.expected_roles.app_role)
            out += (
                f'CREATE SCHEMA IF NOT EXISTS {CONTEXT_SCHEMA} AUTHORIZATION "{owner}";\n'
                f"REVOKE ALL ON SCHEMA {CONTEXT_SCHEMA} FROM PUBLIC;\n"
                f'GRANT USAGE ON SCHEMA {CONTEXT_SCHEMA} TO "{app}";\n'
            )
        return out
    name = "context_fn_uuid.sql" if manifest.tenant_id_type == "uuid" else "context_fn_text.sql"
    return fill(
        TEMPLATES[name],
        owner_role=validate_role(manifest.expected_roles.owner_role),
        app_role=validate_role(manifest.expected_roles.app_role),
        guc_name=validate_guc(manifest.guc_name),
    )


def _policy(table: TableSpec, app_role: str, suffix: str, command: str, predicates: str) -> str:
    return fill(
        TEMPLATES["policy_template.sql"],
        policy_name=validate_identifier(f"{table.table}_btv_{suffix}"),
        schema=validate_identifier(table.schema_name),
        table=validate_identifier(table.table),
        app_role=app_role,
        command=command,
        predicates=predicates,
    )


def render_table(table: TableSpec, manifest: Manifest) -> str:
    schema = validate_identifier(table.schema_name)
    name = validate_identifier(table.table)
    ref = f"{_qi(schema)}.{_qi(name)}"
    if table.classification == "explicitly_exempt":
        return f"-- {schema}.{name}: explicitly exempt, no RLS statements generated.\n"
    app = validate_role(manifest.expected_roles.app_role)
    col = _qi(table.tenant_column)
    match = f"{col} = {context_call(manifest)}"
    parts = [
        f"REVOKE ALL ON TABLE {ref} FROM PUBLIC;",
        f"REVOKE ALL ON TABLE {ref} FROM {_qi(app)};",
    ]
    if table.classification != "global_reference":
        parts.append(f"ALTER TABLE {ref} ENABLE ROW LEVEL SECURITY;")
        if table.require_force_rls:
            parts.append(f"ALTER TABLE {ref} FORCE ROW LEVEL SECURITY;")
        if table.classification == "tenant_scoped":
            predicates = f"USING ({match})\n  WITH CHECK ({match})"
            parts.append(_policy(table, app, "tenant", "ALL", predicates).rstrip())
        else:
            parts.append(_policy(table, app, "sel", "SELECT", f"USING ({match})").rstrip())
            parts.append(_policy(table, app, "ins", "INSERT", f"WITH CHECK ({match})").rstrip())
            parts.append(
                fill(
                    TEMPLATES["append_only_trigger_template.sql"],
                    trigger_name=validate_identifier(f"{name}_btv_append_only"),
                    schema=schema,
                    table=name,
                ).rstrip()
            )
    parts.append(f"GRANT {GRANTS[table.classification]} ON TABLE {ref} TO {_qi(app)};")
    return "\n".join(parts) + "\n"


def render_sql(manifest: Manifest) -> str:
    """Render the full, idempotent SQL for a manifest (run as the owner role)."""
    app = validate_role(manifest.expected_roles.app_role)
    out = [
        f"-- Generated by btv-rls-kit for manifest {manifest.manifest_id}.",
        render_context_function(manifest).rstrip(),
    ]
    for schema in manifest.schemas:
        ref = _qi(schema)
        out.append(f"REVOKE ALL ON SCHEMA {ref} FROM PUBLIC;")
        out.append(f"GRANT USAGE ON SCHEMA {ref} TO {_qi(app)};")
    for table in manifest.tables:
        out.append(render_table(table, manifest).rstrip())
    return "\n".join(out) + "\n"
