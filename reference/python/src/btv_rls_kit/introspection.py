"""Read-only PostgreSQL 16 catalog queries (no driver import).

The files under ``sql/introspection`` are generated from these constants and a unit test keeps
them identical. Named parameters use the psycopg ``%(name)s`` style.
"""

from __future__ import annotations

QUERIES: dict[str, str] = {
    "tables_and_rls.sql": """-- Tables, RLS flags and append-only trigger presence (read-only).
SELECT
  n.nspname AS schema_name,
  c.relname AS table_name,
  c.relrowsecurity AS rls_enabled,
  c.relforcerowsecurity AS rls_forced,
  (
    EXISTS (
      SELECT 1 FROM pg_catalog.pg_trigger t
      WHERE t.tgrelid = c.oid AND NOT t.tgisinternal AND t.tgenabled <> 'D'
        AND (t.tgtype & 1) = 1 AND (t.tgtype & 2) = 2 AND (t.tgtype & 24) = 24
    )
    AND EXISTS (
      SELECT 1 FROM pg_catalog.pg_trigger t
      WHERE t.tgrelid = c.oid AND NOT t.tgisinternal AND t.tgenabled <> 'D'
        AND (t.tgtype & 2) = 2 AND (t.tgtype & 32) = 32
    )
  ) AS has_mutation_trigger
FROM pg_catalog.pg_class c
JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
WHERE n.nspname = ANY(%(schemas)s) AND c.relkind IN ('r', 'p')
ORDER BY 1, 2
""",
    "policies.sql": """-- Row-level security policies (read-only).
SELECT
  schemaname AS schema_name,
  tablename AS table_name,
  policyname AS policy_name,
  cmd AS command,
  roles::text[] AS role_names,
  (permissive = 'PERMISSIVE') AS permissive,
  qual AS using_expr,
  with_check AS with_check_expr
FROM pg_catalog.pg_policies
WHERE schemaname = ANY(%(schemas)s)
ORDER BY 1, 2, 3
""",
    "roles.sql": """-- Role attributes that bypass row-level security (read-only).
SELECT rolname AS role_name, rolsuper AS superuser, rolbypassrls AS bypassrls
FROM pg_catalog.pg_roles
WHERE rolname = ANY(%(roles)s)
ORDER BY 1
""",
    "privileges.sql": """-- Table privileges, including the PUBLIC pseudo-role (read-only).
SELECT
  n.nspname AS schema_name,
  c.relname AS table_name,
  CASE WHEN a.grantee = 0 THEN 'PUBLIC' ELSE pg_catalog.pg_get_userbyid(a.grantee) END AS grantee,
  a.privilege_type AS privilege
FROM pg_catalog.pg_class c
JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
CROSS JOIN LATERAL pg_catalog.aclexplode(c.relacl) AS a
WHERE n.nspname = ANY(%(schemas)s) AND c.relkind IN ('r', 'p')
ORDER BY 1, 2, 3, 4
""",
    "functions.sql": """-- Functions and whether search_path is pinned (read-only).
SELECT
  n.nspname AS schema_name,
  p.proname AS function_name,
  p.prosecdef AS security_definer,
  EXISTS (
    SELECT 1 FROM pg_catalog.unnest(COALESCE(p.proconfig, ARRAY[]::text[])) AS cfg
    WHERE pg_catalog.starts_with(cfg, 'search_path=')
  ) AS search_path_pinned
FROM pg_catalog.pg_proc p
JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
WHERE n.nspname = ANY(%(schemas)s)
ORDER BY 1, 2
""",
    "hba_rules.sql": """-- Authentication rules (read-only; usually restricted to superusers).
SELECT
  type AS rule_type,
  pg_catalog.array_to_string(database, ',') AS database_list,
  pg_catalog.array_to_string(user_name, ',') AS user_list,
  auth_method
FROM pg_catalog.pg_hba_file_rules
WHERE error IS NULL AND auth_method IS NOT NULL
ORDER BY line_number
""",
}
