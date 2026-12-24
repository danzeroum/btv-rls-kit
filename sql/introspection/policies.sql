-- Row-level security policies (read-only).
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
