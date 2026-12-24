-- Role attributes that bypass row-level security (read-only).
SELECT rolname AS role_name, rolsuper AS superuser, rolbypassrls AS bypassrls
FROM pg_catalog.pg_roles
WHERE rolname = ANY(%(roles)s)
ORDER BY 1
