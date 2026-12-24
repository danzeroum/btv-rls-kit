CREATE SCHEMA IF NOT EXISTS btv_rls AUTHORIZATION "{{owner_role}}";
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
