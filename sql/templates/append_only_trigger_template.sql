CREATE OR REPLACE FUNCTION btv_rls.prevent_mutation() RETURNS trigger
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
