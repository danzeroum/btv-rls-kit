DROP POLICY IF EXISTS "{{policy_name}}" ON "{{schema}}"."{{table}}";
CREATE POLICY "{{policy_name}}" ON "{{schema}}"."{{table}}"
  AS PERMISSIVE FOR {{command}} TO "{{app_role}}"
  {{predicates}};
