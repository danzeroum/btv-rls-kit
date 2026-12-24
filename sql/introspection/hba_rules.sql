-- Authentication rules (read-only; usually restricted to superusers).
SELECT
  type AS rule_type,
  pg_catalog.array_to_string(database, ',') AS database_list,
  pg_catalog.array_to_string(user_name, ',') AS user_list,
  auth_method
FROM pg_catalog.pg_hba_file_rules
WHERE error IS NULL AND auth_method IS NOT NULL
ORDER BY line_number
