# Host operations checklist

One page for hosts that embed `btv-rls-kit`. Normative source: `BTV-RLS-STD-001`.

## Connections and pooling

- [ ] PgBouncer runs in transaction pooling mode, or the equivalent in the driver pool.
- [ ] The application sets the tenant only with `SET LOCAL` or `set_config(guc, value, true)` inside a transaction.
- [ ] No session-level `SET` of the tenant GUC exists in application code.

## Authentication and roles

- [ ] PostgreSQL 16+ with `password_encryption = scram-sha-256` and `scram-sha-256` rules in `pg_hba.conf`.
- [ ] The application connects through a `*_svc` login role that is a member of `*_app`, without `BYPASSRLS`.
- [ ] `PUBLIC` has no privileges on protected schemas and tables.

## Migrations

- [ ] Migrations run as a non-superuser `*_owner` role without `BYPASSRLS`.
- [ ] Every new table is added to the manifest with a classification before it reaches production.
- [ ] `FORCE ROW LEVEL SECURITY` is applied on every tenant table.

## Audit role

- [ ] The audit role is read-only: `CONNECT`, catalog reads and, when allowed, read access to `pg_hba_file_rules`.
- [ ] The audit role is not a superuser and has no write privileges.
- [ ] Probes run against a staging copy or inside rolled-back transactions.

## Review

- [ ] Every `limitations[]` entry is reviewed and accepted or closed.
- [ ] A `fail` verdict blocks the release.
- [ ] Every `explicitly_exempt` table has a current written reason.
- [ ] No claim of legal or regulatory certification appears in host documentation.
