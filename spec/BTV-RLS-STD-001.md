# BTV-RLS-STD-001: fail-closed multi-tenant isolation for PostgreSQL 16+

Status: draft. Key words MUST, MUST NOT and SHOULD are used as in RFC 2119.

## Scope

The standard defines how a host isolates tenants with PostgreSQL row-level security, how that isolation is audited from the catalog, and how it is proven on a real server. It covers `tenant_id` of type `text` and `uuid`. It does not cover intra-tenant authorization, migrations, application code or network controls.

## Contracts

| Contract | Purpose |
|---|---|
| `btv.rls.manifest.v1` | Declares the GUC, tenant type, expected roles, protected schemas and table classification. |
| `btv.rls.finding.v1` | One audit finding with a closed code, severity, target, message and remediation. |
| `btv.rls.audit.v1` | Audit report with verdict, counts, `limitations[]` and findings. |
| `btv.rls.probe_plan.v1` | Plan for adversarial probes: two tenants, GUC, targets and the pool-bleed switch. |

## R1. Least-privilege role topology

- The schema owner role (`*_owner`) MUST be `NOSUPERUSER NOBYPASSRLS`.
- The application role (`*_app`) MUST be `NOLOGIN NOINHERIT NOBYPASSRLS`, without `CREATEDB` or `CREATEROLE`.
- The login role (`*_svc`) MUST be a member of `*_app`, MUST NOT have `BYPASSRLS`, and MUST authenticate with `scram-sha-256`.
- `REVOKE ALL ... FROM PUBLIC` MUST be applied to protected schemas and tables.
- Findings: `ROLE_SUPERUSER`, `ROLE_BYPASSRLS`, `PUBLIC_GRANT`, `WEAK_AUTH_METHOD`.

## R2. Fail-closed tenant context

- A function `<schema>.current_tenant_id()` MUST be `STABLE` with `SET search_path = pg_catalog, <schema>`.
- It MUST read `NULLIF(btrim(current_setting('<guc>', true)), '')`. An absent, empty or blank value returns `NULL`, so reads return zero rows and writes fail.
- For `uuid` tenants the function MUST check the UUID format with a regular expression before the `::uuid` cast. A malformed value returns `NULL` and never raises an error that leaks information.
- The GUC name MUST match `^[a-z_][a-z0-9_]*\.[a-z_][a-z0-9_]*$`.
- A host with an existing database MAY declare its own tenant context function with the optional manifest field `context_function`, written as `schema.function_name` (default `btv_rls.current_tenant_id`). The auditor then applies `MISSING_CONTEXT_FUNCTION` and `INSECURE_SEARCH_PATH` to that function.
- The renderer generates DDL only for the default function. For a declared function it emits the policies that call it and no function DDL, so host code is never overwritten.
- `context_function` MUST match `^[a-z_][a-z0-9_]{0,62}\.[a-z_][a-z0-9_]{0,62}$`, and the renderer applies its identifier checks. A manifest without the field keeps its `manifest_hash`.
- Findings: `MISSING_CONTEXT_FUNCTION`, `INSECURE_SEARCH_PATH`.

## R3. ENABLE and FORCE row-level security

- Every `tenant_scoped` and `tenant_append_only` table MUST have `relrowsecurity` and `relforcerowsecurity`, so the table owner cannot bypass the policy.
- Every such table MUST have an explicit policy with `USING` (reads) and `WITH CHECK` (writes) bound to the tenant column.
- A policy MUST NOT be a permissive wildcard such as `USING (true)`.
- Findings: `MISSING_RLS`, `MISSING_FORCE_RLS`, `MISSING_POLICY`, `MISSING_WITH_CHECK`, `PERMISSIVE_WILDCARD_POLICY`.

## R4. Transaction-scoped context

- Applications with connection pooling (SQLAlchemy, asyncpg, PgBouncer) MUST NOT use a session-level `SET` for the tenant.
- They MUST bind the tenant with `SET LOCAL` or `set_config(guc, value, true)` inside an explicit transaction, with the value passed as a bound parameter.
- The reference helper rejects empty and blank values.
- Proof: reuse one physical connection for `tenant_alpha` then `tenant_beta` and show that no context survives the transaction.

## R5. Closed table inventory

Every table in a protected schema MUST be listed in the manifest with one classification:

| Classification | Meaning |
|---|---|
| `tenant_scoped` | Tenant rows with read and write under RLS. |
| `tenant_append_only` | Tenant rows with `SELECT` and `INSERT` only; the application role has no `UPDATE`, `DELETE` or `TRUNCATE`. |
| `global_reference` | Shared data; the application role is read-only. |
| `explicitly_exempt` | Excluded from RLS checks; a written `exempt_reason` is required. |

A table that is not declared raises `UNCLASSIFIED_TABLE` and fails the audit. Excess privileges raise `EXCESSIVE_APP_GRANT` or `APPEND_ONLY_MUTABLE`.

## R6. Read-only static audit

- The auditor reads `pg_class`, `pg_namespace`, `pg_policies`, `pg_roles`, effective privileges and `pg_hba_file_rules`.
- If the audit role cannot read `pg_hba_file_rules`, the auditor MUST emit `AUTH_CHECK_UNAVAILABLE` and record it in `limitations[]`.
- The report MUST be Zero-PII: targets are schema, table or role names. The `manifest_hash` is the SHA-256 of the canonical manifest.
- The verdict is `fail` when any finding has severity `critical` or `high`, or when a required check is missing; otherwise `pass`.
- The report can be hashed and recorded in `btv-ledger` and complements the `s01_bola` and `s15_grant_excessivo` checks of `pse-suite`.

## R7. Adversarial probes on a real server

Probes run on PostgreSQL 16 inside transactions that are rolled back. They cover:

- absent, empty and blank GUC, plus a malformed UUID for `uuid` tenants: zero rows read, writes rejected;
- cross-tenant read, write and delete attempts;
- table-owner bypass when `FORCE` is missing;
- excess privilege through `PUBLIC`, mutation of `tenant_append_only` tables and writes to `global_reference` tables;
- a pool-bleed comparison on one physical connection: a session `SET` that leaks into the next transaction yields `POOL_BLEED_DETECTED`; `SET LOCAL` stays isolated and passes. The probe resets the session state afterwards.

## Finding codes

`MISSING_RLS`, `MISSING_FORCE_RLS`, `MISSING_POLICY`, `MISSING_WITH_CHECK`, `PERMISSIVE_WILDCARD_POLICY`, `ROLE_BYPASSRLS`, `ROLE_SUPERUSER`, `PUBLIC_GRANT`, `EXCESSIVE_APP_GRANT`, `UNCLASSIFIED_TABLE`, `WEAK_AUTH_METHOD`, `AUTH_CHECK_UNAVAILABLE`, `POOL_BLEED_DETECTED`, `MISSING_CONTEXT_FUNCTION`, `INSECURE_SEARCH_PATH`, `APPEND_ONLY_MUTABLE`.

Severities: `critical`, `high`, `medium`, `low`, `info`.

## Out of scope and honesty

The kit verifies technical isolation in the inspected scope only. It does not verify application code, network policy, backups, replicas, superuser behavior or data content. It makes no legal, LGPD, ISO/IEC 42001 or EU AI Act claim.

## Open decisions before v0.1.0

- O1. Whether `explicitly_exempt` tables must be re-justified at every audit or only on change.
- O2. Whether `medium` findings may fail the verdict through a manifest option.
- O3. Whether probes should support a dedicated probe schema instead of the audited tables.
