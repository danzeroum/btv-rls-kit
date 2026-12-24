# btv-rls-kit

A verifiable standard, safe SQL templates and a read-only auditor for fail-closed multi-tenant isolation in PostgreSQL 16+. Draft standard `BTV-RLS-STD-001`. No tag yet.

## Analogy

Row-level security is a lock on every room of a building. `btv-rls-kit` is the inspector: it checks that every room has a lock, that the lock cannot be bypassed even by the owner, that nobody holds a master key, and that a visitor's badge is never left in the reader for the next visitor.

## What it is

- A standard (`spec/BTV-RLS-STD-001.md`, rules R1-R7) for tenant isolation with `ENABLE` + `FORCE ROW LEVEL SECURITY`.
- Parameterizable SQL templates with strict identifier validation (roles, `current_tenant_id()`, policies, grants, append-only triggers).
- A read-only catalog auditor (`audit_rls_catalog`) that produces a Zero-PII report, `btv.rls.audit.v1`.
- An adversarial probe engine (`probe_rls_isolation`) that proves isolation on a real database, including a pool-bleed comparison between `SET` and `SET LOCAL`.
- A transaction-scoped tenant binding helper based on `set_config(guc, value, true)`.
- Support for `tenant_id` of type `text` and `uuid` from `v0.1.0`.
- Optional `context_function` in the manifest (`v0.1.2`) so brownfield hosts can audit and render policies against their own tenant context function.

## What `btv-rls-kit` is NOT

- Not an ORM.
- Not a migration tool: Alembic or plain SQL stay in the host.
- Not intra-tenant RBAC.
- Not a certification: it verifies technical isolation in the inspected scope and lists what it could not check. It makes no legal, LGPD, ISO/IEC 42001 or EU AI Act claim.
- Not coupled to other pillars: it never imports `btv-qr`, `btv-sync`, `btv-guard` or `btv-ledger`.

## Interoperability

Pillars interoperate only through contracts, vocabularies and canonical hashes.

- `btv-ledger`: an audit report carries a canonical SHA-256 hash that a host can record as a ledger entry. The kit audits the ledger schema installed in the host database like any other schema.
- `btv-qr`, `btv-sync`, `btv-guard`: their schemas, when installed in the host database, are classified in the manifest and audited the same way.
- `pse-suite`: the audit complements the `s01_bola` and `s15_grant_excessivo` checks.

## Target layout

```
spec/                  BTV-RLS-STD-001 and host operations checklist
schemas/               btv.rls.manifest.v1, finding.v1, audit.v1, probe_plan.v1
examples/              valid and invalid synthetic documents
sql/templates/         parameterized SQL templates
sql/introspection/     read-only catalog queries
reference/python/      package btv_rls_kit (runtime dependency: pydantic only)
docs/                  integration playbook, provenance and decisions
```

## Status

Stage 1 (foundation documents). Schemas, the Python core and the PostgreSQL auditor arrive in stacked pull requests.
