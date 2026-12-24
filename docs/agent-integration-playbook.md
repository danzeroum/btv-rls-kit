# Agent integration playbook

How to wire `btv-rls-kit` into a Python service so that tenant isolation is enforced by PostgreSQL, not by application code. All names and values below are synthetic.

## 1. Principles

- The database enforces isolation. The application only binds the tenant for the current transaction.
- Bind with `set_config(guc, tenant, true)` (transaction-local, the function form of `SET LOCAL`), always as bound parameters.
- Never use a session-level `SET`. It survives the transaction and leaks across requests on pooled connections.
- The app role has no `BYPASSRLS`, is not a superuser and does not own the tables. A separate owner role runs migrations.
- An unset or empty tenant matches no row (fail closed): the context function returns `NULL`.

## 2. Classify schemas

Declare every protected schema and table in a manifest (`btv.rls.manifest.v1`). The inventory is closed: a table in a protected schema that is not listed is reported as `UNCLASSIFIED_TABLE`.

| Class | Meaning | App role privileges |
| --- | --- | --- |
| `tenant_scoped` | Rows belong to one tenant. | `SELECT, INSERT, UPDATE, DELETE` |
| `tenant_append_only` | Rows are written once. | `SELECT, INSERT` plus a mutation-blocking trigger |
| `global_reference` | Shared lookup data. | `SELECT` |
| `explicitly_exempt` | Needs a written reason (10+ characters). | None generated |

Recommended layout: business tables live in schema `app`; each BTV pillar keeps its own `btv_*` schema (for example the ledger). List both in `schemas` and classify each table. The kit never imports another pillar: the manifest is the only contract between them.

## 3. Render and review the SQL

```python
import json
from pathlib import Path

from btv_rls_kit import Manifest, render_sql

manifest = Manifest.model_validate(json.loads(Path("manifest.json").read_text()))
Path("rls.sql").write_text(render_sql(manifest))
```

The output is idempotent and is meant to be run as the owner role. Review it like any migration. Identifiers are validated against `^[a-z_][a-z0-9_]{0,62}$` and a reserved-word list before they are quoted.

## 4. FastAPI with psycopg

Resolve the tenant from your authenticated claims, then open a bound transaction per request.

```python
from fastapi import Depends, FastAPI
from psycopg_pool import ConnectionPool

from btv_rls_kit import tenant_transaction

app = FastAPI()
pool = ConnectionPool(open=False)  # DSN comes from the environment
GUC = "app.current_tenant_id"


def current_tenant(claims=Depends(get_claims)) -> str:
    return claims["tenant_id"]


@app.get("/orders")
def list_orders(tenant: str = Depends(current_tenant)):
    with pool.connection() as conn:
        with tenant_transaction(conn, GUC, tenant) as cur:
            cur.execute('SELECT id FROM "app"."orders"')
            return cur.fetchall()
```

`tenant_transaction` rejects empty, blank, padded, control-character or over-long tenants before any SQL is sent. For `uuid` manifests pass `tenant_id_type="uuid"`.

## 5. SQLAlchemy

Bind inside the same transaction that runs the queries, using a parameterized `text()`:

```python
from sqlalchemy import text

SQL = text("SELECT pg_catalog.set_config(:guc, :tenant, true)")

with engine.begin() as conn:
    conn.execute(SQL, {"guc": "app.current_tenant_id", "tenant": tenant})
    rows = conn.execute(text('SELECT id FROM "app"."orders"')).all()
```

Validate the tenant first with `btv_rls_kit.session.validate_tenant_id`. Do not call `session.execute` on a different connection than the one that holds the transaction.

## 6. PgBouncer in transaction mode

- Transaction-local binding is the only safe pattern: the value is gone at `COMMIT` or `ROLLBACK`, so the next client on that server connection sees no tenant.
- Session-level `SET` is unsafe in this mode because the server connection is reused by other clients. The probe plan (`test_pool_bleed`) proves the difference on one physical connection.
- Keep binding and queries in one transaction; do not rely on `server_reset_query` for isolation.

## 7. Alembic

- Run migrations as the owner role, never as the app role.
- Add the rendered SQL as a migration (`op.execute(...)`) and re-render when the manifest changes.
- New tables must be added to the manifest in the same change, otherwise the audit reports `UNCLASSIFIED_TABLE`.
- Do not grant `BYPASSRLS` or superuser to any role used by the service.

## 8. Evidence

An audit report (`btv.rls.audit.v1`) records the `manifest_hash`, the findings and the `limitations`. A check that could not run (for example unreadable `pg_hba_file_rules`) is listed as a limitation and as `AUTH_CHECK_UNAVAILABLE`; it is never silently treated as a pass. The reports are Zero-PII: findings name only schemas, tables and roles. This kit makes no certification claim.

## Brownfield hosts: declare your own context function

If the database already has a tenant context function, declare it in the manifest instead of installing `btv_rls.current_tenant_id()`:

```json
{"context_function": "public.app_current_tenant"}
```

- The value is `schema.function_name`, without parentheses. Omit it to keep the default.
- `btv-rls audit` looks for exactly that function and still reports `MISSING_CONTEXT_FUNCTION` and `INSECURE_SEARCH_PATH` against it.
- `btv-rls render` writes policies that call the declared function and generates no DDL for it. Your function stays yours.
- Your function should be `STABLE`, pin `search_path` and return `NULL` for an unset or blank tenant, as in rule R2.
