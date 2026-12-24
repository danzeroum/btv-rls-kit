# btv-rls-kit (Python reference)

Pure-Python reference for BTV-RLS-STD-001. The runtime depends only on `pydantic>=2,<3`.
Database drivers and test tools live in extras (`dev`, `postgres`).

| Module | Purpose |
| --- | --- |
| `models` | Pydantic v2 mirrors of the four JSON Schemas (`manifest`, `finding`, `audit`, `probe_plan`). |
| `canonical` | Canonical JSON (no floats) and SHA-256 for `manifest_hash`. |
| `render` | Strict-identifier SQL generator (roles, context function, RLS, policies, grants). |
| `session` | Transaction-scoped tenant binding with `set_config(guc, tenant, true)`. |
| `protocols` | Runtime-checkable ports: `CatalogInspector`, `RlsProbeRunner`, `AuditSink`. |
| `evaluator` | Pure evaluation of a catalog snapshot into an audit report (no database needed). |

All data in examples and tests is synthetic. No claim of certification is made.

```bash
pip install -e ".[dev]"
ruff check . && ruff format --check . && pytest
```
