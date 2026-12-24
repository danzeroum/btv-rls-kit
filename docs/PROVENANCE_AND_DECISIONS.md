# Provenance and decisions

> Status: record as of 2026-12-24. Facts about reference hosts are **host-reported** by the maintainer and are not independently verified in this repository. Facts marked **(this repo)** can be checked in the standard, the schemas, the package and the tests. This document contains no client, tenant, hostname or infrastructure names.

## 1. Provenance

`btv-rls-kit` comes from patterns learned in multi-tenant SaaS databases and from the hardening already applied to the `btv-ledger` SQL store. No code from any host or from another pillar is copied into this repository, and the package has no code dependency on any other BTV pillar **(this repo)**.

| Source | Pattern learned | What this repository took from it |
|---|---|---|
| Multi-tenant SaaS databases (PostgreSQL, pooled connections) | Tenant leaks happen through missing `FORCE`, session-level `SET` on pooled connections, owner bypass and over-broad grants | Rules R1-R4 and the pool-bleed probe |
| `btv-ledger` | A fail-closed `current_tenant_id()`, `FORCE ROW LEVEL SECURITY`, append-only triggers and least-privilege grants | Templates for roles, context function, policies and append-only tables |
| `btv-qr`, `btv-sync` | Closed vocabularies, canonical hashes without `float`, `additionalProperties: false` contracts | The canonical serialization, the finding code vocabulary and the schema style |
| `pse-suite` | Checks `s01_bola` and `s15_grant_excessivo` for object-level authorization and excess grants | The audit report is designed to complement, not replace, those checks |

## 2. Closed decisions

| ID | Decision | Date | Recorded in |
|---|---|---|---|
| C1 | `tenant_id` may be `text` or `uuid` from `v0.1.0` | 2026-12-24 | STD-001 R2; `manifest.v1` |
| C2 | The auditor is read-only and never executes DDL or DML against the audited database | 2026-12-24 | STD-001 R6 |
| C3 | An unreadable `pg_hba_file_rules` yields `AUTH_CHECK_UNAVAILABLE` and an entry in `limitations[]`, never a silent pass | 2026-12-24 | STD-001 R6 |
| C4 | Findings name only a schema, table or role (Zero-PII) | 2026-12-24 | `finding.v1` |
| C5 | `manifest_hash` is the SHA-256 of the canonical manifest: sorted keys, NFC, compact separators, UTF-8, no `float` | 2026-12-24 | `audit.v1`; `scripts/validate_examples.py` |
| C6 | `explicitly_exempt` requires a written `exempt_reason` of 10 to 500 characters | 2026-12-24 | `manifest.v1` |
| C7 | The `finding` definition embedded in `audit.v1` must equal `finding.v1`; the examples validator enforces it | 2026-12-24 | `scripts/validate_examples.py` |
| C8 | Schema identifiers use a reserved example domain, not a real host | 2026-12-24 | `schemas/` |
| C9 | Runtime depends only on `pydantic>=2,<3`; `psycopg` is an optional extra imported lazily | 2026-12-24 | `AGENTS.md` |
| C10 | The manifest may declare `context_function` as `schema.function_name` (default `btv_rls.current_tenant_id`); an omitted field leaves `v0.1.1` manifests and their `manifest_hash` unchanged | 2026-12-24 | STD-001 R2; `manifest.v1` |
| C11 | For a declared function the renderer emits no function DDL, so host code is never overwritten; it creates only the `btv_rls` support schema when append-only tables need `prevent_mutation()` | 2026-12-24 | STD-001 R2; `render.py` |

## 3. Open decisions

| ID | Item | Where it closes |
|---|---|---|
| O1 | Whether `explicitly_exempt` tables must be re-justified at every audit or only on change | Stage 4 |
| O2 | Whether `medium` findings may fail the verdict through a manifest option | Stage 4 |
| O3 | Whether probes should support a dedicated probe schema instead of the audited tables | After `v0.1.0` |

## 4. What the schemas cannot express

JSON Schema cannot compare `tenant_a` with `tenant_b`, cannot check that a `uuid` tenant value is a valid UUID when the type is chosen in another field, cannot recompute `manifest_hash`, and cannot check that `findings_count` equals the number of findings. `scripts/validate_examples.py` enforces these rules on the examples, and the Python models enforce them in code from Stage 3.
