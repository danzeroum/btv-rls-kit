# AGENTS.md

Rules for agents working in this repository. The normative source is `spec/BTV-RLS-STD-001.md`.

## MUST

- Use `pydantic>=2,<3` as the only runtime dependency. Database drivers (`psycopg`) and test tools live only in optional extras (`postgres`, `dev`) and are imported lazily.
- Prevent SQL injection by construction: validate every identifier against `^[a-z_][a-z0-9_]{0,62}$`, reject reserved words, `;`, `--`, `/*` and quotes, and pass values only as bound parameters (`set_config(guc, value, true)`).
- Keep audit reports and findings Zero-PII: targets are schema, table or role names only. Never store row data, tenant values, credentials or dumps.
- Keep the standard, the schemas and the code in strict parity: a change to one is a change to the others in the same pull request.
- Reject `float` anywhere in canonical serialization (including `NaN` and `Inf`). Use sorted keys, Unicode NFC, compact separators and UTF-8.
- Support both `text` and `uuid` tenant identifiers.
- Report what could not be checked in `limitations[]` and emit `AUTH_CHECK_UNAVAILABLE` when `pg_hba_file_rules` is unreadable. Never pass silently.
- Write all files in English, concise, with no placeholders.
- Use only synthetic examples (`tenant_alpha`, `tenant_beta`, `subj_001`).
- State only technical verification claims for the inspected scope, and declare what is out of scope.

## MUST NOT

- Import code from `btv-qr`, `btv-sync`, `btv-guard` or `btv-ledger`. Interoperate only through contracts, vocabularies and canonical hashes.
- Execute DDL or DML against the audited database. The auditor is read-only; probes run inside transactions that are rolled back.
- Use session-level `SET` for the tenant context in pooled applications. Use `SET LOCAL` inside an explicit transaction.
- Claim legal, LGPD, ISO/IEC 42001 or EU AI Act certification, or any compliance guarantee.
- Include real client or tenant names, slugs, hostnames, IP addresses, credentials or real CRM codes.
- Merge pull requests, create tags or change repository visibility without an explicit owner decision.

## Workflow

One stage per pull request, stacked in order. Open the pull request without merging and wait for green CI.
