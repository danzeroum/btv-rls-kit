"""Pure evaluator: every finding code, the clean case and the report contract."""

from __future__ import annotations

from dataclasses import replace

import pytest
from helpers import clean_snapshot, manifest, with_table

from btv_rls_kit.evaluator import (
    HBA_LIMITATION,
    PROBES_LIMITATION,
    GrantState,
    HbaRule,
    TableState,
    evaluate,
)
from btv_rls_kit.models import FINDING_CODES, Finding, FindingTarget, RlsAuditReport
from btv_rls_kit.protocols import AuditSink, CatalogInspector, RlsProbeRunner

NOW = "2026-12-24T15:00:00Z"
M = manifest()
APP = M.expected_roles.app_role
OWNER = M.expected_roles.owner_role


def _table(classification: str) -> str:
    return next(t.table for t in M.tables if t.classification == classification)


SCOPED = _table("tenant_scoped")
APPEND = _table("tenant_append_only")
REF = _table("global_reference")


def _policy(s, table, **changes):
    t = next(x for x in s.tables if x.table == table)
    return with_table(s, table, policies=(replace(t.policies[0], **changes), *t.policies[1:]))


def _grant(s, table, grantee, privilege):
    t = next(x for x in s.tables if x.table == table)
    return with_table(s, table, grants=(*t.grants, GrantState(grantee, privilege)))


def _role(s, name, **changes):
    roles = tuple(replace(r, **changes) if r.name == name else r for r in s.roles)
    return replace(s, roles=roles)


def _function(s, name, **changes):
    fns = tuple(replace(f, **changes) if f.name == name else f for f in s.functions)
    return replace(s, functions=fns)


CASES = {
    "MISSING_RLS": lambda s: with_table(s, SCOPED, rls_enabled=False),
    "MISSING_FORCE_RLS": lambda s: with_table(s, SCOPED, rls_forced=False),
    "MISSING_POLICY": lambda s: with_table(s, SCOPED, policies=()),
    "MISSING_WITH_CHECK": lambda s: _policy(s, SCOPED, with_check=None),
    "PERMISSIVE_WILDCARD_POLICY": lambda s: _policy(s, SCOPED, using="true"),
    "ROLE_BYPASSRLS": lambda s: _role(s, APP, bypassrls=True),
    "ROLE_SUPERUSER": lambda s: _role(s, OWNER, superuser=True),
    "PUBLIC_GRANT": lambda s: _grant(s, SCOPED, "PUBLIC", "SELECT"),
    "EXCESSIVE_APP_GRANT": lambda s: _grant(s, REF, APP, "INSERT"),
    "UNCLASSIFIED_TABLE": lambda s: replace(
        s, tables=(*s.tables, TableState(M.schemas[0], "stray_table", True, True))
    ),
    "WEAK_AUTH_METHOD": lambda s: replace(s, hba_rules=(HbaRule("host", "all", "all", "trust"),)),
    "AUTH_CHECK_UNAVAILABLE": lambda s: replace(s, hba_rules=None),
    "MISSING_CONTEXT_FUNCTION": lambda s: replace(s, functions=()),
    "INSECURE_SEARCH_PATH": lambda s: _function(s, "current_tenant_id", search_path_pinned=False),
    "APPEND_ONLY_MUTABLE": lambda s: with_table(s, APPEND, has_mutation_trigger=False),
}
SERIOUS = {
    "MISSING_RLS",
    "MISSING_FORCE_RLS",
    "MISSING_POLICY",
    "MISSING_WITH_CHECK",
    "PERMISSIVE_WILDCARD_POLICY",
    "ROLE_BYPASSRLS",
    "ROLE_SUPERUSER",
    "PUBLIC_GRANT",
    "EXCESSIVE_APP_GRANT",
    "UNCLASSIFIED_TABLE",
    "WEAK_AUTH_METHOD",
    "MISSING_CONTEXT_FUNCTION",
}


def _pool_bleed() -> Finding:
    return Finding(
        schema_version=1,
        code="POOL_BLEED_DETECTED",
        severity="critical",
        target=FindingTarget(schema_name=M.schemas[0]),
        message="A session-level SET leaked the tenant across transactions.",
        remediation="Bind the tenant with SET LOCAL inside each transaction.",
    )


def _codes(report: RlsAuditReport) -> set[str]:
    return {f.code for f in report.findings}


def test_cases_cover_every_finding_code():
    assert set(CASES) | {"POOL_BLEED_DETECTED"} == set(FINDING_CODES)


@pytest.mark.parametrize("code", sorted(CASES))
def test_each_code_is_detected_in_isolation(code):
    report = evaluate(M, CASES[code](clean_snapshot(M)), checked_at=NOW)
    assert _codes(report) == {code}
    assert report.verdict == ("fail" if code in SERIOUS else "pass")
    assert RlsAuditReport.model_validate(report.to_dict()) == report


def test_probe_finding_is_merged_and_fails_the_report():
    report = evaluate(
        M,
        clean_snapshot(M),
        checked_at=NOW,
        probe_findings=[_pool_bleed()],
        probes_executed=True,
    )
    assert _codes(report) == {"POOL_BLEED_DETECTED"}
    assert report.verdict == "fail" and report.probes_executed is True


def test_clean_snapshot_passes_with_no_findings():
    report = evaluate(M, clean_snapshot(M), checked_at=NOW, probes_executed=True)
    assert report.verdict == "pass"
    assert report.findings == ()
    assert report.limitations == ()
    assert report.findings_count == 0 and report.critical_or_high_count == 0


def test_missing_probes_are_reported_as_a_limitation():
    report = evaluate(M, clean_snapshot(M), checked_at=NOW)
    assert report.probes_executed is False
    assert PROBES_LIMITATION in report.limitations


def test_unreadable_hba_is_never_silent():
    report = evaluate(M, CASES["AUTH_CHECK_UNAVAILABLE"](clean_snapshot(M)), checked_at=NOW)
    assert HBA_LIMITATION in report.limitations
    assert "AUTH_CHECK_UNAVAILABLE" in _codes(report)


def test_uuid_manifest_with_exempt_table_is_clean():
    m = manifest("manifest.uuid_exempt.json")
    report = evaluate(m, clean_snapshot(m), checked_at=NOW, probes_executed=True)
    assert report.verdict == "pass" and report.findings == ()


def test_exempt_table_still_cannot_grant_to_public():
    m = manifest("manifest.uuid_exempt.json")
    exempt = next(t for t in m.tables if t.classification == "explicitly_exempt")
    snap = _grant(clean_snapshot(m), exempt.table, "PUBLIC", "SELECT")
    report = evaluate(m, snap, checked_at=NOW, probes_executed=True)
    assert _codes(report) == {"PUBLIC_GRANT"}


def test_declared_table_missing_from_snapshot_becomes_a_limitation():
    snap = clean_snapshot(M)
    snap = replace(snap, tables=tuple(t for t in snap.tables if t.table != REF))
    report = evaluate(M, snap, checked_at=NOW, probes_executed=True)
    assert any(REF in note for note in report.limitations)


def test_report_is_deterministic_and_carries_the_manifest_hash():
    snap = CASES["MISSING_RLS"](CASES["PUBLIC_GRANT"](clean_snapshot(M)))
    first = evaluate(M, snap, checked_at=NOW)
    assert first == evaluate(M, snap, checked_at=NOW)
    assert first.manifest_hash == M.manifest_hash()
    assert first.findings[0].severity == "critical"
    assert first.findings_count == len(first.findings)


def test_protocols_are_runtime_checkable():
    class Inspector:
        def snapshot(self, manifest):
            return clean_snapshot(manifest)

    class Runner:
        def run(self, plan):
            return ()

    class Sink:
        def emit(self, report):
            return None

    assert isinstance(Inspector(), CatalogInspector)
    assert isinstance(Runner(), RlsProbeRunner)
    assert isinstance(Sink(), AuditSink)
    assert not isinstance(object(), AuditSink)


def test_local_socket_rules_are_out_of_scope_for_weak_auth():
    snap = replace(
        clean_snapshot(M),
        hba_rules=(
            HbaRule("local", "all", "all", "trust"),
            HbaRule("host", "all", "all", "scram-sha-256"),
        ),
    )
    assert evaluate(M, snap, checked_at=NOW, probes_executed=True).findings == ()
