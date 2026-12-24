"""Auditor, probes and CLI against a real PostgreSQL 16 (scram-sha-256). Synthetic data only.

Set BTV_RLS_TEST_PG_DSN to a superuser DSN. With BTV_REQUIRE_POSTGRES=1 a missing DSN or driver
fails the run instead of skipping it, so CI can guarantee zero skips.
"""

from __future__ import annotations

import json
import os
import secrets
import subprocess
import sys

import pytest

from btv_rls_kit.auditor import PgCatalogInspector, audit_database
from btv_rls_kit.models import Manifest, RlsAuditReport
from btv_rls_kit.probes import default_plan, pool_bleed_comparison
from btv_rls_kit.render import render_sql

try:
    import psycopg
    from psycopg import sql
    from psycopg.conninfo import make_conninfo
except ImportError:  # the pure runtime has no driver
    psycopg = None

REQUIRE = os.environ.get("BTV_REQUIRE_POSTGRES") == "1"
ADMIN_DSN = os.environ.get("BTV_RLS_TEST_PG_DSN")
RUN = secrets.token_hex(3)
GUC = "app.tenant_id"
DEFAULT_TABLES = (
    ("orders", "tenant_scoped"),
    ("events", "tenant_append_only"),
    ("currencies", "global_reference"),
)
TENANTS = {
    "text": ("tenant-a", "tenant-b"),
    "uuid": ("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"),
}


@pytest.fixture(scope="module", autouse=True)
def _require_postgres():
    if ADMIN_DSN and psycopg is not None:
        return
    if REQUIRE:
        pytest.fail("BTV_REQUIRE_POSTGRES=1 but BTV_RLS_TEST_PG_DSN or psycopg is missing")
    pytest.skip("BTV_RLS_TEST_PG_DSN is not set")


class Env:
    def __init__(self, kind: str, tag: str = "") -> None:
        self.kind = kind
        self.a, self.b = TENANTS[kind]
        self.owner = f"t{RUN}_own_{kind}{tag}"
        self.app = f"t{RUN}_app_{kind}{tag}"
        self.db = f"t{RUN}_db_{kind}{tag}"
        self.dsn = make_conninfo(ADMIN_DSN, dbname=self.db)
        self.extra_roles: list[str] = []
        self.ok: Manifest | None = None

    def create(self, with_default: bool = True) -> None:
        with psycopg.connect(ADMIN_DSN, autocommit=True) as admin:
            for role in (self.owner, self.app):
                admin.execute(
                    sql.SQL("CREATE ROLE {} NOLOGIN NOSUPERUSER NOBYPASSRLS").format(
                        sql.Identifier(role)
                    )
                )
            admin.execute(
                sql.SQL("CREATE DATABASE {} OWNER {}").format(
                    sql.Identifier(self.db), sql.Identifier(self.owner)
                )
            )
        if with_default:
            self.ok = self.build("s_ok")

    def drop(self) -> None:
        with psycopg.connect(ADMIN_DSN, autocommit=True) as admin:
            admin.execute(
                sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(sql.Identifier(self.db))
            )
            for role in (*self.extra_roles, self.app, self.owner):
                admin.execute(sql.SQL("DROP ROLE IF EXISTS {}").format(sql.Identifier(role)))

    def run(self, text: str, params=None) -> None:
        with psycopg.connect(self.dsn, autocommit=True) as conn:
            conn.execute(text, params)

    def build(self, schema: str, tables=DEFAULT_TABLES, sabotage=()) -> Manifest:
        ddl = [f"CREATE SCHEMA {schema} AUTHORIZATION {self.owner}"]
        for name, _ in tables:
            ddl.append(
                f"CREATE TABLE {schema}.{name} (id uuid PRIMARY KEY DEFAULT gen_random_uuid(), "
                f"tenant_id {self.kind} NOT NULL, note text)"
            )
            ddl.append(f"ALTER TABLE {schema}.{name} OWNER TO {self.owner}")
        manifest = Manifest.model_validate(
            {
                "schema_version": 1,
                "manifest_id": f"pg-{self.kind}-{schema.replace('_', '-')}",
                "guc_name": GUC,
                "tenant_id_type": self.kind,
                "expected_roles": {"owner_role": self.owner, "app_role": self.app},
                "schemas": [schema],
                "tables": [
                    {
                        "schema": schema,
                        "table": name,
                        "classification": cls,
                        "require_force_rls": True,
                    }
                    for name, cls in tables
                ],
            }
        )
        self.run(";\n".join(ddl))
        self.run(render_sql(manifest))
        for stmt in sabotage:
            self.run(stmt.format(s=schema, app=self.app, owner=self.owner))
        return manifest

    def build_brownfield(
        self, schema: str, fn: str, *, pinned: bool = True, create_fn: bool = True
    ) -> Manifest:
        """Host-owned context function in public; no btv_rls schema is ever created."""
        tables = (("orders", "tenant_scoped"), ("currencies", "global_reference"))
        ddl = [f"CREATE SCHEMA {schema} AUTHORIZATION {self.owner}"]
        for name, _ in tables:
            ddl.append(
                f"CREATE TABLE {schema}.{name} (id uuid PRIMARY KEY DEFAULT gen_random_uuid(), "
                "tenant_id text NOT NULL, note text)"
            )
            ddl.append(f"ALTER TABLE {schema}.{name} OWNER TO {self.owner}")
        if create_fn:
            path = "SET search_path = pg_catalog, public " if pinned else ""
            ddl.append(
                f"CREATE OR REPLACE FUNCTION public.{fn}() RETURNS text "
                f"LANGUAGE sql STABLE {path}AS $f$ "
                "SELECT NULLIF(pg_catalog.btrim("
                f"pg_catalog.current_setting('{GUC}', true)), '') $f$"
            )
        manifest = Manifest.model_validate(
            {
                "schema_version": 1,
                "manifest_id": f"pg-bf-{schema.replace('_', '-')}",
                "guc_name": GUC,
                "context_function": f"public.{fn}",
                "tenant_id_type": "text",
                "expected_roles": {"owner_role": self.owner, "app_role": self.app},
                "schemas": [schema],
                "tables": [
                    {
                        "schema": schema,
                        "table": name,
                        "classification": cls,
                        "require_force_rls": True,
                    }
                    for name, cls in tables
                ],
            }
        )
        self.run(";\n".join(ddl))
        self.run(render_sql(manifest))
        return manifest

    def in_rollback(self, role: str, steps):
        """Insert one row per tenant as superuser, switch role, run steps, roll everything back."""
        with psycopg.connect(self.dsn, autocommit=True) as conn:
            with conn.transaction(force_rollback=True):
                conn.execute(
                    f"INSERT INTO {steps['schema']}.orders (tenant_id) VALUES (%s), (%s)",
                    (self.a, self.b),
                )
                conn.execute(sql.SQL("SET LOCAL ROLE {}").format(sql.Identifier(role)))
                out = {}
                for label, value in steps["binds"].items():
                    conn.execute("SELECT set_config(%s, %s, true)", (GUC, value))
                    count = conn.execute(f"SELECT count(*) FROM {steps['schema']}.orders")
                    out[label] = count.fetchone()[0]
                return out


@pytest.fixture(scope="module")
def envs(_require_postgres):
    made = {kind: Env(kind) for kind in ("text", "uuid")}
    try:
        for env in made.values():
            env.create()
        yield made
    finally:
        for env in made.values():
            env.drop()


@pytest.fixture(params=["text", "uuid"])
def env(request, envs):
    return envs[request.param]


@pytest.fixture
def text_env(envs):
    return envs["text"]


def _audit(env: Env, manifest: Manifest, **kwargs) -> RlsAuditReport:
    return audit_database(env.dsn, manifest, plan=default_plan(manifest), **kwargs)


def _codes(report: RlsAuditReport) -> set[str]:
    return {f.code for f in report.findings}


def test_scram_is_active(text_env):
    with psycopg.connect(text_env.dsn, autocommit=True) as conn:
        assert conn.execute("SHOW password_encryption").fetchone()[0] == "scram-sha-256"
        manifest = text_env.ok
        rules = PgCatalogInspector(conn).snapshot(manifest).hba_rules
    assert rules is not None
    assert any(r.rule_type.startswith("host") and r.auth_method == "scram-sha-256" for r in rules)


def test_conformant_fixture_passes_with_no_findings(env):
    report = _audit(env, env.ok)
    assert report.verdict == "pass"
    assert report.findings == ()
    assert report.probes_executed is True
    assert report.limitations == ()
    assert report.tables_inspected == 3
    assert RlsAuditReport.model_validate(report.to_dict()) == report


def test_empty_blank_and_malformed_tenant_return_zero_rows(env):
    counts = env.in_rollback(
        env.app,
        {
            "schema": "s_ok",
            "binds": {
                "tenant_a": env.a,
                "empty": "",
                "spaces": "   ",
                "malformed": "not-a-uuid",
            },
        },
    )
    assert counts == {"tenant_a": 1, "empty": 0, "spaces": 0, "malformed": 0}


def test_missing_rls_is_detected_and_leak_is_proven_at_runtime(text_env):
    manifest = text_env.build(
        "s_norls", sabotage=["ALTER TABLE {s}.orders DISABLE ROW LEVEL SECURITY"]
    )
    report = _audit(text_env, manifest)
    assert {"MISSING_RLS", "PERMISSIVE_WILDCARD_POLICY", "MISSING_WITH_CHECK"} <= _codes(report)
    assert report.verdict == "fail"


def test_missing_force_rls_and_owner_bypass(text_env):
    forced = text_env.in_rollback(text_env.owner, {"schema": "s_ok", "binds": {"unbound": ""}})
    manifest = text_env.build(
        "s_noforce", sabotage=["ALTER TABLE {s}.orders NO FORCE ROW LEVEL SECURITY"]
    )
    relaxed = text_env.in_rollback(
        text_env.owner, {"schema": "s_noforce", "binds": {"unbound": ""}}
    )
    assert forced == {"unbound": 0}
    assert relaxed == {"unbound": 2}
    report = _audit(text_env, manifest)
    assert "MISSING_FORCE_RLS" in _codes(report)


def test_missing_with_check_is_detected(text_env):
    manifest = text_env.build(
        "s_nocheck",
        sabotage=[
            "DROP POLICY orders_btv_tenant ON {s}.orders",
            'CREATE POLICY orders_btv_tenant ON {s}.orders FOR ALL TO "{app}" '
            "USING (tenant_id = btv_rls.current_tenant_id())",
        ],
    )
    assert "MISSING_WITH_CHECK" in _codes(_audit(text_env, manifest))


def test_unclassified_table_is_detected(text_env):
    manifest = text_env.build(
        "s_stray", sabotage=["CREATE TABLE {s}.stray (tenant_id text NOT NULL)"]
    )
    report = _audit(text_env, manifest)
    stray = [f for f in report.findings if f.code == "UNCLASSIFIED_TABLE"]
    assert [f.target.table for f in stray] == ["stray"]


def test_role_bypassrls_is_detected(text_env):
    manifest = text_env.build("s_bypass")
    text_env.run(f"ALTER ROLE {text_env.app} BYPASSRLS")
    try:
        report = _audit(text_env, manifest)
    finally:
        text_env.run(f"ALTER ROLE {text_env.app} NOBYPASSRLS")
    assert "ROLE_BYPASSRLS" in _codes(report)
    assert report.verdict == "fail"


def test_public_grant_is_detected(text_env):
    manifest = text_env.build("s_public", sabotage=["GRANT SELECT ON {s}.orders TO PUBLIC"])
    assert "PUBLIC_GRANT" in _codes(_audit(text_env, manifest))


def test_excessive_app_grants_on_append_only_and_global_reference(text_env):
    manifest = text_env.build(
        "s_excess",
        sabotage=[
            'GRANT UPDATE, DELETE ON {s}.events TO "{app}"',
            'GRANT INSERT ON {s}.currencies TO "{app}"',
        ],
    )
    report = _audit(text_env, manifest)
    tables = {f.target.table for f in report.findings if f.code == "EXCESSIVE_APP_GRANT"}
    assert tables == {"events", "currencies"}


def test_insecure_search_path_is_detected(text_env):
    manifest = text_env.build(
        "s_path",
        sabotage=[
            "CREATE FUNCTION {s}.leaky() RETURNS integer LANGUAGE sql SECURITY DEFINER "
            "AS $$ SELECT 1 $$"
        ],
    )
    assert "INSECURE_SEARCH_PATH" in _codes(_audit(text_env, manifest))


def test_append_only_without_trigger_is_detected(text_env):
    manifest = text_env.build(
        "s_mutable", sabotage=["DROP TRIGGER events_btv_append_only ON {s}.events"]
    )
    assert "APPEND_ONLY_MUTABLE" in _codes(_audit(text_env, manifest))


def test_pool_bleed_comparison_on_one_physical_connection(text_env):
    with psycopg.connect(text_env.dsn, autocommit=True) as conn:
        proof = pool_bleed_comparison(conn, GUC, text_env.a)
    assert proof == {"session": True, "local": False}


def test_pool_bleed_is_reported_for_session_binding_and_clean_for_local(text_env):
    leaky = _audit(text_env, text_env.ok, bind_mode="session")
    assert _codes(leaky) == {"POOL_BLEED_DETECTED"}
    assert leaky.verdict == "fail"
    safe = _audit(text_env, text_env.ok, bind_mode="local")
    assert safe.verdict == "pass" and safe.findings == ()


def test_unreadable_hba_becomes_a_finding_and_a_limitation(text_env):
    role = f"t{RUN}_ro"
    pw = secrets.token_hex(8)
    text_env.extra_roles.append(role)
    with psycopg.connect(ADMIN_DSN, autocommit=True) as admin:
        admin.execute(
            sql.SQL("CREATE ROLE {} LOGIN PASSWORD {}").format(
                sql.Identifier(role), sql.Literal(pw)
            )
        )
        stored = admin.execute(
            "SELECT starts_with(rolpassword, 'SCRAM-SHA-256$') FROM pg_authid WHERE rolname = %s",
            (role,),
        ).fetchone()[0]
    assert stored is True
    dsn = make_conninfo(text_env.dsn, user=role, password=pw)
    report = audit_database(dsn, text_env.ok)
    assert "AUTH_CHECK_UNAVAILABLE" in _codes(report)
    assert any("pg_hba_file_rules" in note for note in report.limitations)
    assert report.verdict == "pass" and report.probes_executed is False


def _cli(args, dsn=None):
    environ = {k: v for k, v in os.environ.items() if k != "BTV_RLS_DSN"}
    if dsn:
        environ["BTV_RLS_DSN"] = dsn
    return subprocess.run(
        [sys.executable, "-m", "btv_rls_kit.cli", *args],
        env=environ,
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )


def _manifest_file(tmp_path, manifest: Manifest) -> str:
    path = tmp_path / "manifest.json"
    path.write_text(json.dumps(manifest.to_dict()), encoding="utf-8")
    return str(path)


def test_cli_render_prints_the_same_sql(tmp_path, text_env):
    done = _cli(["render", "--manifest", _manifest_file(tmp_path, text_env.ok)])
    assert done.returncode == 0
    assert done.stdout == render_sql(text_env.ok)


def test_cli_audit_exit_codes_and_report(tmp_path, text_env):
    good = _cli(
        ["audit", "--probe", "--manifest", _manifest_file(tmp_path, text_env.ok)],
        dsn=text_env.dsn,
    )
    assert good.returncode == 0, good.stderr
    assert RlsAuditReport.model_validate(json.loads(good.stdout)).verdict == "pass"
    bad_manifest = text_env.build(
        "s_cli", sabotage=["ALTER TABLE {s}.orders DISABLE ROW LEVEL SECURITY"]
    )
    bad = _cli(
        ["audit", "--probe", "--manifest", _manifest_file(tmp_path, bad_manifest)],
        dsn=text_env.dsn,
    )
    assert bad.returncode == 1, bad.stderr
    assert RlsAuditReport.model_validate(json.loads(bad.stdout)).verdict == "fail"


def test_cli_probe_exit_codes(tmp_path, text_env):
    clean = _cli(["probe", "--manifest", _manifest_file(tmp_path, text_env.ok)], dsn=text_env.dsn)
    assert clean.returncode == 0, clean.stderr
    assert json.loads(clean.stdout)["findings"] == []
    leaky = _cli(
        [
            "probe",
            "--bind-mode",
            "session",
            "--manifest",
            _manifest_file(tmp_path, text_env.ok),
        ],
        dsn=text_env.dsn,
    )
    assert leaky.returncode == 1
    assert json.loads(leaky.stdout)["findings"][0]["code"] == "POOL_BLEED_DETECTED"


def test_cli_without_dsn_is_a_usage_error(tmp_path, text_env):
    done = _cli(["audit", "--manifest", _manifest_file(tmp_path, text_env.ok)])
    assert done.returncode == 2
    assert "BTV_RLS_DSN" in done.stderr


@pytest.fixture(scope="module")
def bf_env(_require_postgres):
    env = Env("text", "_bf")
    try:
        env.create(with_default=False)
        yield env
    finally:
        env.drop()


def test_brownfield_context_function_passes_without_btv_rls_schema(bf_env):
    manifest = bf_env.build_brownfield("s_bf_ok", "app_current_tenant")
    report = _audit(bf_env, manifest)
    assert report.verdict == "pass"
    assert report.findings == ()
    assert report.probes_executed is True
    assert report.limitations == ()
    assert report.tables_inspected == 2
    with psycopg.connect(bf_env.dsn, autocommit=True) as conn:
        row = conn.execute("SELECT count(*) FROM pg_namespace WHERE nspname = 'btv_rls'")
        assert row.fetchone()[0] == 0
    counts = bf_env.in_rollback(
        bf_env.app, {"schema": "s_bf_ok", "binds": {"tenant_a": bf_env.a, "empty": ""}}
    )
    assert counts == {"tenant_a": 1, "empty": 0}


def test_brownfield_function_without_pinned_search_path_is_detected(bf_env):
    manifest = bf_env.build_brownfield("s_bf_path", "app_ctx_unpinned", pinned=False)
    report = _audit(bf_env, manifest)
    found = [f for f in report.findings if f.code == "INSECURE_SEARCH_PATH"]
    assert [f.target.schema_name for f in found] == ["public"]


def test_brownfield_declared_function_that_does_not_exist_is_detected(bf_env):
    real = bf_env.build_brownfield("s_bf_gone", "app_ctx_real")
    manifest = Manifest.model_validate(
        {**real.to_dict(), "context_function": "public.nonexistent_fn"}
    )
    report = _audit(bf_env, manifest)
    missing = [f for f in report.findings if f.code == "MISSING_CONTEXT_FUNCTION"]
    assert len(missing) == 1
    assert "public.nonexistent_fn()" in missing[0].message
    assert report.verdict == "fail"
