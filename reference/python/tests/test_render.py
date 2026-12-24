"""Safe SQL rendering: identifier validation, anti-injection, text and uuid variants."""

from __future__ import annotations

import pytest
from helpers import ROOT, manifest

from btv_rls_kit.render import (
    TEMPLATES,
    fill,
    render_sql,
    validate_guc,
    validate_identifier,
    validate_role,
)

BAD_IDENTIFIERS = [
    "",
    "Orders",
    "a-b",
    "a b",
    'x"; DROP TABLE y;--',
    "a;b",
    "a.b",
    "1abc",
    "a" * 64,
    "caf\u00e9",
    "orders\n",
    "select",
    "user",
    "pg_catalog",
    "pg_temp",
    None,
    7,
]


@pytest.mark.parametrize("value", ["orders", "_x", "a1_b2", "a" * 63])
def test_valid_identifiers_are_accepted(value):
    assert validate_identifier(value) == value


@pytest.mark.parametrize("value", BAD_IDENTIFIERS)
def test_bad_identifiers_are_rejected(value):
    with pytest.raises(ValueError):
        validate_identifier(value)


def test_role_public_is_rejected():
    with pytest.raises(ValueError):
        validate_role("public")


@pytest.mark.parametrize("value", ["app.tenant", "x_y.z_1"])
def test_valid_guc_names(value):
    assert validate_guc(value) == value


@pytest.mark.parametrize(
    "value", ["tenant", "app.", "a.b.c", "App.x", "a.b'); DROP TABLE x;--", ""]
)
def test_bad_guc_names(value):
    with pytest.raises(ValueError):
        validate_guc(value)


def test_text_manifest_renders_full_rls_surface():
    sql = render_sql(manifest("manifest.text.json"))
    for expected in (
        "RETURNS text",
        "ENABLE ROW LEVEL SECURITY",
        "FORCE ROW LEVEL SECURITY",
        "USING (",
        "WITH CHECK (",
        "REVOKE ALL ON TABLE",
        "FROM PUBLIC",
        "SET search_path = pg_catalog",
        "BEFORE UPDATE OR DELETE",
        "BEFORE TRUNCATE",
    ):
        assert expected in sql
    assert "{{" not in sql


def test_grants_follow_classification():
    m = manifest("manifest.text.json")
    sql = render_sql(m)
    app = m.expected_roles.app_role
    by_class = {t.classification: t for t in m.tables}
    scoped = by_class["tenant_scoped"]
    append = by_class["tenant_append_only"]
    ref = by_class["global_reference"]
    full = f'"{scoped.schema_name}"."{scoped.table}"'
    assert f'GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE {full} TO "{app}"' in sql
    only = f'"{append.schema_name}"."{append.table}"'
    assert f'GRANT SELECT, INSERT ON TABLE {only} TO "{app}"' in sql
    glob = f'"{ref.schema_name}"."{ref.table}"'
    assert f'GRANT SELECT ON TABLE {glob} TO "{app}"' in sql
    assert f"ALTER TABLE {glob} ENABLE" not in sql


def test_uuid_manifest_uses_uuid_context_function_and_skips_exempt_tables():
    m = manifest("manifest.uuid_exempt.json")
    sql = render_sql(m)
    assert "RETURNS uuid" in sql
    assert "[0-9a-f]{8}" in sql
    exempt = [t for t in m.tables if t.classification == "explicitly_exempt"]
    assert exempt
    for t in exempt:
        assert f'"{t.schema_name}"."{t.table}"' not in sql
        assert f"{t.schema_name}.{t.table}: explicitly exempt" in sql


@pytest.mark.parametrize("name", ["manifest.text.json", "manifest.uuid_exempt.json"])
def test_render_is_deterministic(name):
    assert render_sql(manifest(name)) == render_sql(manifest(name))


@pytest.mark.parametrize("evil", BAD_IDENTIFIERS[:15])
def test_injection_through_table_name_is_blocked(evil):
    m = manifest("manifest.text.json")
    bad = m.tables[0].model_copy(update={"table": evil})
    with pytest.raises(ValueError):
        render_sql(m.model_copy(update={"tables": (bad,)}))


def test_injection_through_other_fields_is_blocked():
    m = manifest("manifest.text.json")
    with pytest.raises(ValueError):
        render_sql(m.model_copy(update={"guc_name": "a.b'); DROP TABLE x;--"}))
    roles = m.expected_roles.model_copy(update={"app_role": 'x"; DROP ROLE y;--'})
    with pytest.raises(ValueError):
        render_sql(m.model_copy(update={"expected_roles": roles}))
    col = m.tables[0].model_copy(update={"tenant_column": 'id" OR 1=1 --'})
    with pytest.raises(ValueError):
        render_sql(m.model_copy(update={"tables": (col,)}))


def test_fill_rejects_unresolved_placeholders():
    with pytest.raises(ValueError):
        fill("a {{x}} {{y}}", x="1")


def test_template_files_match_the_renderer_constants():
    folder = ROOT / "sql" / "templates"
    assert sorted(p.name for p in folder.glob("*.sql")) == sorted(TEMPLATES)
    for name, text in TEMPLATES.items():
        assert (folder / name).read_text(encoding="utf-8") == text
