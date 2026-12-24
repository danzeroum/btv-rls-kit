"""Transaction-scoped tenant binding: parameterized set_config(..., true), no interpolation."""

from __future__ import annotations

from contextlib import contextmanager

import pytest

from btv_rls_kit.session import BIND_SQL, bind_tenant, tenant_transaction, validate_tenant_id

GUC = "app.current_tenant_id"
UUID_A = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"


class FakeCursor:
    def __init__(self, events):
        self.events = events

    def execute(self, sql, params=None):
        self.events.append(("execute", sql, params))

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class FakeConnection:
    def __init__(self):
        self.events = []

    @contextmanager
    def transaction(self):
        self.events.append(("begin",))
        try:
            yield
        finally:
            self.events.append(("end",))

    def cursor(self):
        return FakeCursor(self.events)


def test_bind_sql_uses_set_config_with_local_flag():
    assert "set_config" in BIND_SQL and BIND_SQL.endswith(", true)")
    assert BIND_SQL.count("%s") == 2


def test_bind_passes_guc_and_tenant_as_parameters():
    events = []
    bind_tenant(FakeCursor(events), GUC, "tenant-a")
    assert events == [("execute", BIND_SQL, (GUC, "tenant-a"))]


def test_hostile_text_stays_in_parameters_never_in_sql():
    events = []
    hostile = "x'); DROP TABLE t;--"
    bind_tenant(FakeCursor(events), GUC, hostile)
    _, sql, params = events[0]
    assert sql == BIND_SQL and hostile not in sql
    assert params == (GUC, hostile)


@pytest.mark.parametrize(
    "value", ["", "   ", "\t\n", " a", "a ", None, 123, "a\x00b", "a\nb", "x" * 129]
)
def test_invalid_tenants_are_rejected(value):
    events = []
    with pytest.raises(ValueError):
        bind_tenant(FakeCursor(events), GUC, value)
    assert events == []


@pytest.mark.parametrize("value", ["", "not-a-uuid", UUID_A.upper(), UUID_A[:-1]])
def test_uuid_type_requires_lowercase_uuid(value):
    with pytest.raises(ValueError):
        validate_tenant_id(value, "uuid")


def test_uuid_type_accepts_valid_uuid():
    assert validate_tenant_id(UUID_A, "uuid") == UUID_A


def test_unknown_tenant_type_is_rejected():
    with pytest.raises(ValueError):
        validate_tenant_id("a", "int")


@pytest.mark.parametrize("guc", ["tenant", "a.b'; --", "", "A.b"])
def test_invalid_guc_is_rejected(guc):
    with pytest.raises(ValueError):
        bind_tenant(FakeCursor([]), guc, "tenant-a")


def test_transaction_binds_inside_the_transaction():
    conn = FakeConnection()
    with tenant_transaction(conn, GUC, "tenant-a") as cur:
        cur.execute("SELECT 1")
    kinds = [e[0] for e in conn.events]
    assert kinds == ["begin", "execute", "execute", "end"]
    assert conn.events[1] == ("execute", BIND_SQL, (GUC, "tenant-a"))


def test_invalid_tenant_never_opens_a_transaction():
    conn = FakeConnection()
    with pytest.raises(ValueError):
        with tenant_transaction(conn, GUC, "  "):
            pass
    assert conn.events == []


def test_transaction_ends_when_the_body_raises():
    conn = FakeConnection()
    with pytest.raises(RuntimeError):
        with tenant_transaction(conn, GUC, "tenant-a"):
            raise RuntimeError("boom")
    assert conn.events[-1] == ("end",)
