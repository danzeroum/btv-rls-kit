"""Transaction-scoped tenant binding.

The tenant is bound with ``set_config(guc, tenant, true)`` (the function form of ``SET LOCAL``),
always as bound parameters and never through string interpolation. The value disappears at the
end of the transaction, so a pooled connection cannot leak it (PgBouncer transaction mode).
"""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

from .models import UUID_RE
from .render import validate_guc

BIND_SQL = "SELECT pg_catalog.set_config(%s, %s, true)"
MAX_TENANT_LENGTH = 128


def validate_tenant_id(tenant_id: object, tenant_id_type: str = "text") -> str:
    """Return the tenant id if it is safe to bind, else raise ValueError."""
    if not isinstance(tenant_id, str):
        raise ValueError("tenant id must be a string")
    if tenant_id.strip() == "":
        raise ValueError("tenant id must not be empty or whitespace")
    if tenant_id != tenant_id.strip():
        raise ValueError("tenant id must not have leading or trailing whitespace")
    if len(tenant_id) > MAX_TENANT_LENGTH:
        raise ValueError("tenant id is too long")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in tenant_id):
        raise ValueError("tenant id must not contain control characters")
    if tenant_id_type == "uuid" and UUID_RE.fullmatch(tenant_id) is None:
        raise ValueError("tenant id must be a lowercase uuid")
    if tenant_id_type not in ("text", "uuid"):
        raise ValueError("unknown tenant_id_type")
    return tenant_id


def bind_tenant(
    cursor: Any, guc_name: str, tenant_id: object, *, tenant_id_type: str = "text"
) -> None:
    """Bind the tenant inside the current transaction using a parameterized call."""
    guc = validate_guc(guc_name)
    value = validate_tenant_id(tenant_id, tenant_id_type)
    cursor.execute(BIND_SQL, (guc, value))


@contextmanager
def tenant_transaction(
    connection: Any, guc_name: str, tenant_id: object, *, tenant_id_type: str = "text"
) -> Iterator[Any]:
    """Open a transaction, bind the tenant, and yield a cursor (psycopg 3 style connection)."""
    validate_guc(guc_name)
    validate_tenant_id(tenant_id, tenant_id_type)
    with connection.transaction():
        with connection.cursor() as cursor:
            bind_tenant(cursor, guc_name, tenant_id, tenant_id_type=tenant_id_type)
            yield cursor
