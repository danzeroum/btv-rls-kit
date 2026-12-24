"""Lazy, optional import of the PostgreSQL driver so the pure runtime never needs it."""

from __future__ import annotations

from typing import Any


def load_psycopg() -> Any:
    try:
        import psycopg
    except ImportError as exc:
        raise RuntimeError(
            "psycopg is not installed; install the extra: pip install 'btv-rls-kit[postgres]'"
        ) from exc
    return psycopg
