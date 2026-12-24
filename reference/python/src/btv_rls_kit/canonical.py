"""Canonical JSON and SHA-256 hashing (no floats, NFC, sorted keys, compact, UTF-8)."""

from __future__ import annotations

import hashlib
import json
import unicodedata
from typing import Any


def _normalize(value: Any) -> Any:
    # bool is checked before int so True never collapses into 1 (and vice versa).
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, float):
        raise TypeError("float is not allowed in canonical JSON")
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        return unicodedata.normalize("NFC", value)
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for key, item in value.items():
            if not isinstance(key, str):
                raise TypeError("object keys must be strings")
            norm_key = unicodedata.normalize("NFC", key)
            if norm_key in out:
                raise ValueError("duplicate object key after NFC normalization")
            out[norm_key] = _normalize(item)
        return out
    if isinstance(value, (list, tuple)):
        return [_normalize(item) for item in value]
    raise TypeError(f"unsupported type for canonical JSON: {type(value).__name__}")


def canonical_json(value: Any) -> bytes:
    """Return the canonical UTF-8 encoding of a JSON-compatible value."""
    text = json.dumps(
        _normalize(value),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )
    return text.encode("utf-8")


def sha256_hex(value: Any) -> str:
    """SHA-256 (lowercase hex) of the canonical JSON of ``value``."""
    return hashlib.sha256(canonical_json(value)).hexdigest()
