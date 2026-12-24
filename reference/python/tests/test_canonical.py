"""Canonical JSON: sorted keys, NFC, compact UTF-8, no floats, bool is not int."""

from __future__ import annotations

import hashlib

import pytest
from helpers import EXAMPLES, load, manifest

from btv_rls_kit.canonical import canonical_json, sha256_hex


def test_keys_are_sorted_and_output_is_compact():
    assert canonical_json({"b": 1, "a": [True, None, "x"]}) == b'{"a":[true,null,"x"],"b":1}'


def test_key_order_does_not_change_the_hash():
    assert sha256_hex({"a": 1, "b": 2}) == sha256_hex({"b": 2, "a": 1})


def test_unicode_is_nfc_normalized_and_not_escaped():
    decomposed = "e\u0301"
    composed = "\u00e9"
    assert canonical_json({"k": decomposed}) == canonical_json({"k": composed})
    assert canonical_json(composed) == b'"\xc3\xa9"'


def test_nfc_collision_of_keys_is_rejected():
    with pytest.raises(ValueError):
        canonical_json({"e\u0301": 1, "\u00e9": 2})


@pytest.mark.parametrize("value", [1.0, {"a": 0.5}, [1, [2.5]], float("nan"), float("inf")])
def test_floats_are_rejected(value):
    with pytest.raises(TypeError):
        canonical_json(value)


def test_bool_is_not_int():
    assert canonical_json(True) == b"true"
    assert canonical_json(1) == b"1"
    assert sha256_hex({"a": True}) != sha256_hex({"a": 1})
    assert sha256_hex({"a": False}) != sha256_hex({"a": 0})


def test_non_string_keys_and_unknown_types_are_rejected():
    with pytest.raises(TypeError):
        canonical_json({1: "a"})
    with pytest.raises(TypeError):
        canonical_json({"a": object()})


def test_tuples_are_treated_as_lists():
    assert canonical_json({"a": (1, 2)}) == canonical_json({"a": [1, 2]})


def test_sha256_matches_hashlib_over_canonical_bytes():
    doc = {"z": [1, 2], "a": "text"}
    assert sha256_hex(doc) == hashlib.sha256(canonical_json(doc)).hexdigest()


@pytest.mark.parametrize("name", ["manifest.text.json", "manifest.uuid_exempt.json"])
def test_model_hash_equals_hash_of_the_raw_document(name):
    assert manifest(name).manifest_hash() == sha256_hex(load(EXAMPLES / name))
