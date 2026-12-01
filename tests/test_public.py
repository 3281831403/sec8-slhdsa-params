"""Public smoke tests for SLH-DSA parameter handling."""

from __future__ import annotations

import pytest

from slhdsaparams import (
    SETS,
    decode_public_key,
    decode_signature,
    encode_signature,
    hypertree_layers,
    keygen,
    open_verification_session,
    parameters,
    sign,
    verify,
)

SEED = bytes(range(32))
MESSAGE = b"firmware image 42"


def test_parameter_tables_are_internally_consistent() -> None:
    expected = {
        "SLH-DSA-SHA2-128s": (16, 63, 7, 12, 14, 3960),
        "SLH-DSA-SHA2-128f": (16, 66, 22, 6, 33, 4792),
        "SLH-DSA-SHA2-256s": (32, 64, 8, 14, 22, 12680),
    }
    for name, (n, h, d, a, k, sig_len) in expected.items():
        table = parameters(name)
        assert (table["n"], table["h"], table["d"], table["a"], table["k"]) == (
            n,
            h,
            d,
            a,
            k,
        )
        assert table["sig_len"] == sig_len
        assert table["pk_len"] == 2 * n and table["sk_len"] == 4 * n
        assert table["step"] == h // d and table["layers"] == d
        assert table["auth_len"] == h * n
        assert table["fors_len"] == k * (a + 1) * n
    with pytest.raises(ValueError):
        parameters("SLH-DSA-SHA2-999s")


def test_every_set_signs_and_verifies() -> None:
    for name in SETS:
        keys = keygen(SEED, name)
        signature = sign(keys["sk"], MESSAGE, name)
        assert len(signature) == parameters(name)["sig_len"]
        result = verify(keys["pk"], MESSAGE, signature)
        assert result["valid"] is True
        assert result["stage"] == "settle"
        assert result["name"] == name
        assert verify(keys["pk"], MESSAGE + b";", signature)["valid"] is False
        parsed = decode_signature(signature)
        assert parsed["name"] == name
        assert len(parsed["fors"]) == parameters(name)["fors_len"]
        assert len(parsed["auth"]) == parameters(name)["auth_len"]


def test_framing_rejects_extra_and_short_objects() -> None:
    keys = keygen(SEED)
    signature = sign(keys["sk"], MESSAGE)
    longer = verify(keys["pk"], MESSAGE, signature + b"\x00")
    assert longer["valid"] is False
    assert longer["stage"] == "parse_sig"
    assert longer["reason"] == "malformed_signature"
    assert decode_public_key(keys["pk"])["n"] == 16
    doubled = verify(keys["pk"] + keys["pk"], MESSAGE, signature)
    assert doubled["valid"] is False
    assert doubled["stage"] == "parse_sig"
    assert doubled["reason"] == "parameter_mismatch"
    for broken in (keys["pk"][:-1], b"\x11" * 33, b""):
        result = verify(broken, MESSAGE, signature)
        assert result["valid"] is False
        assert result["stage"] == "parse_pk"
        assert result["reason"] == "malformed_public_key"
    with pytest.raises(ValueError):
        decode_public_key(keys["pk"][:-1])


def test_hypertree_index_splits_into_one_leaf_per_layer() -> None:
    table = parameters()
    step = table["step"]
    flat = hypertree_layers(0)
    assert [entry["leaf"] for entry in flat] == [0] * table["layers"]
    assert [entry["tree"] for entry in flat] == [0] * table["layers"]
    deepest = hypertree_layers((1 << step) - 1)
    assert deepest[0]["leaf"] == (1 << step) - 1
    assert deepest[1]["leaf"] == 0
    carry = hypertree_layers(1 << step)
    assert carry[0]["leaf"] == 0 and carry[0]["tree"] == 1
    assert carry[1]["leaf"] == 1
    top = hypertree_layers((1 << table["h"]) - 1)
    assert [entry["leaf"] for entry in top] == [(1 << step) - 1] * table["layers"]
    assert top[-1]["tree"] == 0
    assert len([entry for entry in top if entry["layer"] >= 0]) == table["layers"]


def test_policy_and_stage_order() -> None:
    keys = keygen(SEED)
    signature = sign(keys["sk"], MESSAGE)
    table = parameters()
    n = table["n"]
    zeroed = bytearray(signature)
    offset = len(signature) - table["auth_len"]
    zeroed[offset + 3 * n : offset + 4 * n] = bytes(n)
    relaxed = verify(keys["pk"], MESSAGE, bytes(zeroed), policy="compatible")
    assert relaxed["valid"] is True
    strict = verify(keys["pk"], MESSAGE, bytes(zeroed), policy="strict")
    assert strict["valid"] is False
    assert strict["stage"] == "policy"
    assert strict["reason"] == "empty_auth_node"
    mis_tagged = bytearray(zeroed)
    mis_tagged[8 + n + table["fors_len"] + 5] ^= 0xFF
    ordered = verify(keys["pk"], MESSAGE, bytes(mis_tagged), policy="strict")
    assert ordered["valid"] is False
    assert ordered["stage"] == "tag"
    assert ordered["reason"] == "tag_mismatch"
    session = open_verification_session(keys["pk"], MESSAGE, signature)
    assert session["stages"] == [
        "parse_pk",
        "parse_sig",
        "index",
        "auth",
        "tag",
        "policy",
        "settle",
    ]
    with pytest.raises(ValueError):
        verify(keys["pk"], MESSAGE, signature, policy="loose")
    rebuilt = encode_signature(
        "SLH-DSA-SHA2-128s",
        decode_signature(signature)["index"],
        decode_signature(signature)["r"],
        decode_signature(signature)["fors"],
        decode_signature(signature)["tag"],
        decode_signature(signature)["auth"],
    )
    assert rebuilt == signature