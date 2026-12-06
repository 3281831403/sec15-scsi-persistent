"""Public smoke tests for the persistent reservation exercise."""

from __future__ import annotations

import hashlib

import pytest

from scsires import (
    STAGES,
    parse_table,
    profile,
    run_reserve,
    token,
)

K1 = "1111111111111111"
K2 = "2222222222222222"
K3 = "3333333333333333"


def table(generation="00000001", kind="none", holder="", registrants=(K2, K1)):
    return {
        "generation": generation,
        "type": kind,
        "holder": holder,
        "registrants": list(registrants),
    }


def expected_token(kind, generation, registrants, holder=""):
    material = "|".join(
        (
            "scsi-pr",
            kind,
            generation,
            ",".join(sorted(registrants)),
            holder or "-",
        )
    )
    return hashlib.sha256(material.encode("ascii")).hexdigest()


def request(command="register", key=K3, kind="", force=False, state=None):
    return {
        "state": table() if state is None else state,
        "command": command,
        "key": key,
        "reservation_type": kind,
        "force": force,
    }


def test_profile_and_table_rules():
    prof = profile()
    assert prof["stages"] == list(STAGES)
    assert prof["max_registrants"] == 8
    folded = parse_table(table())
    assert folded["registrants"] == [K1, K2]
    with pytest.raises(ValueError):
        parse_table(table(registrants=(K1, K1)))
    with pytest.raises(ValueError):
        parse_table(table(registrants=("0" * 16,)))
    with pytest.raises(ValueError):
        parse_table(table(kind="write_exclusive", holder=K3))
    with pytest.raises(ValueError):
        parse_table(table(holder=K1))
    with pytest.raises(ValueError):
        parse_table(dict(table(), extra=1))


def test_token_covers_type_and_order():
    assert token(table()) == expected_token("none", "00000001", (K2, K1))
    assert token(table(registrants=(K1, K2))) == token(table(registrants=(K2, K1)))
    assert token(table(kind="write_exclusive", holder=K2)) == expected_token(
        "write_exclusive", "00000001", (K2, K1), K2
    )
    assert token(table()) != token(table(kind="write_exclusive", holder=K2))


def test_generation_wraps():
    state = table(generation="ffffffff", registrants=(K1,))
    out = run_reserve(request(key=K2, state=state))
    assert out["state"] == "done" and out["generation"] == "00000000"
    assert out["registrants"] == [K1, K2]


def test_ownership_matrix():
    held = table(kind="write_exclusive", holder=K1)
    own = run_reserve(
        request(command="unregister", key=K1, force=True, state=held)
    )
    assert own["state"] == "done" and own["type"] == "none"
    assert own["holder"] == "" and own["registrants"] == [K2]
    seize = run_reserve(
        request(command="reserve", key=K2, kind="write_exclusive", state=held)
    )
    assert seize["state"] == "rejected" and seize["stage"] == "ownership"
    forced = run_reserve(
        request(command="reserve", key=K2, kind="write_exclusive", force=True, state=held)
    )
    assert forced["state"] == "done" and forced["holder"] == K2


def test_strict_type_policy():
    loose = run_reserve(
        request(command="reserve", key=K1, kind="write_exclusive_registrants")
    )
    assert loose["stage"] == "type"
    strict = run_reserve(
        request(command="reserve", key=K1, kind="write_exclusive")
    )
    assert strict["state"] == "done" and strict["type"] == "write_exclusive"
    assert strict["generation"] == "00000002"
    assert strict["token"] == expected_token(
        "write_exclusive", "00000002", (K2, K1), K1
    )