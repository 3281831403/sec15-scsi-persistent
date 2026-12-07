"""SCSI persistent reservations: registrant table, reservation matrix, generation."""

from __future__ import annotations

import hashlib

__all__ = (
    "COMMANDS",
    "POLICIES",
    "STAGES",
    "TYPES",
    "may_change",
    "parse_table",
    "profile",
    "run_reserve",
    "token",
)

ERROR = "invalid persistent reservation"
STAGES = ("table", "key", "type", "ownership", "generation")
POLICIES = ("strict", "relaxed")
DEFAULT_POLICY = "strict"
TYPES = (
    "exclusive_access",
    "exclusive_access_all_registrants",
    "exclusive_access_registrants",
    "write_exclusive",
    "write_exclusive_all_registrants",
    "write_exclusive_registrants",
)
SIMPLE_TYPES = ("exclusive_access", "write_exclusive")
COMMANDS = ("preempt", "register", "release", "reserve", "unregister")
HEX = frozenset("0123456789abcdef")
MAX_REGISTRANTS = 8
TABLE_FIELDS = frozenset({"generation", "type", "holder", "registrants"})
REQUEST_FIELDS = frozenset(
    {"state", "command", "key", "reservation_type", "force"}
)


def _hex(value, width):
    if not isinstance(value, str) or len(value) != width:
        raise ValueError(ERROR)
    if any(char not in HEX for char in value):
        raise ValueError(ERROR)
    return value


def _key(value):
    folded = _hex(value, 16)
    if folded == "0" * 16:
        raise ValueError(ERROR)
    return folded


def _flag(value):
    if not isinstance(value, bool):
        raise ValueError(ERROR)
    return value


def profile(policy=DEFAULT_POLICY):
    """Report the policy vocabulary, the stages and the reservation types."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    return {
        "policy": policy,
        "policies": list(POLICIES),
        "stages": list(STAGES),
        "types": list(TYPES),
        "commands": list(COMMANDS),
        "max_registrants": MAX_REGISTRANTS,
    }


def parse_table(state):
    """Fold one persistent reservation table."""
    if not isinstance(state, dict) or set(state) != TABLE_FIELDS:
        raise ValueError(ERROR)
    generation = _hex(state["generation"], 8)
    kind = state["type"]
    if kind != "none" and kind not in TYPES:
        raise ValueError(ERROR)
    registrants = state["registrants"]
    if not isinstance(registrants, (list, tuple)):
        raise ValueError(ERROR)
    if not 1 <= len(registrants) <= MAX_REGISTRANTS:
        raise ValueError(ERROR)
    keys = []
    for entry in registrants:
        folded = _key(entry)
        if folded in keys:
            raise ValueError(ERROR)
        keys.append(folded)
    keys = sorted(keys)
    holder = state["holder"]
    if kind == "none":
        if holder != "":
            raise ValueError(ERROR)
    else:
        if not isinstance(holder, str) or holder not in keys:
            raise ValueError(ERROR)
    return {
        "generation": generation,
        "type": kind,
        "holder": holder,
        "registrants": keys,
    }


def token(state):
    """Fold the reservation table into the status token."""
    return _digest(parse_table(state))


def _digest(folded):
    material = "|".join(
        (
            "scsi-pr",
            folded["type"],
            folded["generation"],
            ",".join(folded["registrants"]),
            folded["holder"] or "-",
        )
    )
    return hashlib.sha256(material.encode("ascii")).hexdigest()


def may_change(table, command, key, force):
    """Decide whether a registrant may issue the command."""
    if command not in COMMANDS:
        raise ValueError(ERROR)
    if command == "register":
        if key in table["registrants"]:
            raise ValueError(ERROR)
        return True
    if key not in table["registrants"]:
        raise ValueError(ERROR)
    if command == "unregister":
        if key == table["holder"] and not force:
            raise ValueError(ERROR)
        if len(table["registrants"]) == 1:
            raise ValueError(ERROR)
        return True
    if command == "reserve":
        if table["type"] != "none" and not force:
            raise ValueError(ERROR)
        return True
    if command == "release":
        if table["type"] == "none":
            raise ValueError(ERROR)
        if table["holder"] != key and not force:
            raise ValueError(ERROR)
        return True
    if table["type"] == "none":
        raise ValueError(ERROR)
    if table["holder"] == key:
        raise ValueError(ERROR)
    if not force:
        raise ValueError(ERROR)
    return True


def _next(table, command, key, kind):
    registrants = sorted(table["registrants"])
    holder = table["holder"]
    current = table["type"]
    if command == "register":
        registrants = sorted(registrants + [key])
    elif command == "unregister":
        registrants = [item for item in registrants if item != key]
        if holder == key:
            holder = ""
            current = "none"
    elif command == "reserve":
        current = kind
        holder = key
    elif command == "release":
        current = "none"
        holder = ""
    else:
        registrants = [key]
        current = kind
        holder = key
    return {
        "generation": table["generation"],
        "type": current,
        "holder": holder,
        "registrants": registrants,
    }


def _reject(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "reason": reason,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "command": "",
        "generation": "",
        "type": "none",
        "holder": "",
        "token": "",
    }


def run_reserve(request, policy=DEFAULT_POLICY):
    """Walk table, key, type, ownership and generation."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    if not isinstance(request, dict) or set(request) != REQUEST_FIELDS:
        raise ValueError(ERROR)
    try:
        table = parse_table(request["state"])
    except (ValueError, TypeError):
        return _reject("table", "table_invalid")
    try:
        key = _key(request["key"])
        force = _flag(request["force"])
    except (ValueError, TypeError):
        return _reject("key", "key_invalid")
    try:
        if request["command"] not in COMMANDS:
            raise ValueError(ERROR)
        if request["command"] in ("reserve", "preempt"):
            kind = request["reservation_type"]
            if kind not in TYPES:
                raise ValueError(ERROR)
            if policy == "strict" and kind not in SIMPLE_TYPES:
                raise ValueError(ERROR)
        else:
            kind = ""
            if request["reservation_type"] != "":
                raise ValueError(ERROR)
    except (ValueError, TypeError):
        return _reject("type", "type_invalid")
    try:
        may_change(table, request["command"], key, force)
    except (ValueError, TypeError):
        return _reject("ownership", "ownership_invalid")
    updated = _next(table, request["command"], key, kind)
    try:
        parse_table(updated)
    except (ValueError, TypeError):
        return _reject("generation", "generation_invalid")
    updated["generation"] = "%08x" % (
        (int(table["generation"], 16) + 1) & 0xFFFFFFFF
    )
    return {
        "state": "done",
        "stage": "generation",
        "reason": "",
        "stages": list(STAGES),
        "command": request["command"],
        "generation": updated["generation"],
        "type": updated["type"],
        "holder": updated["holder"],
        "registrants": list(updated["registrants"]),
        "token": _digest(updated),
    }
