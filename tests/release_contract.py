# SPDX-FileCopyrightText: 2026 Marek Cingel
# SPDX-License-Identifier: MIT

"""Share the pinned Fixed request and the support checks of the adapter tests.

Every adapter declares one request of the release-scoped Corpus. The checks
here confirm that the declaration covers only that request, on the wire and
in the support decision of the pinned Probe.
"""

import json
from importlib.resources import files
from pathlib import Path

from jsonschema import Draft202012Validator
from opentlv_probe import Applicability, SelectionPolicy, decide, load_snapshot, select


ROOT = Path(__file__).resolve().parents[1]
PINS = json.loads((ROOT / "pins.json").read_bytes())
PROTOCOL = PINS["probe"]["protocol_version"]
STANDARD = {"ref": PINS["corpus"]["standard"], "rules": "flat"}
DECODE = {"operation": "decode", "strictness": "strict", "view": "sequence"}
DESCRIPTOR = (STANDARD["ref"], STANDARD["rules"], DECODE["operation"], DECODE["strictness"], DECODE["view"])
# The Probe options that select this request.
SELECTION = ("--request", *DESCRIPTOR)
# A full run also selects the strict lookups, so that its report states the support for each of them.
LOOKUPS = tuple({"operation": "lookup", "strictness": "strict", "view": view} for view in ("first", "last", "any"))
# The strict lookup of the last occurrence.
LAST = (STANDARD["ref"], STANDARD["rules"], *LOOKUPS[1].values())
FULL_REQUESTS = tuple((STANDARD["ref"], STANDARD["rules"], *request.values()) for request in (DECODE, *LOOKUPS))
# The lookup of the first occurrence where the Corpus guarantees complete input.
VALID_FIRST = (STANDARD["ref"], STANDARD["rules"], "lookup", "valid-input", "first")
# A run with a valid-input lookup also selects the strict requests, so that its report states their support beside it.
VALID_INPUT_REQUESTS = (*FULL_REQUESTS, *((*VALID_FIRST[:4], view) for view in ("first", "last", "any")))
SELECTED_CHECKS = 410
ALL_CHECKS = 1596
# The length widths that tlv-rs supports, for the comparison of selections.
RUST_LENGTH_WIDTHS = (1, 2, 4, 8)

INVALID_OFFERS = (
    b'{"type":"hello","versions":[1]}\n', b'{"type":"hello","versions":[2.0]}\n',
    b'{"type":"hello","versions":[2],"type":"hello"}\n', b'{"type":"hello","versions":[2]}',
    b'{"type":"hello","versions":[2,9007199254740992]}\n',
)


def validator(kind):
    """Return the validator of one record type of the pinned protocol."""
    schema = files("opentlv_probe") / "protocol" / "schemas" / f"adapter-{kind}-{PROTOCOL}.schema.json"
    return Draft202012Validator(json.loads(schema.read_bytes()))


def undeclared_requests(snapshot, declared=DESCRIPTOR):
    """Return a real subject of the Corpus for each request other than the declared one."""
    found = {}
    for check in select(snapshot).checks:
        if check.descriptor == declared:
            continue
        normative = snapshot.cases[check.case_id].document["normative"]
        _, _, operation, strictness, view = check.descriptor
        found.setdefault(check.descriptor, {
            "standard": normative["standard"], "configuration": normative["configuration"],
            "input": normative["input"],
            "request": {"operation": operation, "strictness": strictness, "view": view},
        })
    assert len(found) == 13, sorted(found)
    return [found[key] for key in sorted(found)]


def leaking_records(request):
    """Return copies of a valid request that carry what an adapter must never receive."""
    return [request | {name: value} for name, value in (
        ("check_id", "fixed.flat.000001/decode"), ("expect", {"result": {"outcome": "accept", "elements": []}}),
    )]


def eligible_checks(corpus, handshake, declared=DESCRIPTOR, selected=SELECTED_CHECKS):
    """Return the applicable checks as {check ID: configuration}, as the pinned Probe decides them."""
    declaration, = handshake.record["standards"]
    assert {key: declaration[key] for key in ("ref", "rules", "request", "capabilities")} == {
        **STANDARD, "request": dict(zip(DECODE, declared[2:])), "capabilities": []}
    snapshot = load_snapshot(corpus)
    assert snapshot.usable and not snapshot.defects
    everything = select(snapshot).checks
    assert len(everything) == ALL_CHECKS
    assert len(select(snapshot, SelectionPolicy.of(requests=[declared])).checks) == selected
    eligible = {}
    for check in everything:
        configuration = snapshot.cases[check.case_id].document["normative"]["configuration"]
        if decide(check, handshake.declaration, configuration).applicability is Applicability.APPLICABLE:
            # Support for the declared request must not extend to any other request.
            assert check.descriptor == declared, check.check_id
            eligible[check.check_id] = configuration
    return eligible


def outside_rust(eligible):
    return sum(configuration["length"]["width"] not in RUST_LENGTH_WIDTHS for configuration in eligible.values())
