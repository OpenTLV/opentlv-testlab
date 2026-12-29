# SPDX-FileCopyrightText: 2026 Marek Cingel
# SPDX-License-Identifier: MIT

"""Check the uttlv adapter's wire protocol, coverage and Probe smoke results."""

import argparse
import itertools
import json
import subprocess
import sys
import tempfile
from pathlib import Path

from jsonschema import Draft202012Validator
from opentlv_probe import load_snapshot
from opentlv_probe.adapter import parse_handshake, read_record

from fixed_evidence import RUNS, verify_file
import release_contract as contract
from release_contract import LAST, PINS, ROOT, STANDARD


ORDERS = ("big-endian", "little-endian")
LOOKUP = {"operation": "lookup", "strictness": "strict", "view": "last"}


def field(width, order=ORDERS[0]):
    return {"width": width, "byte_order": order}


def element(config, tag, value):
    return "".join(number.to_bytes(config[name]["width"], config[name]["byte_order"].split("-")[0]).hex()
                   for name, number in (("tag", tag), ("length", len(value)))) + value.hex()


CONFIG = {"tag": field(2), "length": field(1)}


def test_adapter(wheel, corpus, report, provenance):
    pin = PINS["uttlv"]
    args = [sys.executable, ROOT / "adapters/python/uttlv/adapter.py", wheel]
    records = [{"type": "hello", "versions": [3, 2, 1]}]
    expected = []

    def request(octets, tag, reply, config=CONFIG, **override):
        record = {"type": "request", "id": str(len(records)), "standard": STANDARD, "request": LOOKUP,
                  "configuration": config, "input": {"octets": octets, "tag": tag}}
        records.append(record | override)
        expected.append(reply)

    for tw, lw, to, lo in itertools.product(range(1, 9), range(1, 9), ORDERS, ORDERS):
        config = {"tag": field(tw, to), "length": field(lw, lo)}
        supported = max(tw, lw) <= 4 and (1 in (tw, lw) or to == lo)
        request(element(config, 1, b"\xab\xcd"), (1).to_bytes(tw, "big").hex(),
                ["abcd"] if supported else "configuration", config)

    # Leading zeroes, the largest tag number, an empty value, and an element inside a value.
    octets = (element(CONFIG, 0x0012, b"\x00\xff") + element(CONFIG, 0xFFFF, b"")
              + element(CONFIG, 1, bytes.fromhex(element(CONFIG, 2, b"a"))))
    for tag, selected in (("0012", ["00ff"]), ("ffff", [""]), ("0002", []), ("1200", [])):
        request(octets, tag, selected)
    # The last value is selected, and no reply depends on an earlier request.
    request(element(CONFIG, 2, b"aaaa") + element(CONFIG, 1, b"bbbb") + element(CONFIG, 2, b"cccc"), "0002", ["63636363"])
    request("0001", "0001", ("truncated.header", "AttributeError"))
    # The limit concerns the tags of the input. A query for a larger tag is an ordinary absence.
    wide = {"tag": field(3), "length": field(1)}
    request(element(wide, 0xFFFF, b"a"), "00ffff", ["61"], wide)
    request(element(wide, 0x10000, b"a"), "00ffff", "limit", wide)
    request(element(wide, 0xFFFF, b"a"), "010000", [], wide)

    request("", "0000", "standard", standard=STANDARD | {"rules": "other"})
    request("", "0000", "request", request=LOOKUP | {"view": "other"})
    for subject in ({"octets": ""}, {"octets": "", "tag": "00"}, {"octets": "", "tag": "000A"},
                    {"octets": "0", "tag": "0000"}, {"octets": "", "tag": "0000", "extra": True}):
        request("", "", "bad-request", input=subject)
    request("", "0000", "bad-request", CONFIG | {"length": field(True)})
    # A numbered format, a check identity or an expectation makes the request invalid.
    request("", "0000", "bad-request", standard=STANDARD | {"ref": STANDARD["ref"] + ":1"})
    for extra in contract.leaking_records({}):
        request("", "0000", "bad-request", **extra)
    # Support for one lookup does not extend to another view, the valid-input lookup or the decode.
    for subject in contract.undeclared_requests(load_snapshot(corpus), LAST):
        request("", "", "request", **subject)
    request(element(CONFIG, 1, b"a"), "0001", ["61"])

    for invalid in contract.INVALID_OFFERS:
        process = subprocess.run(args, input=invalid, capture_output=True, timeout=30)
        assert process.returncode and not process.stdout and process.stderr
    with tempfile.TemporaryDirectory() as directory:
        other = Path(directory) / wheel.name
        other.write_bytes(wheel.read_bytes() + b"\0")
        process = subprocess.run([*args[:-1], other], input=b'{"type":"hello","versions":[2]}\n',
                                 capture_output=True, timeout=30)
        assert process.returncode and not process.stdout and b"SHA-256 differs" in process.stderr

    data = b"".join(json.dumps(record).encode() + b"\n" for record in records)
    lines = subprocess.run(args, input=data, stdout=subprocess.PIPE, timeout=120, check=True).stdout.splitlines()
    handshake = parse_handshake(read_record(lines[0]))
    assert handshake.implementation.name == "uttlv"
    assert (handshake.implementation.version, handshake.implementation.revision) == (pin["version"], pin["commit"])
    limit, = handshake.record["limits"]["known"]
    predicate = Draft202012Validator(handshake.record["standards"][0]["configurations"])
    validator = contract.validator("response")
    for line, record, want in zip(lines[1:], records[1:], expected, strict=True):
        reply = read_record(line)
        validator.validate(reply)
        assert reply["id"] == record["id"]
        if want == "bad-request":
            assert reply["status"] == want, (record, reply)
        elif isinstance(want, str):
            assert reply["status"] == "unsupported" and reply["cause"] == want, (record, reply)
            assert reply.get("limit") == (limit["id"] if want == "limit" else None), (record, reply)
        elif isinstance(want, tuple):
            reason, native_code = want
            assert reply["status"] == "completed", (record, reply)
            assert reply["observation"] == {"outcome": "reject", "reason": reason}, (record, reply)
            assert reply["native_code"] == native_code and reply["detail"], (record, reply)
        else:
            assert reply["status"] == "completed", (record, reply)
            assert reply["observation"] == {"outcome": "accept", "selected": want}, (record, reply)
        if int(record["id"]) <= 256:
            assert predicate.is_valid(record["configuration"]) == (want != "configuration")

    eligible = contract.eligible_checks(corpus, handshake, LAST, 96)
    assert len(eligible) == 66
    print("All 256 configurations checked. 66 eligible Corpus checks, all of the strict lookup of the last occurrence.")

    run = RUNS["uttlv-smoke"]
    scope = [argument for descriptor in run.requests for argument in ("--request", *descriptor)]
    scope += [argument for case in run.cases for argument in ("--case", case)]
    subprocess.run([sys.executable, "-m", "opentlv_probe", "run", "--corpus", corpus, *scope,
                    "--known-defects", ROOT / "known-defects.json", "--report", report, "--", *args], check=True)
    session = verify_file("uttlv-smoke", report, corpus=corpus, provenance=provenance)
    judged = {c["case_id"][-6:]: c["response"]["observation"] for c in session["checks"] if c["verdict"] == "pass"}
    assert {case: found.get("selected", found.get("reason")) for case, found in judged.items()} == {
        "000411": ["aa"], "000425": ["c4c5"], "000453": [], "000460": ["cd"], "000471": "truncated.header"}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("wheel", type=Path, help="the uttlv wheel that pins.json names")
    parser.add_argument("corpus", type=Path)
    parser.add_argument("report", type=Path, help="destination for the Probe smoke report")
    parser.add_argument("--provenance", type=Path, help="the toolchain record that is retained with the report")
    args = parser.parse_args()
    test_adapter(args.wheel, args.corpus, args.report, args.provenance)
