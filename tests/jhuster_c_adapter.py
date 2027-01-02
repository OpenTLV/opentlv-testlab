# SPDX-FileCopyrightText: 2026 Marek Cingel
# SPDX-License-Identifier: MIT

"""Check the Jhuster/TLV C adapter's wire protocol, coverage and Probe results."""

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

from fixed_evidence import verify_file
import release_contract as contract
from release_contract import PINS, ROOT, STANDARD, VALID_FIRST, VALID_INPUT_REQUESTS


ORDERS = ("big-endian", "little-endian")
LOOKUP = {"operation": "lookup", "strictness": "valid-input", "view": "first"}


def field(width, order):
    return {"width": width, "byte_order": order}


CONFIG = {"tag": field(4, ORDERS[1]), "length": field(4, ORDERS[1])}


def element(tag, value):
    return tag.to_bytes(4, "little").hex() + len(value).to_bytes(4, "little").hex() + value.hex()


def test_adapter(archive, corpus, report, provenance):
    pin = PINS["jhuster_tlv"]
    args = [sys.executable, ROOT / "adapters/c/jhuster-tlv/adapter.py", archive]
    records = [{"type": "hello", "versions": [3, 2, 1]}]
    expected = []

    def request(octets, tag, reply, config=CONFIG, **override):
        record = {"type": "request", "id": str(len(records)), "standard": STANDARD, "request": LOOKUP,
                  "configuration": config, "input": {"octets": octets, "tag": tag}}
        records.append(record | override)
        expected.append(reply)

    for tw, lw, to, lo in itertools.product(range(1, 9), range(1, 9), ORDERS, ORDERS):
        config = {"tag": field(tw, to), "length": field(lw, lo)}
        request("", "00" * tw, [] if config == CONFIG else "configuration", config)

    # Leading zeroes and the high bit of a tag, an empty value, and an element inside a value.
    # Every input is complete: the library has no defined behavior for any other.
    octets = element(0x00123456, b"\x00\xff\r\n\x1a") + element(0xFFFFFFFE, b"") \
        + element(1, bytes.fromhex(element(2, b"a")))
    for tag, selected in (("00123456", ["00ff0d0a1a"]), ("fffffffe", [""]), ("00000002", []), ("56341200", [])):
        request(octets, tag, selected)
    # The first value is selected, also an empty one, and no reply depends on an earlier request.
    request(element(2, b"aaaa") + element(1, b"bbbb") + element(2, b"cccc"), "00000002", ["61616161"])
    request(element(2, b"") + element(2, b"a") + element(1, b"b"), "00000002", [""])
    request(element(3, bytes(range(256)) * 300), "00000003", [(bytes(range(256)) * 300).hex()])

    request("", "00000000", "standard", standard=STANDARD | {"rules": "other"})
    request("", "00000000", "request", request=LOOKUP | {"view": "other"})
    for subject in ({"octets": ""}, {"octets": "", "tag": "00"}, {"octets": "", "tag": "0000000A"},
                    {"octets": "0", "tag": "00000000"}, {"octets": "", "tag": "00000000", "extra": True}):
        request("", "", "bad-request", input=subject)
    request("", "00000000", "bad-request", CONFIG | {"tag": field(True, ORDERS[1])})
    # A numbered format, a check identity or an expectation makes the request invalid.
    request("", "00000000", "bad-request", standard=STANDARD | {"ref": STANDARD["ref"] + ":1"})
    for extra in contract.leaking_records({}):
        request("", "00000000", "bad-request", **extra)
    # Support for one lookup does not extend to another view, the strict lookup or the decode.
    for subject in contract.undeclared_requests(load_snapshot(corpus), VALID_FIRST):
        request("", "", "request", **subject)
    request(element(1, b"a"), "00000001", ["61"])

    for invalid in contract.INVALID_OFFERS:
        process = subprocess.run(args, input=invalid, capture_output=True, timeout=30)
        assert process.returncode and not process.stdout and process.stderr
    with tempfile.TemporaryDirectory() as directory:
        other = Path(directory) / "other.zip"
        other.write_bytes(archive.read_bytes() + b"\0")
        process = subprocess.run([*args[:-1], other], input=b'{"type":"hello","versions":[2]}\n',
                                 capture_output=True, timeout=30)
        assert process.returncode and not process.stdout and b"SHA-256 differs" in process.stderr

    data = b"".join(json.dumps(record).encode() + b"\n" for record in records)
    lines = subprocess.run(args, input=data, stdout=subprocess.PIPE, timeout=120, check=True).stdout.splitlines()
    handshake = parse_handshake(read_record(lines[0]))
    assert handshake.implementation.name == "jhuster-tlv-c"
    assert (handshake.implementation.version, handshake.implementation.revision) == (pin["version"], pin["commit"])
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
        else:
            assert reply["status"] == "completed", (record, reply)
            assert reply["observation"] == {"outcome": "accept", "selected": want}, (record, reply)
        if int(record["id"]) <= 256:
            assert predicate.is_valid(record["configuration"]) == (want != "configuration")

    eligible = contract.eligible_checks(corpus, handshake, VALID_FIRST, 68)
    assert len(eligible) == 6 and all(configuration == CONFIG for configuration in eligible.values())
    print("All 256 configurations checked. 6 eligible Corpus checks, all of the valid-input lookup of the first occurrence.")

    requests = [argument for descriptor in VALID_INPUT_REQUESTS for argument in ("--request", *descriptor)]
    subprocess.run([sys.executable, "-m", "opentlv_probe", "run", "--corpus", corpus, *requests,
                    "--known-defects", ROOT / "known-defects.json", "--report", report, "--", *args], check=True)
    session = verify_file("jhuster-c", report, corpus=corpus, provenance=provenance)
    judged = [c for c in session["checks"] if c["verdict"] == "pass"]
    assert len(judged) == 6 and {c["response"]["observation"]["outcome"] for c in judged} == {"accept"}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path, help="the Jhuster/TLV source ZIP that pins.json names")
    parser.add_argument("corpus", type=Path)
    parser.add_argument("report", type=Path, help="destination for the Probe report")
    parser.add_argument("--provenance", type=Path, help="the toolchain record that is retained with the report")
    args = parser.parse_args()
    test_adapter(args.archive, args.corpus, args.report, args.provenance)
