# SPDX-FileCopyrightText: 2026 Marek Cingel
# SPDX-License-Identifier: MIT

"""Check the Go adapter's wire protocol, dependency identity and coverage."""

import argparse
import hashlib
import itertools
import json
import subprocess
import sys
from pathlib import Path

from jsonschema import Draft202012Validator
from opentlv_probe import load_snapshot
from opentlv_probe.adapter import parse_handshake, read_record

from fixed_evidence import verify_file
import release_contract as contract
from release_contract import DECODE, PINS, ROOT, STANDARD


ORDERS = ("big-endian", "little-endian")


def field(width, order):
    return {"width": width, "byte_order": order}


def test_adapter(observer, corpus, module, report, provenance):
    pin = PINS["go_tlv"]
    metadata = json.loads(module.read_bytes())
    assert metadata["Path"] == "github.com/pauloavelar/go-tlv"
    assert metadata["Version"] == "v" + pin["version"]
    info = json.loads(Path(metadata["Info"]).read_bytes())
    assert info["Origin"]["Hash"] == pin["commit"]
    assert hashlib.sha256(Path(metadata["Zip"]).read_bytes()).hexdigest() == pin["archive"]["sha256"]
    args = [sys.executable, ROOT / "adapters/go/go-tlv/adapter.py", observer]
    hello = {"type": "hello", "versions": [3, 2, 1]}
    records = [hello]
    expected = []

    def request(config, octets, reply, **override):
        record = {"type": "request", "id": str(len(records)), "standard": STANDARD,
                  "request": DECODE, "configuration": config, "input": {"octets": octets}}
        records.append(record | override)
        expected.append(reply)

    def accepted(*pairs):
        return {"outcome": "accept", "elements": [{"tag": tag, "value": val} for tag, val in pairs]}

    for tw, lw, to, lo in itertools.product(range(1, 9), range(1, 9), ORDERS, ORDERS):
        config = {"tag": field(tw, to), "length": field(lw, lo)}
        supported = tw == 1 or lw == 1 or to == lo
        request(config, "00" * (tw + lw), accepted(("00" * tw, "")) if supported else "configuration")

    config = {"tag": field(3, ORDERS[0]), "length": field(1, ORDERS[1])}
    request(config, "00001201ff00001200", accepted(("000012", "ff"), ("000012", "")))
    request(config, "00", {"outcome": "reject", "reason": "truncated.header"})
    request(config, "00001202ff", {"outcome": "reject", "reason": "truncated.value"})
    request(config, "", "standard", standard=STANDARD | {"rules": "other"})
    request(config, "", "request", request=DECODE | {"view": "other"})
    request(config, "", "bad-request", input={"octets": "", "extra": True})
    request(config, "", "bad-request", configuration=config | {"tag": field(True, ORDERS[0])})
    # A numbered format, a check identity or an expectation makes the request invalid.
    request(config, "", "bad-request", standard=STANDARD | {"ref": STANDARD["ref"] + ":1"})
    for extra in contract.leaking_records({}):
        request(config, "", "bad-request", **extra)
    # Support for the decode does not extend to another request, such as an encode.
    for subject in contract.undeclared_requests(load_snapshot(corpus)):
        request(None, "", "request", **subject)
    request({"tag": field(1, ORDERS[0]), "length": field(8, ORDERS[1])},
            "000100000000000000ab", accepted(("00", "ab")))
    request({"tag": field(8, ORDERS[1]), "length": field(8, ORDERS[1])},
            "01020304050607080100000000000000ff", accepted(("0807060504030201", "ff")))

    for invalid in contract.INVALID_OFFERS:
        process = subprocess.run(args, input=invalid, capture_output=True, timeout=30)
        assert process.returncode and not process.stdout and process.stderr
    data = b"".join(json.dumps(record).encode() + b"\n" for record in records)
    lines = subprocess.check_output(args, input=data, timeout=120).splitlines()
    handshake = parse_handshake(read_record(lines[0]))
    assert handshake.implementation.name == "go-tlv"
    assert (handshake.implementation.version, handshake.implementation.revision) == (pin["version"], pin["commit"])
    declaration, = handshake.record["standards"]
    assert declaration["request"] == DECODE and declaration["capabilities"] == []
    predicate = Draft202012Validator(declaration["configurations"])
    validator = contract.validator("response")
    for line, record, want in zip(lines[1:], records[1:], expected, strict=True):
        reply = read_record(line)
        validator.validate(reply)
        assert reply["id"] == record["id"]
        if want == "bad-request":
            assert reply["status"] == want
        elif isinstance(want, str):
            assert reply["status"] == "unsupported" and reply["cause"] == want
        else:
            assert reply["status"] == "completed" and reply["observation"] == want
            if want["outcome"] == "reject":
                assert reply["detail"]
        if int(record["id"]) <= 256:
            assert predicate.is_valid(record["configuration"]) == (want != "configuration")

    eligible = contract.eligible_checks(corpus, handshake)
    assert len(eligible) == 295 and contract.outside_rust(eligible) == 126
    print("All 256 configurations checked. 295 eligible Corpus checks, including 126 outside the Rust selection.")

    subprocess.run([sys.executable, "-m", "opentlv_probe", "run", "--corpus", corpus,
                    "--known-defects", ROOT / "known-defects.json", "--report", report,
                    *contract.SELECTION, "--case", "fixed.flat.000004", "--case", "fixed.flat.000008",
                    "--case", "fixed.flat.000012", "--case", "fixed.flat.000016", "--", *args], check=True)
    session = verify_file("go-tlv-smoke", report, corpus=corpus, provenance=provenance)
    assert [(c["verdict"], c["reason_match"]) for c in session["checks"]] == [
        ("pass", None), ("unsupported", None), ("pass", "ancestor"), ("pass", "exact"),
    ]


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("observer", type=Path)
    parser.add_argument("corpus", type=Path)
    parser.add_argument("module", type=Path, help="go mod download -json output")
    parser.add_argument("report", type=Path, help="destination for the Probe smoke report")
    parser.add_argument("--provenance", type=Path, help="the toolchain record that is retained with the report")
    args = parser.parse_args()
    test_adapter(args.observer.resolve(), args.corpus, args.module, args.report, args.provenance)
