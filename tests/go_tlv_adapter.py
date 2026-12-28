# SPDX-FileCopyrightText: 2026 Marek Cingel
# SPDX-License-Identifier: MIT

"""Check the Go adapter's wire protocol, dependency identity and coverage."""

import argparse
import hashlib
import itertools
import json
import subprocess
import sys
from importlib.resources import files
from pathlib import Path

from jsonschema import Draft202012Validator
from opentlv_probe import Request, load_snapshot, report_error, select
from opentlv_probe.adapter import parse_handshake, read_record


ROOT = Path(__file__).resolve().parents[1]
DECODE = {"operation": "decode", "view": "sequence", "strictness": "strict"}
STANDARD = {"ref": "urn:opentlv:corpus:standard:fixed:1", "rules": "flat"}
ORDERS = ("big-endian", "little-endian")


def field(width, order):
    return {"width": width, "byte_order": order}


def test_adapter(observer, corpus, module, report):
    pin = json.loads((ROOT / "pins.json").read_bytes())["go_tlv"]
    metadata = json.loads(module.read_bytes())
    assert metadata["Path"] == "github.com/pauloavelar/go-tlv"
    assert metadata["Version"] == "v" + pin["version"]
    info = json.loads(Path(metadata["Info"]).read_bytes())
    assert info["Origin"]["Hash"] == pin["commit"]
    assert hashlib.sha256(Path(metadata["Zip"]).read_bytes()).hexdigest() == pin["archive"]["sha256"]
    args = [sys.executable, ROOT / "adapters/go/go-tlv/adapter.py", observer]
    hello = {"type": "hello", "versions": [2, 1]}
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
    request({"tag": field(1, ORDERS[0]), "length": field(8, ORDERS[1])},
            "000100000000000000ab", accepted(("00", "ab")))
    request({"tag": field(8, ORDERS[1]), "length": field(8, ORDERS[1])},
            "01020304050607080100000000000000ff", accepted(("0807060504030201", "ff")))

    for invalid in [b'{"type":"hello","versions":[2]}\n', b'{"type":"hello","versions":[1.0]}\n',
                    b'{"type":"hello","versions":[1],"type":"hello"}\n', b'{"type":"hello","versions":[1]}']:
        process = subprocess.run(args, input=invalid, capture_output=True, timeout=30)
        assert process.returncode and not process.stdout and process.stderr
    data = b"".join(json.dumps(record).encode() + b"\n" for record in records)
    lines = subprocess.check_output(args, input=data, timeout=120).splitlines()
    handshake = parse_handshake(read_record(lines[0]))
    assert handshake.implementation.name == "go-tlv"
    assert (handshake.implementation.version, handshake.implementation.revision) == (pin["version"], pin["commit"])
    declaration, = handshake.record["standards"]
    assert declaration["requests"] == [DECODE] and declaration["capabilities"] == []
    predicate = Draft202012Validator(declaration["configurations"])
    response_schema = files("opentlv_probe") / "protocol/schemas/adapter-response-1.schema.json"
    validator = Draft202012Validator(json.loads(response_schema.read_bytes()))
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

    rust = json.loads((ROOT / "docs/evidence/tlv-rs/windows-x64.json").read_bytes())
    rust_checks = {(c["check_id"], c["digest"]) for c in rust["implementations"][0]["checks"]
                   if c["support"]["applicability"] == "applicable"}
    snapshot = load_snapshot(corpus)
    selection = select(snapshot)
    eligible = set()
    for check in selection.checks:
        normative = snapshot.cases[check.case_id].document["normative"]
        if (normative["standard"] == STANDARD and check.request == Request(**DECODE)
                and not check.requires and predicate.is_valid(normative["configuration"])):
            eligible.add((check.check_id, check.digest))
    assert len(selection.checks) == 282 and len(eligible) == 175 and len(eligible - rust_checks) == 72
    print("All 256 configurations checked. 175 eligible Corpus checks, including 72 outside the Rust selection.")

    subprocess.run([sys.executable, "-m", "opentlv_probe", "run", "--corpus", corpus,
                    "--known-defects", ROOT / "known-defects.json", "--report", report,
                    "--case", "fixed.flat.000004", "--case", "fixed.flat.000008",
                    "--case", "fixed.flat.000012", "--case", "fixed.flat.000016", "--", *args], check=True)
    evidence = json.loads(report.read_bytes())
    assert report_error(evidence) is None
    session, = evidence["implementations"]
    assert [(c["verdict"], c["reason_match"]) for c in session["checks"]] == [
        ("pass", None), ("unsupported", None), ("pass", "ancestor"), ("pass", "exact"),
    ]


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("observer", type=Path)
    parser.add_argument("corpus", type=Path)
    parser.add_argument("module", type=Path, help="go mod download -json output")
    parser.add_argument("report", type=Path, help="destination for the Probe smoke report")
    args = parser.parse_args()
    test_adapter(args.observer.resolve(), args.corpus, args.module, args.report)
