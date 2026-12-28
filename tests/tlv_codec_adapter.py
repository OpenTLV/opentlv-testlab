# SPDX-FileCopyrightText: 2026 Marek Cingel
# SPDX-License-Identifier: MIT

"""Check the tlv-codec adapter's dependency identity, wire protocol, coverage and Probe smoke scope."""

import argparse
from importlib.resources import files
import itertools
import json
from pathlib import Path
import subprocess
import sys
import tomllib

from jsonschema import Draft202012Validator
from opentlv_probe import Request, load_snapshot, report_error, select
from opentlv_probe.adapter import parse_handshake, read_record


ROOT = Path(__file__).resolve().parents[1]
DECODE = {"operation": "decode", "view": "sequence", "strictness": "strict"}
STANDARD = {"ref": "urn:opentlv:corpus:standard:fixed:1", "rules": "flat"}
ORDERS = ("big-endian", "little-endian")
# The public smoke scope. It is not a complete conformance run of the eligible checks.
SMOKE = {
    "fixed.flat.000004": ("pass", None),
    "fixed.flat.000008": ("unsupported", None),
    "fixed.flat.000012": ("pass", "ancestor"),
    "fixed.flat.000016": ("pass", "exact"),
}


def field(width, order):
    return {"width": width, "byte_order": order}


def check_identity(pin, cargo_metadata):
    lock = tomllib.loads((ROOT / "adapters/rust/tlv-codec/Cargo.lock").read_text(encoding="utf-8"))
    crate, = (p for p in lock["package"] if p["name"] == "tlv-codec")
    assert (crate["version"], crate["checksum"]) == (pin["version"], pin["archive"]["sha256"])
    assert pin["revision"] == "sha256:" + pin["archive"]["sha256"]
    packages = json.loads(cargo_metadata.read_bytes())["packages"]
    package, = (p for p in packages if p["name"] == "tlv-codec")
    assert package["version"] == pin["version"]
    vcs = json.loads(Path(package["manifest_path"]).with_name(".cargo_vcs_info.json").read_bytes())
    assert vcs["git"] == {"sha1": pin["vcs"]["commit"], "dirty": pin["vcs"]["dirty"]}


def test_adapter(adapter, corpus, cargo_metadata, report):
    pin = json.loads((ROOT / "pins.json").read_bytes())["tlv_codec"]
    check_identity(pin, cargo_metadata)
    records = [{"type": "hello", "versions": [2, 1]}]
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
        supported = tw in (1, 2, 4) and (tw == 1 or to == ORDERS[0]) and (lw == 1 or lo == ORDERS[0])
        # High tag bits and a leading zero in the length field.
        tag = bytes(range(0xf8, 0xf8 + tw))
        wire = tag + (2).to_bytes(lw, "big") + b"\x00\xff"
        request(config, wire.hex(), accepted((tag.hex(), "00ff")) if supported else "configuration")

    config = {"tag": field(2, ORDERS[0]), "length": field(1, ORDERS[1])}
    request(config, "", accepted())
    request(config, "000a01ff000a02eeff", accepted(("000a", "ff"), ("000a", "eeff")))
    request(config, "000a01ff00", ("truncated.header", "DecodeError::HeaderTruncated"))
    request(config, "000a01ff000a", ("truncated.header", "DecodeError::HeaderTruncated"))
    request(config, "000a01ff000a02ee", ("truncated.value", "DecodeError::ValueTruncated"))
    # tlv-codec's TlvIter rejects a zero-length value. Fixed edition 1 accepts it.
    request(config, "000a01ff000b00", (None, "DecodeError::EmptyValue"))
    request(config, "", "standard", standard=STANDARD | {"rules": "other"})
    request(config, "", "request", request=DECODE | {"view": "other"})
    request(config, "", "bad-request", input={"octets": "", "extra": True})
    request(config, "", "bad-request", configuration=config | {"tag": field(True, ORDERS[0])})
    request(config, "000a01ff", accepted(("000a", "ff")))

    for invalid in [b'{"type":"hello","versions":[2]}\n', b'{"type":"hello","versions":[1.0]}\n',
                    b'{"type":"hello","versions":[1],"type":"hello"}\n', b'{"type":"hello","versions":[1]}']:
        process = subprocess.run([adapter], input=invalid, capture_output=True, timeout=30)
        assert process.returncode and not process.stdout and process.stderr
    data = b"".join(json.dumps(record).encode() + b"\n" for record in records)
    process = subprocess.run([adapter], input=data, capture_output=True, timeout=120)
    assert process.returncode == 0, process.stderr
    lines = process.stdout.splitlines()
    handshake = parse_handshake(read_record(lines[0]))
    assert handshake.adapter.name == "tlv-codec-adapter"
    assert handshake.implementation.name == "tlv-codec"
    assert (handshake.implementation.version, handshake.implementation.revision) == (pin["version"], pin["revision"])
    assert handshake.record["limits"] == {"complete": True, "known": []}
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
            assert reply["status"] == want, reply
        elif isinstance(want, str):
            assert reply["status"] == "unsupported" and reply["cause"] == want, reply
        elif isinstance(want, tuple):
            reason, native_code = want
            observation = {"outcome": "reject"} | ({"reason": reason} if reason else {})
            assert reply["status"] == "completed" and reply["observation"] == observation, reply
            assert reply["native_code"] == native_code and reply["detail"], reply
        else:
            assert reply["status"] == "completed" and reply["observation"] == want, reply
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
    assert len(selection.checks) == 282 and len(eligible) == 51 and len(eligible - rust_checks) == 16
    print("All 256 configurations checked. 51 eligible Corpus checks, including 16 outside the Rust selection.")

    cases = [arg for case in SMOKE for arg in ("--case", case)]
    subprocess.run([sys.executable, "-m", "opentlv_probe", "run", "--corpus", corpus,
                    "--known-defects", ROOT / "known-defects.json", "--report", report,
                    *cases, "--", adapter], check=True)
    evidence = json.loads(report.read_bytes())
    assert report_error(evidence) is None
    session, = evidence["implementations"]
    assert session["implementation"] == {"name": "tlv-codec", "version": pin["version"], "revision": pin["revision"]}
    outcomes = {c["check_id"].split("/")[0]: (c["verdict"], c["reason_match"]) for c in session["checks"]}
    assert outcomes == SMOKE, outcomes
    print(f"Probe smoke scope: {', '.join(SMOKE)}; 3 passed, 1 unsupported configuration.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("adapter", type=Path)
    parser.add_argument("corpus", type=Path)
    parser.add_argument("cargo_metadata", type=Path, help="cargo metadata --format-version 1 output")
    parser.add_argument("report", type=Path, help="destination for the Probe smoke report")
    args = parser.parse_args()
    test_adapter(args.adapter.resolve(), args.corpus, args.cargo_metadata, args.report)
