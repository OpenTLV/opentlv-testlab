# SPDX-FileCopyrightText: 2026 Marek Cingel
# SPDX-License-Identifier: MIT

"""Serve Probe protocol v2 using the pinned go-tlv observer executable."""

import argparse
import json
import re
import subprocess
import sys
from importlib.resources import files
from pathlib import Path

from jsonschema import Draft202012Validator
from opentlv_probe.adapter import ProtocolViolation, encode, read_record


ROOT = Path(__file__).resolve().parents[3]
PROTOCOL_VERSION = 2
STANDARD = {"ref": "urn:opentlv:corpus:standard:fixed", "rules": "flat"}
DECODE = {"operation": "decode", "strictness": "strict", "view": "sequence"}
ORDERS = ("big-endian", "little-endian")


def protocol_schema(kind):
    path = files("opentlv_probe") / "protocol" / "schemas" / f"adapter-{kind}-{PROTOCOL_VERSION}.schema.json"
    return Draft202012Validator(json.loads(path.read_bytes()))


HELLO = protocol_schema("hello")
REQUEST = protocol_schema("request")


def properties(**members):
    return {"properties": members}


SHARED_ORDER = {"anyOf": [
    properties(tag=properties(width={"const": 1})),
    properties(length=properties(width={"const": 1})),
    *(properties(tag=properties(byte_order={"const": order}),
                 length=properties(byte_order={"const": order})) for order in ORDERS),
]}


def handshake(observer):
    pin = json.loads((ROOT / "pins.json").read_bytes())["go_tlv"]
    version = "v" + pin["version"]
    identity = subprocess.check_output([observer, "--version"], text=True).split()
    sums = Path(__file__).with_name("go.sum").read_text().splitlines()
    if (len(identity) != 2 or identity[0] != version
            or f"github.com/pauloavelar/go-tlv {version} {identity[1]}" not in sums):
        raise ValueError("observer was built against a different go-tlv module")
    return {
        "type": "handshake", "version": PROTOCOL_VERSION,
        "adapter": {"name": "go-tlv-adapter", "version": "0.1.0"},
        "implementation": {"name": "go-tlv", "version": pin["version"], "revision": pin["commit"]},
        "standards": [{**STANDARD, "request": DECODE,
                       "configurations": SHARED_ORDER, "capabilities": []}],
        "limits": {"complete": False, "known": []},
    }


def valid_field(field):
    return (isinstance(field, dict) and field.keys() == {"width", "byte_order"}
            and type(field["width"]) is int and 1 <= field["width"] <= 8
            and field["byte_order"] in ORDERS)


def observe(record, observer):
    if not REQUEST.is_valid(record):
        return {"status": "bad-request"}
    if record["standard"] != STANDARD:
        return {"status": "unsupported", "cause": "standard"}
    if record["request"] != DECODE:
        return {"status": "unsupported", "cause": "request"}
    config, subject = record["configuration"], record["input"]
    if (config.keys() != {"tag", "length"} or not all(map(valid_field, config.values()))
            or subject.keys() != {"octets"} or not isinstance(subject["octets"], str)
            or not re.fullmatch(r"(?:[a-f0-9]{2})*", subject["octets"])):
        return {"status": "bad-request"}
    tag, length = config["tag"], config["length"]
    if tag["width"] > 1 and length["width"] > 1 and tag["byte_order"] != length["byte_order"]:
        return {"status": "unsupported", "cause": "configuration"}
    # A multi-octet field determines the order. Prefer the tag's order on a tie.
    order = length["byte_order"] if tag["width"] == 1 and length["width"] > 1 else tag["byte_order"]
    args = [observer, str(tag["width"]), str(length["width"]), order]
    reply = subprocess.check_output(args, input=bytes.fromhex(subject["octets"]))
    return json.loads(reply)


def read_line(line):
    if not line.endswith(b"\n"):
        raise ValueError("missing or unterminated record")
    return read_record(line[:-1])


def serve(observer):
    stream = sys.stdin.buffer
    hello = read_line(stream.readline())
    if not HELLO.is_valid(hello) or PROTOCOL_VERSION not in hello["versions"]:
        raise ValueError("invalid hello or no shared protocol version")
    output = sys.stdout.buffer
    output.write(encode(handshake(observer)))
    output.flush()
    for line in stream:
        record = read_line(line)
        correlation = record.get("id")
        if not isinstance(correlation, str) or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}", correlation):
            raise ValueError("invalid correlation ID")
        response = observe(record, observer)
        output.write(encode({"type": "response", "id": correlation, **response}))
        output.flush()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("observer", type=Path)
    try:
        serve(parser.parse_args().observer.resolve())
    except (OSError, ValueError, ProtocolViolation, subprocess.CalledProcessError) as error:
        sys.exit(str(error))
