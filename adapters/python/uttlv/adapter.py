# SPDX-FileCopyrightText: 2026 Marek Cingel
# SPDX-License-Identifier: MIT

"""Serve Probe protocol v2 for the keyed lookup of Python uttlv.

The adapter verifies the pinned wheel and imports the unmodified library from
it each time it starts, so a session never runs an installed copy.
"""

import argparse
import hashlib
import json
import re
import sys
from importlib.resources import files
from pathlib import Path

from jsonschema import Draft202012Validator
from opentlv_probe.adapter import ProtocolViolation, encode, read_record


PIN = json.loads((Path(__file__).resolve().parents[3] / "pins.json").read_bytes())["uttlv"]
PROTOCOL_VERSION = 2
STANDARD = {"ref": "urn:opentlv:corpus:standard:fixed", "rules": "flat"}
# TLV.__setitem__ replaces an earlier value of the same key, so the lookup selects the last occurrence.
LOOKUP = {"operation": "lookup", "strictness": "strict", "view": "last"}
# The documented explicit widths. One endian setting applies to both fields.
WIDTHS = [1, 2, 3, 4]
ENDIAN = {"big-endian": "big", "little-endian": "little"}
FIELDS = ("tag", "length")
CONFIGURATIONS = {
    "properties": {name: {"properties": {"width": {"enum": WIDTHS}}} for name in FIELDS},
    "anyOf": [*({"properties": {name: {"properties": {"width": {"const": 1}}}}} for name in FIELDS),
              *({"properties": {name: {"properties": {"byte_order": {"const": order}}} for name in FIELDS}}
                for order in ENDIAN)],
}
LIMIT = "tag-number"


def protocol_schema(kind):
    path = files("opentlv_probe") / "protocol" / "schemas" / f"adapter-{kind}-{PROTOCOL_VERSION}.schema.json"
    return Draft202012Validator(json.loads(path.read_bytes()))


HELLO = protocol_schema("hello")
REQUEST = protocol_schema("request")
SUPPORTED = Draft202012Validator(CONFIGURATIONS)
HANDSHAKE = {
    "type": "handshake", "version": PROTOCOL_VERSION,
    "adapter": {"name": "uttlv-adapter", "version": "0.1.0"},
    "implementation": {"name": "uttlv", "version": PIN["version"], "revision": PIN["commit"]},
    "standards": [{**STANDARD, "request": LOOKUP, "configurations": CONFIGURATIONS, "capabilities": []}],
    "limits": {"complete": False, "known": [
        {"id": LIMIT, "description": "The key setter refuses an element whose tag number is above 65535."}]},
}


def load_library(wheel):
    if hashlib.sha256(wheel.read_bytes()).hexdigest() != PIN["wheel"]["sha256"]:
        raise ValueError("uttlv wheel SHA-256 differs from pins.json")
    sys.path.insert(0, str(wheel.resolve()))
    import uttlv
    return uttlv.TLV


def valid_field(field):
    return (isinstance(field, dict) and field.keys() == {"width", "byte_order"}
            and type(field["width"]) is int and 1 <= field["width"] <= 8
            and field["byte_order"] in ENDIAN)


def octets(value):
    return isinstance(value, str) and re.fullmatch(r"(?:[a-f0-9]{2})*", value) is not None


def observe(record, tlv_class):
    if not REQUEST.is_valid(record):
        return {"status": "bad-request"}
    if record["standard"] != STANDARD:
        return {"status": "unsupported", "cause": "standard"}
    if record["request"] != LOOKUP:
        return {"status": "unsupported", "cause": "request"}
    config, subject = record["configuration"], record["input"]
    if (config.keys() != set(FIELDS) or not all(map(valid_field, config.values()))
            or subject.keys() != {"octets", "tag"} or not all(map(octets, subject.values()))
            or len(subject["tag"]) != 2 * config["tag"]["width"]):
        return {"status": "bad-request"}
    if not SUPPORTED.is_valid(config):
        return {"status": "unsupported", "cause": "configuration"}
    tag, length = config["tag"], config["length"]
    # A one-octet field has no order, so the other field determines it.
    order = (length if tag["width"] == 1 else tag)["byte_order"]
    tlv = tlv_class(tag_size=tag["width"], len_size=length["width"], endian=ENDIAN[order])
    try:
        tlv.parse_array(bytes.fromhex(subject["octets"]))
    except TypeError as error:
        # TLV.check_key raises this for a tag number that the library cannot store. It says nothing about the input.
        if str(error) != "Invalid key format.":
            raise
        return {"status": "unsupported", "cause": "limit", "limit": LIMIT, "detail": str(error)}
    except AttributeError as error:
        # The library refuses input that is shorter than one header. The message names no field.
        if not str(error).startswith("Data must be at least "):
            raise
        return {"status": "completed", "observation": {"outcome": "reject", "reason": "truncated.header"},
                "native_code": type(error).__name__, "detail": str(error)}
    try:
        selected = [tlv[int(subject["tag"], 16)].hex()]
    except KeyError:
        selected = []
    return {"status": "completed", "observation": {"outcome": "accept", "selected": selected}}


def read_line(line):
    if not line.endswith(b"\n"):
        raise ValueError("missing or unterminated record")
    return read_record(line[:-1])


def serve(wheel):
    stream, output = sys.stdin.buffer, sys.stdout.buffer
    hello = read_line(stream.readline())
    if not HELLO.is_valid(hello) or PROTOCOL_VERSION not in hello["versions"]:
        raise ValueError("invalid hello or no shared protocol version")
    tlv_class = load_library(wheel)
    output.write(encode(HANDSHAKE))
    output.flush()
    for line in stream:
        record = read_line(line)
        correlation = record.get("id")
        if not isinstance(correlation, str) or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}", correlation):
            raise ValueError("invalid correlation ID")
        output.write(encode({"type": "response", "id": correlation, **observe(record, tlv_class)}))
        output.flush()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("wheel", type=Path, help="the uttlv wheel that pins.json names")
    try:
        serve(parser.parse_args().wheel)
    except (OSError, ValueError, KeyError, ProtocolViolation) as error:
        sys.exit(str(error))
