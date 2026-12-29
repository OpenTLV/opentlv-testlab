# SPDX-FileCopyrightText: 2026 Marek Cingel
# SPDX-License-Identifier: MIT

"""Serve Probe protocol v2 for the keyed lookup of the Jhuster/TLV Java port.

The adapter verifies the pinned source archive and compiles the unmodified
TlvBox.java with the observer each time it starts, so a session never runs
other classes. It needs java and javac 17 or newer on PATH.
"""

import argparse
import hashlib
import io
import json
import re
import subprocess
import sys
import tempfile
import zipfile
from importlib.resources import files
from pathlib import Path

from jsonschema import Draft202012Validator
from opentlv_probe.adapter import ProtocolViolation, encode, read_record


PIN = json.loads((Path(__file__).resolve().parents[3] / "pins.json").read_bytes())["jhuster_tlv"]
PROTOCOL_VERSION = 2
STANDARD = {"ref": "urn:opentlv:corpus:standard:fixed", "rules": "flat"}
# HashMap.put replaces an earlier value of the same key, so the lookup selects the last occurrence.
LOOKUP = {"operation": "lookup", "strictness": "strict", "view": "last"}
# TlvBox reads both fields with ByteBuffer.getInt in little-endian order.
FIELD = {"width": 4, "byte_order": "little-endian"}
CONFIGURATIONS = {"properties": {name: {"properties": {key: {"const": value} for key, value in FIELD.items()}}
                                 for name in ("tag", "length")}}
ORDERS = ("big-endian", "little-endian")


def protocol_schema(kind):
    path = files("opentlv_probe") / "protocol" / "schemas" / f"adapter-{kind}-{PROTOCOL_VERSION}.schema.json"
    return Draft202012Validator(json.loads(path.read_bytes()))


HELLO = protocol_schema("hello")
REQUEST = protocol_schema("request")
HANDSHAKE = {
    "type": "handshake", "version": PROTOCOL_VERSION,
    "adapter": {"name": "jhuster-java-adapter", "version": "0.1.0"},
    "implementation": {"name": "jhuster-tlv-java", "version": PIN["version"], "revision": PIN["commit"]},
    "standards": [{**STANDARD, "request": LOOKUP, "configurations": CONFIGURATIONS, "capabilities": []}],
    "limits": {"complete": False, "known": []},
}


def compile_observer(archive, build):
    data = archive.read_bytes()
    if hashlib.sha256(data).hexdigest() != PIN["archive"]["sha256"]:
        raise ValueError("Jhuster/TLV archive SHA-256 differs from pins.json")
    with zipfile.ZipFile(io.BytesIO(data)) as source:
        (build / "TlvBox.java").write_bytes(source.read(f"TLV-{PIN['commit']}/Java/TlvBox.java"))
    subprocess.run(["javac", "-encoding", "UTF-8", "-d", build, build / "TlvBox.java",
                    Path(__file__).with_name("JhusterObserver.java")], check=True, stdout=sys.stderr)


def valid_field(field):
    return (isinstance(field, dict) and field.keys() == {"width", "byte_order"}
            and type(field["width"]) is int and 1 <= field["width"] <= 8
            and field["byte_order"] in ORDERS)


def octets(value):
    return isinstance(value, str) and re.fullmatch(r"(?:[a-f0-9]{2})*", value) is not None


def observe(record, build):
    if not REQUEST.is_valid(record):
        return {"status": "bad-request"}
    if record["standard"] != STANDARD:
        return {"status": "unsupported", "cause": "standard"}
    if record["request"] != LOOKUP:
        return {"status": "unsupported", "cause": "request"}
    config, subject = record["configuration"], record["input"]
    if (config.keys() != {"tag", "length"} or not all(map(valid_field, config.values()))
            or subject.keys() != {"octets", "tag"} or not all(map(octets, subject.values()))
            or len(subject["tag"]) != 2 * config["tag"]["width"]):
        return {"status": "bad-request"}
    if config != {"tag": FIELD, "length": FIELD}:
        return {"status": "unsupported", "cause": "configuration"}
    result, *detail = subprocess.run(
        ["java", "-cp", build, "JhusterObserver", subject["tag"]],
        input=bytes.fromhex(subject["octets"]), check=True, stdout=subprocess.PIPE).stdout.decode().splitlines()
    if result in ("value", "absent"):
        return {"status": "completed", "observation": {"outcome": "accept", "selected": detail}}
    # The exceptions do not name the incomplete field. A negative array size does not show a truncation by itself.
    reason = {"reason": "truncated"} if result == "truncated" else {}
    return {"status": "completed", "observation": {"outcome": "reject", **reason},
            "native_code": detail[0].split(":")[0], "detail": detail[0]}


def read_line(line):
    if not line.endswith(b"\n"):
        raise ValueError("missing or unterminated record")
    return read_record(line[:-1])


def serve(archive, build):
    stream, output = sys.stdin.buffer, sys.stdout.buffer
    hello = read_line(stream.readline())
    if not HELLO.is_valid(hello) or PROTOCOL_VERSION not in hello["versions"]:
        raise ValueError("invalid hello or no shared protocol version")
    compile_observer(archive, build)
    output.write(encode(HANDSHAKE))
    output.flush()
    for line in stream:
        record = read_line(line)
        correlation = record.get("id")
        if not isinstance(correlation, str) or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}", correlation):
            raise ValueError("invalid correlation ID")
        output.write(encode({"type": "response", "id": correlation, **observe(record, build)}))
        output.flush()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("archive", type=Path, help="the Jhuster/TLV source ZIP that pins.json names")
    try:
        with tempfile.TemporaryDirectory() as directory:
            serve(parser.parse_args().archive, Path(directory))
    except (OSError, ValueError, KeyError, ProtocolViolation, subprocess.CalledProcessError) as error:
        sys.exit(str(error))
