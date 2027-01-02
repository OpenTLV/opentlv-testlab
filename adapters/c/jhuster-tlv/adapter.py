# SPDX-FileCopyrightText: 2026 Marek Cingel
# SPDX-License-Identifier: MIT

"""Serve Probe protocol v2 for the valid-input lookup of the Jhuster/TLV C port.

The adapter verifies the pinned source archive and compiles the unmodified C
sources with the observer each time it starts, so a session never runs another
library. It needs gcc on PATH and a little-endian Linux host with a four-octet int.

The library has no result for a rejected input. The adapter therefore declares
only the lookup where the Corpus guarantees complete input, and never checks
the input itself.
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
# key_list_add refuses a key that the list already has, so the lookup selects the first occurrence.
LOOKUP = {"operation": "lookup", "strictness": "valid-input", "view": "first"}
# tlv_box_parse reads both fields as native int. The observer compiles only where this is their layout.
FIELD = {"width": 4, "byte_order": "little-endian"}
CONFIGURATIONS = {"properties": {name: {"properties": {key: {"const": value} for key, value in FIELD.items()}}
                                 for name in ("tag", "length")}}
ORDERS = ("big-endian", "little-endian")
SOURCES = ("key_list.c", "key_list.h", "tlv_box.c", "tlv_box.h")


def protocol_schema(kind):
    path = files("opentlv_probe") / "protocol" / "schemas" / f"adapter-{kind}-{PROTOCOL_VERSION}.schema.json"
    return Draft202012Validator(json.loads(path.read_bytes()))


HELLO = protocol_schema("hello")
REQUEST = protocol_schema("request")
HANDSHAKE = {
    "type": "handshake", "version": PROTOCOL_VERSION,
    "adapter": {"name": "jhuster-c-adapter", "version": "0.1.0"},
    "implementation": {"name": "jhuster-tlv-c", "version": PIN["version"], "revision": PIN["commit"]},
    "standards": [{**STANDARD, "request": LOOKUP, "configurations": CONFIGURATIONS, "capabilities": []}],
    "limits": {"complete": False, "known": []},
}


def compile_observer(archive, build):
    data = archive.read_bytes()
    if hashlib.sha256(data).hexdigest() != PIN["archive"]["sha256"]:
        raise ValueError("Jhuster/TLV archive SHA-256 differs from pins.json")
    with zipfile.ZipFile(io.BytesIO(data)) as source:
        for name in SOURCES:
            (build / name).write_bytes(source.read(f"TLV-{PIN['commit']}/c/{name}"))
    # tlv_box.c calls a helper before its declaration, which GCC 14 and newer refuse by default.
    subprocess.run(["gcc", "-std=gnu11", "-Wno-error=implicit-function-declaration", "-I", build,
                    *(build / name for name in SOURCES if name.endswith(".c")),
                    Path(__file__).with_name("observer.c"), "-o", build / "observer"], check=True, stdout=sys.stderr)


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
    data = bytes.fromhex(subject["octets"])
    result, *value = subprocess.run([build / "observer", subject["tag"], str(len(data))],
                                    input=data, check=True, stdout=subprocess.PIPE).stdout.decode().splitlines()
    if (result, len(value)) not in (("value", 1), ("absent", 0)):
        raise ValueError("unexpected observer output")
    return {"status": "completed", "observation": {"outcome": "accept", "selected": value}}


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
    if (sys.platform, sys.byteorder) != ("linux", "little"):
        parser.error("the C port is supported only on little-endian Linux")
    try:
        with tempfile.TemporaryDirectory() as directory:
            serve(parser.parse_args().archive, Path(directory))
    except (OSError, ValueError, KeyError, ProtocolViolation, subprocess.CalledProcessError) as error:
        sys.exit(str(error))
