# SPDX-FileCopyrightText: 2026 Marek Cingel
# SPDX-License-Identifier: MIT

"""Exercise the shared native adapter support through its C99 test program."""

import argparse
import json
from pathlib import Path
import subprocess

import release_contract as contract


OFFER = {"type": "hello", "versions": [contract.PROTOCOL]}


def request(octets, name="r", width=2, order="big"):
    field = {"width": width, "byte_order": f"{order}-endian"}
    return {"type": "request", "id": name, "standard": contract.STANDARD, "request": contract.DECODE,
            "configuration": {"tag": field, "length": field}, "input": {"octets": octets}}


def session(executable, *requests, arguments=()):
    for kind, record in (("hello", OFFER), *(("request", r) for r in requests)):
        contract.validator(kind).validate(record)
    data = b"".join(json.dumps(record).encode() + b"\n" for record in (OFFER, *requests))
    process = subprocess.run([executable, *arguments], input=data, capture_output=True, timeout=30)
    replies = [json.loads(line) for line in process.stdout.splitlines()]
    for kind, record in zip(("handshake", *["response"] * len(requests)), replies):
        contract.validator(kind).validate(record)
    return process.returncode, replies, process.stderr.decode()


def check_support(executable):
    accepted = {"status": "completed", "observation": {"outcome": "accept", "elements": [
        {"tag": "00aa", "value": "ff00"}]}}
    swapped = {"status": "completed", "observation": {"outcome": "accept", "elements": [
        {"tag": "aa00", "value": ""}]}}
    empty = {"status": "completed", "observation": {"outcome": "accept", "elements": []}}
    scripts = [
        (request("00aaff00"), accepted),
        # Only a little-endian tag is reversed. Values keep their order.
        (request("00aa", order="little"), swapped),
        (request(""), empty),
        # Elements before a rejection are not reported, also not in the next response.
        (request("01aa"), {"status": "completed", "observation": {"outcome": "reject", "reason": "truncated.value"}}),
        (request("02aa"), {"status": "unsupported", "cause": "limit", "limit": "scripted"}),
        (request("03aa"), {"status": "unsupported", "cause": "limit"}),
        (request("00aaff00"), accepted),
    ]
    requests = [r | {"id": f"r{i}"} for i, (r, _) in enumerate(scripts)]
    code, (hello, *replies), error = session(executable, *requests)
    assert code == 0 and not error, error
    assert hello["adapter"]["name"] == "testlab-support-test"
    assert hello["implementation"]["name"] == "OpenTLV"
    assert hello["standards"] == [{**contract.STANDARD, "request": contract.DECODE,
                                   "configurations": True, "capabilities": []}]
    assert hello["limits"] == {"complete": True, "known": [
        {"id": "scripted", "description": 'A "scripted" limit.'}]}
    assert replies == [{"type": "response", "id": r["id"], **expected}
                       for r, (_, expected) in zip(requests, scripts, strict=True)], replies

    # A library failure or an adapter mistake ends the process without a response.
    for octets, message in (("04aa", ""), ("05aa", "continued after its result"), ("06aa", "returned no result")):
        code, replies, error = session(executable, request(octets), request(""))
        assert code != 0 and len(replies) == 1, (octets, code, replies)
        assert error.startswith("testlab-support-test: ") and message in error, error

    # The session refuses to declare a request whose input it cannot read.
    code, replies, error = session(executable, arguments=["lookup"])
    assert code != 0 and not replies and "cannot read the input" in error, error


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("executable", type=Path)
    check_support(parser.parse_args().executable.resolve())
    print("The C99 client, its declaration, all results and all failures passed.")
