# SPDX-FileCopyrightText: 2026 Marek Cingel
# SPDX-License-Identifier: MIT

"""Exercise the native executable with the pinned Probe wire contracts."""

import argparse
import json
from pathlib import Path
import subprocess

from opentlv_probe import load_snapshot
from opentlv_probe.adapter import parse_handshake

import release_contract as contract


def records(data):
    return [json.loads(line) for line in data.splitlines()]


def check_adapter(executable, protocol, corpus, tlv_rs=False, name=None):
    schemas = {kind: contract.validator(kind) for kind in ("hello", "request", "handshake", "response")}
    transcripts = protocol / "transcripts" / str(contract.PROTOCOL)
    library = contract.PINS["tlv_rs" if tlv_rs else "fixed_candidate" if name else "opentlv"]

    def exchange(data):
        sent = records(data)
        for record in sent:
            schemas[record["type"]].validate(record)
        process = subprocess.run([executable], input=data, capture_output=True, timeout=30)
        assert process.returncode == 0, process.stderr
        assert process.stdout.endswith(b"\n")
        replies = records(process.stdout.decode("utf-8"))
        assert len(replies) == len(sent)
        hello, *responses = replies
        schemas["handshake"].validate(hello)
        assert hello["implementation"] == {
            "name": "tlv-rs" if tlv_rs else "OpenTLV", "version": library["version"],
            "revision": library["commit"],
        }
        assert hello["adapter"]["name"] == ("tlv-rs-adapter" if tlv_rs else name or "opentlv-adapter")
        assert hello["limits"]["complete"] is True
        assert [limit["id"] for limit in hello["limits"]["known"]] == ([] if tlv_rs else ["native-input-size"])
        for request, reply in zip(sent[1:], responses, strict=True):
            schemas["response"].validate(reply)
            assert reply["id"] == request["id"]
        return hello, responses

    # Negotiation is independent of member order, escaping, and other offered versions.
    exchange(b'{ "versions" : [9007199254740991, 1, 2], "ty\\u0070e" : "hello" }\n')
    for offer in (*contract.INVALID_OFFERS, b'{"type":"hello","versions":[2],"\\u0074ype":"hello"}\n'):
        process = subprocess.run([executable], input=offer, capture_output=True, timeout=30)
        assert process.returncode != 0 and not process.stdout and process.stderr

    example = records((transcripts / "decode.stdout.jsonl").read_bytes())
    hello, decoded = exchange((transcripts / "decode.stdin.jsonl").read_bytes())
    if tlv_rs:
        example[0]["standards"][0]["configurations"] = {
            "properties": {"length": {"properties": {"width": {"enum": [1, 2, 4, 8]}}}},
        }
        example[-1]["observation"]["reason"] = "truncated"
        assert decoded[-1]["native_code"] == "scroll::Error::TooBig"
    assert hello["standards"] == example[0]["standards"]
    for response, expected in zip(decoded, example[1:], strict=True):
        assert response["observation"] == expected["observation"]
    # Both implementations can execute the example's wide tag and length.
    _, limits = exchange((transcripts / "limits.stdin.jsonl").read_bytes())
    assert [r["observation"] for r in limits] == [decoded[i]["observation"] for i in (0, 2, 1)]

    offer, template, *_ = records((transcripts / "decode.stdin.jsonl").read_bytes())
    requests = [offer]
    observations = []
    for tag_width in range(1, 9):
        for length_width in range(1, 9):
            for tag_order in ("little", "big"):
                for length_order in ("little", "big"):
                    # Include high bits and leading zeros without relying on JSON numbers.
                    tag = bytes(range(0xf8, 0xf8 + tag_width))
                    if tag_width == 3:
                        tag = b"\x00" + tag[1:]
                    raw_tag = tag[::-1] if tag_order == "little" else tag
                    value = b"\x00\xff" * (130 if length_width > 1 else 2)
                    wire = raw_tag + len(value).to_bytes(length_width, length_order) + value
                    config = {
                        "tag": {"width": tag_width, "byte_order": tag_order + "-endian"},
                        "length": {"width": length_width, "byte_order": length_order + "-endian"},
                    }
                    requests.append(dict(template, id=str(len(requests)), configuration=config,
                                         input={"octets": wire.hex()}))
                    if tlv_rs and length_width not in (1, 2, 4, 8):
                        observations.append(None)
                        continue
                    observations.append({"outcome": "accept", "elements": [
                        {"tag": tag.hex(), "value": value.hex()},
                    ]})

    # A complete prefix must disappear on every kind of truncation.
    for wire, reason in [
        ("", None), ("34120000ff", "truncated.header.tag"),
        ("34120000ffff00", "truncated.header.length"), ("34120000ffff0001", "truncated.value"),
    ]:
        requests.append(dict(template, id=str(len(requests)), input={"octets": wire}))
        observations.append({"outcome": "reject", "reason": "truncated" if tlv_rs else reason} if reason else
                            {"outcome": "accept", "elements": []})

    # Support for the decode does not extend to another request, such as an encode.
    snapshot = load_snapshot(corpus)
    refused = [dict(subject, type="request", id=f"undeclared-{index}")
               for index, subject in enumerate(contract.undeclared_requests(snapshot))]
    _, replies = exchange(b"".join(json.dumps(r).encode() + b"\n" for r in [offer, *refused]))
    assert all((r["status"], r.get("cause")) == ("unsupported", "request") for r in replies), replies
    # A numbered format, a check identity or an expectation makes the request invalid.
    invalid = [dict(template, standard=dict(contract.STANDARD, ref=contract.STANDARD["ref"] + ":1")),
               *contract.leaking_records(template)]
    process = subprocess.run([executable], input=b"".join(json.dumps(r).encode() + b"\n" for r in [offer, *invalid]),
                             capture_output=True, timeout=30)
    assert process.returncode == 0, process.stderr
    assert [r["status"] for r in records(process.stdout)[1:]] == ["bad-request"] * len(invalid), process.stdout

    eligible = contract.eligible_checks(corpus, parse_handshake(hello))
    assert len(eligible) == (226 if tlv_rs else contract.SELECTED_CHECKS), len(eligible)

    # A closed-domain member is uninterpretable. The following request still executes.
    requests.append(dict(template, id="unknown", input={"octets": "", "extra": True}))
    requests.append(dict(template, id="after-unknown"))
    data = b"".join(json.dumps(r, sort_keys=True).encode() + b"\n" for r in requests)
    _, replies = exchange(data)
    for response, expected in zip(replies[:-2], observations, strict=True):
        if expected is None:
            assert response["status"] == "unsupported" and response["cause"] == "configuration", response
        else:
            assert response["observation"] == expected, response
    assert replies[-2]["status"] == "bad-request"
    assert replies[-1]["observation"] == decoded[0]["observation"]


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("executable", type=Path)
    parser.add_argument("--tlv-rs", action="store_true", help="check the tlv-rs x64 declaration and observations")
    parser.add_argument("--candidate", choices=("opentlv-adapter", "opentlv-format-cursor"),
                        help="check this entry point of the pinned Fixed candidate")
    parser.add_argument("protocol", type=Path, help="pinned opentlv_probe/protocol directory")
    parser.add_argument("corpus", type=Path, help="pinned Corpus checkout")
    args = parser.parse_args()
    check_adapter(args.executable.resolve(), args.protocol, args.corpus, args.tlv_rs, args.candidate)
    print("Both transcripts, all 256 Fixed configurations, the declared support and session checks passed.")
