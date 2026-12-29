# SPDX-FileCopyrightText: 2026 Marek Cingel
# SPDX-License-Identifier: MIT

"""Replay the key iteration of uttlv, which no Corpus check observes, with the pinned wheel."""

import argparse
import hashlib
import importlib.metadata
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EVIDENCE = ROOT / "docs/evidence/uttlv/observations.json"
CASE = "fixed.flat.000004"


def observe(tlv_class, configuration, octets):
    tag = configuration["tag"]
    length = configuration["length"]
    if tag["byte_order"] != length["byte_order"]:
        raise ValueError("the direct sample requires a shared field order")
    tlv = tlv_class(
        tag_size=tag["width"],
        len_size=length["width"],
        endian={"big-endian": "big", "little-endian": "little"}[tag["byte_order"]],
    )
    return {
        "returned": tlv.parse_array(octets),
        "items": [{"key": key, "value": tlv[key].hex()} for key in tlv],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--wheel-dir", required=True, type=Path)
    parser.add_argument("--corpus", required=True, type=Path, help="Corpus Git checkout")
    args = parser.parse_args()

    pins = json.loads((ROOT / "pins.json").read_bytes())
    pin = pins["uttlv"]
    wheel = (args.wheel_dir / pin["wheel"]["filename"]).resolve()
    digest = hashlib.sha256(wheel.read_bytes()).hexdigest()
    if digest != pin["wheel"]["sha256"]:
        sys.exit("uttlv wheel SHA-256 differs from pins.json")
    sys.path.insert(0, str(wheel))
    import uttlv

    version = importlib.metadata.version("uttlv")
    if version != pin["version"]:
        sys.exit("uttlv distribution version differs from pins.json")

    revision = pins["corpus"]["commit"]
    ref = f"{revision}:fixed/cases/{CASE}.json"
    subject = json.loads(subprocess.check_output(["git", "-C", args.corpus, "show", ref]))["normative"]
    observation = observe(uttlv.TLV, subject["configuration"], bytes.fromhex(subject["input"]["octets"]))

    record = {
        "distribution": f"uttlv {version}",
        "wheel_sha256": digest,
        "corpus_commit": revision,
        "cases": {CASE: observation},
    }
    output = json.dumps(record, indent=2) + "\n"
    sys.stdout.write(output)
    # The retained record keeps the Corpus commit it was made with. The sampled
    # input is the same at the current pin, so only the observation must match.
    retained = json.loads(EVIDENCE.read_bytes())
    if {**record, "corpus_commit": retained["corpus_commit"]} != retained:
        sys.exit("direct API observation differs from retained evidence")


if __name__ == "__main__":
    main()
