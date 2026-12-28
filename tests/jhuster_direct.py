# SPDX-FileCopyrightText: 2026 Marek Cingel
# SPDX-License-Identifier: MIT

"""Build a pinned Jhuster/TLV port and replay its two direct API observations."""

import argparse
import hashlib
import io
import json
import platform
import struct
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CASE = "fixed.flat.000130"


def observe_c(build, source, prefix, inputs):
    for name in ("key_list.c", "key_list.h", "tlv_box.c", "tlv_box.h"):
        (build / name).write_bytes(source.read(f"{prefix}/c/{name}"))
    with (build / "subjects.h").open("w", encoding="ascii") as header:
        for name, octets in inputs.items():
            values = ", ".join(f"0x{byte:02x}" for byte in octets)
            print(f"static unsigned char {name}[] = {{{values}}};", file=header)
    command = [
        "gcc", "-std=gnu11", "-Wno-error=implicit-function-declaration", "-I.",
        "key_list.c", "tlv_box.c", ROOT / "tests/jhuster_direct.c", "-o", "observe",
    ]
    subprocess.run(command, cwd=build, check=True)
    return subprocess.run([build / "observe"], stdout=subprocess.PIPE)


def observe_java(build, source, prefix, inputs):
    (build / "TlvBox.java").write_bytes(source.read(f"{prefix}/Java/TlvBox.java"))
    subprocess.run(
        ["javac", "-d", ".", "TlvBox.java", ROOT / "tests/JhusterObserver.java"],
        cwd=build, check=True,
    )
    return subprocess.run(
        ["java", "-cp", ".", "JhusterObserver",
         inputs["corpus_input"].hex(), inputs["repeated_input"].hex()],
        cwd=build, stdout=subprocess.PIPE,
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", choices=("c", "java"), default="c")
    parser.add_argument("--archive", required=True, type=Path)
    parser.add_argument("--corpus", required=True, type=Path, help="Corpus Git checkout")
    args = parser.parse_args()
    if args.port == "c" and (platform.system(), platform.machine(), sys.byteorder) != (
        "Linux", "x86_64", "little",
    ):
        parser.error("the C experiment requires little-endian x86-64 Linux")

    pins = json.loads((ROOT / "pins.json").read_bytes())
    pin = pins["jhuster_tlv"]
    archive = args.archive.read_bytes()
    if hashlib.sha256(archive).hexdigest() != pin["archive"]["sha256"]:
        sys.exit("Jhuster/TLV archive SHA-256 differs from pins.json")

    case_ref = f"{pins['corpus']['commit']}:fixed/cases/{CASE}.json"
    case = json.loads(subprocess.check_output(["git", "-C", args.corpus, "show", case_ref]))
    subject = case["normative"]
    inputs = {
        "corpus_input": bytes.fromhex(subject["input"]["octets"]),
        "repeated_input": b"".join(
            struct.pack("<II4s", tag, 4, value)
            for tag, value in [(2, b"aaaa"), (1, b"bbbb"), (2, b"cccc")]
        ),
    }
    with tempfile.TemporaryDirectory() as directory:
        build = Path(directory)
        with zipfile.ZipFile(io.BytesIO(archive)) as source:
            observe = observe_java if args.port == "java" else observe_c
            run = observe(build, source, f"TLV-{pin['commit']}", inputs)

    sys.stdout.buffer.write(run.stdout)
    sys.stdout.buffer.flush()
    run.check_returncode()
    assertion, = subject["assertions"]
    expected = assertion["expect"]["result"]["elements"]
    corpus_lines = [CASE]
    label = "lookup " if args.port == "java" else ""
    corpus_lines.extend(f"{label}{element['tag']} {element['value']}" for element in expected)
    observed_case, _, _ = run.stdout.decode("ascii").partition("repeated-tag\n")
    if observed_case.splitlines() != corpus_lines:
        sys.exit("first observation differs from the pinned Corpus expectation")
    evidence = ROOT / f"docs/evidence/jhuster-{args.port}/observations.txt"
    if run.stdout != evidence.read_bytes():
        sys.exit("direct observations differ from retained stdout")


if __name__ == "__main__":
    main()
