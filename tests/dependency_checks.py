# SPDX-FileCopyrightText: 2026 Marek Cingel
# SPDX-License-Identifier: MIT

"""Check that old and mixed Probe and Corpus inputs fail early with a useful message.

The compatibility check must reject them by revision, identity or content,
and the pinned Probe must reject them before it starts an adapter. The
scenarios use temporary copies and never change the given checkouts.
"""

import argparse
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

import opentlv_probe

from release_contract import PINS, ROOT, SELECTION, STANDARD


# The last pins with the edition-based Corpus and protocol 1, of TestLab 0.2.0.
OLD_CORPUS = "ec448c7021138d6cb1159bcf07990ad88a4dead6"
OLD_PROBE = "e216e60f4790777e44b1ae5d013dd9c90da312bf"
PACKAGE = Path(opentlv_probe.__file__).parent
# An adapter that records its start and answers with a protocol 1 handshake.
OLD_ADAPTER = """
import json, pathlib, sys
pathlib.Path(sys.argv[1]).touch()
sys.stdin.readline()
print(json.dumps({"type": "handshake", "version": 1, "adapter": {"name": "old", "version": "0"},
                  "implementation": {"name": "old", "version": "0"}, "standards": [],
                  "limits": {"complete": True, "known": []}}), flush=True)
sys.stdin.read()
"""


def checkout(source, target, commit):
    subprocess.run(["git", "clone", "--quiet", "--shared", "--no-checkout", source.resolve(), target], check=True)
    subprocess.run(["git", "-C", target, "switch", "--quiet", "--detach", commit], check=True)
    return target


def snapshot_copy(corpus, target):
    """Copy the snapshot without Git metadata, so that only its content can identify it."""
    return Path(shutil.copytree(corpus, target, ignore=shutil.ignore_patterns(".git")))


def check_pins(cmake, **inputs):
    process = subprocess.run([cmake, *(f"-D{name}={Path(path).resolve().as_posix()}" for name, path in inputs.items()),
                              "-P", ROOT / "cmake/check-pins.cmake"], capture_output=True, text=True, timeout=300)
    # CMake wraps long messages.
    return process.returncode, " ".join((process.stdout + process.stderr).split())


def run_probe(corpus, directory):
    """Run the old adapter; return the exit code, the messages and whether the adapter started."""
    directory.mkdir()
    adapter, started, report = directory / "adapter.py", directory / "started", directory / "report.json"
    adapter.write_text(OLD_ADAPTER, encoding="utf-8")
    process = subprocess.run([sys.executable, "-m", "opentlv_probe", "run", "--corpus", corpus, *SELECTION,
                              "--report", report, "--", sys.executable, adapter, started],
                             capture_output=True, text=True, timeout=300)
    return process.returncode, process.stderr, started.exists(), report


def pinned_set(work, cmake, probe, corpus):
    code, text = check_pins(cmake, PROBE_DIR=probe, PROBE_PACKAGE_DIR=PACKAGE, CORPUS_DIR=corpus)
    assert code == 0 and "All pin checks passed" in text, text


def old_corpus_pin(work, cmake, probe, corpus):
    code, text = check_pins(cmake, CORPUS_DIR=checkout(corpus, work / "corpus", OLD_CORPUS))
    assert code and f"unexpected Corpus revision: expected '{PINS['corpus']['commit']}', found '{OLD_CORPUS}'" in text, text
    assert "found 'urn:opentlv:corpus:schema:registry:1'" in text, text


def mixed_corpus_pin(work, cmake, probe, corpus):
    mixed = checkout(corpus, work / "corpus", PINS["corpus"]["commit"])
    shutil.copy(mixed / "schemas/case.schema.json", mixed / "schemas/case-1.schema.json")
    code, text = check_pins(cmake, CORPUS_DIR=mixed)
    assert code and "unexpected file in Corpus schemas/: case-1.schema.json" in text, text


def old_probe_pin(work, cmake, probe, corpus):
    old = checkout(probe, work / "probe", OLD_PROBE)
    code, text = check_pins(cmake, PROBE_DIR=old, PROBE_PACKAGE_DIR=old / "src/opentlv_probe")
    assert code and f"unexpected Probe revision: expected '{PINS['probe']['commit']}', found '{OLD_PROBE}'" in text, text
    assert "unexpected file in installed opentlv_probe/protocol/schemas: adapter-request-1.schema.json" in text, text


def mixed_probe_package(work, cmake, probe, corpus):
    package = Path(shutil.copytree(PACKAGE, work / "opentlv_probe"))
    with (package / "layout.py").open("ab") as module:
        module.write(b"\n")
    code, text = check_pins(cmake, PROBE_DIR=probe, PROBE_PACKAGE_DIR=package)
    assert code and "installed Probe package differs from the Probe checkout in 1 file(s): layout.py differs" in text, text


def old_corpus_run(work, cmake, probe, corpus):
    code, text, started, _ = run_probe(checkout(corpus, work / "corpus", OLD_CORPUS), work / "run")
    assert code == 1 and not started and "snapshot.numbered-identity" in text, text


def mixed_corpus_run(work, cmake, probe, corpus):
    mixed = snapshot_copy(corpus, work / "corpus")
    # The case is outside the selected request, and must still stop the run.
    path = mixed / "examples/cases" / sorted(p.name for p in (mixed / "examples/cases").iterdir())[0]
    case = json.loads(path.read_bytes())
    case["normative"]["standard"]["ref"] = STANDARD["ref"] + ":1"
    path.write_text(json.dumps(case), encoding="utf-8")
    code, text, started, _ = run_probe(mixed, work / "run")
    assert code == 1 and not started, text
    assert "snapshot.numbered-identity" in text and path.name in text, text


def old_adapter_run(work, cmake, probe, corpus):
    code, text, started, report = run_probe(corpus, work / "run")
    session, = json.loads(report.read_bytes())["implementations"]
    assert code == 1 and started and session["session"]["status"] == "handshake-failed", text
    assert "version 1" in session["session"]["detail"] and session["counts"]["judged"] == 0, session["session"]


SCENARIOS = (pinned_set, old_corpus_pin, mixed_corpus_pin, old_probe_pin, mixed_probe_package,
             old_corpus_run, mixed_corpus_run, old_adapter_run)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("probe", type=Path, help="pinned Probe checkout with its history")
    parser.add_argument("corpus", type=Path, help="pinned Corpus checkout with its history")
    parser.add_argument("--cmake", default="cmake", help="the CMake executable")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as directory, ThreadPoolExecutor(4) as pool:
        futures = []
        for scenario in SCENARIOS:
            work = Path(directory) / scenario.__name__
            work.mkdir()
            futures.append(pool.submit(scenario, work, args.cmake, args.probe, args.corpus))
        for scenario, future in zip(SCENARIOS, futures, strict=True):
            future.result()
            print(f"{scenario.__name__}: ok")


if __name__ == "__main__":
    main()
