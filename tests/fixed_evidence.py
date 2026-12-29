# SPDX-FileCopyrightText: 2026 Marek Cingel
# SPDX-License-Identifier: MIT

"""Inspect the evidence from the documented Fixed TLV run in a clean checkout.

The run applies TestLab's known-defect declarations, and Probe writes
report version 5. The check copies no verdict and evaluates nothing: it confirms
that the report records the committed declarations unchanged, that its
references are valid, that known findings keep their fail verdict, and
that each declaration is in scope for the release baseline.
"""

import argparse
import hashlib
import json
import subprocess
from pathlib import Path

from jsonschema import Draft202012Validator
from opentlv_probe import report_error

from release_contract import DECODE, DESCRIPTOR, SELECTION, STANDARD


BUILD = Path("build")
CORPUS = BUILD / "deps/opentlv-corpus"
PROBE = BUILD / "deps/opentlv-probe/src/opentlv_probe"
REPORT = BUILD / "fixed-report.json"
ADAPTER = "build/adapter/opentlv-adapter"
DECLARATIONS = Path("known-defects.json")


def require(condition, message):
    if not condition:
        raise SystemExit(message)


def validator(path):
    return Draft202012Validator(json.loads(path.read_bytes()))


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def inspect_snapshot(corpus, pins):
    """Check that the report records the complete pinned Corpus snapshot, byte for byte."""
    inputs = [CORPUS / name for name in ("registry.json", "lifecycle.json", "examples/lifecycle.json")]
    for pattern in ("schemas/*.json", "fixed/cases/*.json", "examples/cases/*.json"):
        inputs += CORPUS.glob(pattern)
    files = {path.relative_to(CORPUS).as_posix(): hashlib.sha256(path.read_bytes()).hexdigest() for path in inputs}
    require(len(corpus["files"]) == len(files) and {f["path"]: f["sha256"] for f in corpus["files"]} == files,
            "Unexpected Corpus file or digest")
    digest = hashlib.sha256(canonical(files).encode("utf-8")).hexdigest()
    require(digest == pins["corpus"]["snapshot_sha256"], "The Corpus differs from the pinned snapshot digest")
    require(corpus["snapshot"]["sha256"] == digest and corpus["snapshot"]["commit"] == pins["corpus"]["commit"],
            "Unexpected Corpus snapshot identity")


def inspect_known_defects(report, pins):
    """Check that the report records the committed declaration document unchanged."""
    recorded = report["known_defects"]
    committed = DECLARATIONS.read_bytes()
    identity = f"urn:opentlv:probe:schema:known-defects:{pins['probe']['known_defects_schema_version']}"
    require(recorded["path"] == DECLARATIONS.as_posix() and recorded["schema"] == identity,
            "Unexpected known-defect document")
    require(recorded["sha256"] == hashlib.sha256(committed).hexdigest(),
            "The report records another known-defect document than the committed one")
    require(canonical(recorded["declarations"]) == canonical(json.loads(committed)["declarations"]),
            "The recorded declarations differ from the committed ones")
    return recorded["declarations"]


def inspect_dispositions(session, declarations, *, release_baseline):
    """Check that declarations change only the disposition, never a verdict, and are all in scope."""
    checks = session["checks"]
    counts = session["counts"]
    for check in checks:
        if check["verdict"] == "fail":
            require(check["disposition"] in ("known", "unresolved"), f"Missing disposition for {check['check_id']}")
        else:
            require(check["disposition"] is None, f"Disposition without a finding for {check['check_id']}")
    for disposition in ("known", "unresolved"):
        total = sum(check["disposition"] == disposition for check in checks)
        require(counts[disposition] == total, f"Incorrect {disposition} count")
    require(counts["known"] + counts["unresolved"] == counts["fail"], "Known and unresolved findings differ from fail")
    outcomes = session["declarations"]
    if release_baseline and session["handshake"] is not None:
        # The declarations target the release baseline. A candidate may have another revision.
        for item in outcomes:
            require(item["outcome"] != "out-of-scope",
                    f"Declaration {item['index']} ({declarations[item['index']]['finding']}) is out of scope")
    print("Declaration outcomes:", [(item["index"], item["outcome"], item["cause"]) for item in outcomes])
    print("Known findings:", [check["check_id"] for check in checks if check["disposition"] == "known"])


def inspect_session(session, pins, selected, declarations, library_pin, adapter_name, revision):
    checks = session["checks"]
    counts = session["counts"]
    reported = ["\t".join((c["check_id"], c["digest"], c["state"])) for c in checks]
    require(reported == selected, "Report differs from the pinned Probe selection")
    require(counts["selected"] == len(selected), "Incorrect selected count")
    schemas = PROBE / "protocol/schemas"
    protocol = pins["probe"]["protocol_version"]
    handshake = session["handshake"]
    if handshake is not None:
        validator(schemas / f"adapter-handshake-{protocol}.schema.json").validate(handshake)
        adapter = session["adapter"]
        require(adapter == handshake["adapter"] and adapter["name"] == adapter_name
                and adapter.get("revision") == revision, "Unexpected adapter identity")
        library = {"name": "OpenTLV", "version": library_pin["version"],
                   "revision": library_pin["commit"]}
        require(session["implementation"] == handshake["implementation"] == library,
                "Unexpected implementation identity")
        require(session["session"]["protocol"]["selected"] == protocol,
                "Unexpected negotiated protocol")
        require(handshake["standards"] == [{**STANDARD, "request": DECODE, "configurations": True, "capabilities": []}],
                "Unexpected support declaration")
        print("Declared support:", handshake["standards"], handshake["limits"])

    responses = validator(schemas / f"adapter-response-{protocol}.schema.json")
    for check in checks:
        response = check["response"]
        if response is not None:
            responses.validate(response)
            require(response["id"] == check["request_id"], f"Wrong response ID for {check['check_id']}")
        if check["verdict"] in ("pass", "fail"):
            require(check["support"] is not None and check["support"]["applicability"] == "applicable"
                    and check["execution"]["status"] == "completed"
                    and response is not None and "observation" in response and response["status"] == "completed",
                    f"Missing judged observation for {check['check_id']}")
        if check["execution"]["status"] == "unsupported" or check["verdict"] == "unsupported":
            require(check["verdict"] == check["execution"]["status"] == "unsupported",
                    f"Inconsistent unsupported result for {check['check_id']}")
            print(check["check_id"], check["support"], response, "undeclared_limit:", check["undeclared_limit"])

    for verdict in ("pass", "fail", "unsupported", "error"):
        total = sum(check["verdict"] == verdict for check in checks)
        require(counts[verdict] == total, f"Incorrect {verdict} count")
    require(counts["judged"] == counts["pass"] + counts["fail"], "Incorrect judged count")
    inspect_dispositions(session, declarations, release_baseline=library_pin == pins["opentlv"])
    print("Probe counts:", counts)


def main():
    pins = json.loads(Path("pins.json").read_bytes())
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", choices=("reader", "cursor"), help="validate a Fixed candidate run")
    candidate = parser.parse_args().candidate
    report_path, adapter, exit_path = REPORT, ADAPTER, BUILD / "probe-exit.txt"
    library_pin = pins["opentlv"]
    revision = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
    if candidate:
        directory = BUILD / "fixed-candidate"
        report_path = directory / f"{candidate}-report.json"
        exit_path = directory / f"{candidate}-exit.txt"
        adapter = (directory / ("opentlv-format-cursor" if candidate == "cursor" else "opentlv-adapter")).as_posix()
        library_pin = pins["fixed_candidate"]
        # The native build omits the optional adapter revision in a modified checkout.
        if subprocess.check_output(["git", "status", "--porcelain", "--untracked-files=all"]):
            revision = None
    report = json.loads(report_path.read_bytes())
    version = pins["probe"]["report_schema_version"]
    schema = validator(PROBE / f"report/schemas/report-{version}.schema.json")
    require(report.get("schema") == schema.schema["$id"] == f"urn:opentlv:probe:schema:report:{version}",
            "Unexpected Probe report schema identity")
    schema.validate(report)
    # The schema cannot check the declaration references; Probe's own
    # report check does, without evaluating the evidence again.
    error = report_error(report)
    require(error is None, f"Invalid Probe report: {error}")
    declarations = inspect_known_defects(report, pins)
    exit_code = int(exit_path.read_text())
    require(report["ci"]["exit_code"] == exit_code, "Report and Probe process exit codes differ")
    require(report["probe"]["version"] == pins["probe"]["package_version"], "Unexpected Probe version")
    command = ["opentlv-probe", "run", "--corpus", CORPUS.as_posix(), *SELECTION, "--known-defects", DECLARATIONS.as_posix(),
               "--report", report_path.as_posix(), "--", adapter]
    require(report["reproduction"]["command"] == command, "Unexpected reproduction command")
    corpus = report["corpus"]
    require(corpus["collection"] == "conformance" and corpus["conformance_evidence"], "Expected conformance evidence")
    inspect_snapshot(corpus, pins)
    selection = report["selection"]
    selected = (BUILD / "fixed-selection.tsv").read_text(encoding="utf-8").splitlines()
    require(not selection["cases"] and selection["requests"] == [list(DESCRIPTOR)] and not selection["include_deprecated"]
            and selection["checks"] == len(selected), "Unexpected selection")
    sessions = report["implementations"]
    print("Probe CI result:", report["ci"])
    if exit_code == 0:
        require(len(sessions) == 1 and sessions[0]["handshake"] is not None
                and sessions[0]["counts"]["judged"] > 0, "Successful execution lacks judged evidence")
    for session in sessions:
        inspect_session(session, pins, selected, declarations, library_pin, Path(adapter).name, revision)


if __name__ == "__main__":
    main()
