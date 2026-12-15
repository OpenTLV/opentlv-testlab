# SPDX-FileCopyrightText: 2026 Marek Cingel
# SPDX-License-Identifier: MIT

"""Inspect the evidence from the documented Fixed TLV run in a clean checkout."""

import hashlib
import json
import subprocess
from pathlib import Path

from jsonschema import Draft202012Validator


BUILD = Path("build")
CORPUS = BUILD / "deps/opentlv-corpus"
PROBE = BUILD / "deps/opentlv-probe/src/opentlv_probe"
REPORT = BUILD / "fixed-report.json"
ADAPTER = "build/adapter/opentlv-adapter"


def require(condition, message):
    if not condition:
        raise SystemExit(message)


def validator(path):
    return Draft202012Validator(json.loads(path.read_bytes()))


def inspect_session(session, pins, selected):
    checks = session["checks"]
    counts = session["counts"]
    reported = ["\t".join((c["check_id"], c["digest"], c["state"])) for c in checks]
    require(reported == selected, "Report differs from the pinned Probe selection")
    require(counts["selected"] == len(selected), "Incorrect selected count")
    schemas = PROBE / "protocol/schemas"
    handshake = session["handshake"]
    if handshake is not None:
        validator(schemas / "adapter-handshake-1.schema.json").validate(handshake)
        revision = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
        adapter = session["adapter"]
        require(adapter == handshake["adapter"] and adapter["name"] == "opentlv-adapter"
                and adapter.get("revision") == revision, "Unexpected adapter identity")
        library = {"name": "OpenTLV", "version": pins["opentlv"]["version"],
                   "revision": pins["opentlv"]["commit"]}
        require(session["implementation"] == handshake["implementation"] == library,
                "Unexpected implementation identity")
        require(session["session"]["protocol"]["selected"] == pins["probe"]["protocol_version"],
                "Unexpected negotiated protocol")
        require(any(s["ref"] == pins["corpus"]["standard"] for s in handshake["standards"]),
                "Missing Fixed edition 1 support declaration")
        print("Declared support:", handshake["standards"], handshake["limits"])

    responses = validator(schemas / "adapter-response-1.schema.json")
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

    for verdict in ("pass", "fail", "unsupported"):
        total = sum(check["verdict"] == verdict for check in checks)
        require(counts[verdict] == total, f"Incorrect {verdict} count")
    require(counts["judged"] == counts["pass"] + counts["fail"], "Incorrect judged count")
    print("Probe counts:", counts)


def main():
    pins = json.loads(Path("pins.json").read_bytes())
    report = json.loads(REPORT.read_bytes())
    schema = validator(PROBE / "report/schemas/report-1.schema.json")
    require(report.get("schema") == schema.schema["$id"] == "urn:opentlv:probe:schema:report:1",
            "Unexpected Probe report schema identity")
    schema.validate(report)
    exit_code = int((BUILD / "probe-exit.txt").read_text())
    require(report["ci"]["exit_code"] == exit_code, "Report and Probe process exit codes differ")
    require(report["probe"]["version"] == pins["probe"]["package_version"], "Unexpected Probe version")
    command = ["opentlv-probe", "run", "--corpus", CORPUS.as_posix(), "--report", REPORT.as_posix(), "--", ADAPTER]
    require(report["reproduction"]["command"] == command, "Unexpected reproduction command")
    corpus = report["corpus"]
    require(corpus["collection"] == "conformance" and corpus["conformance_evidence"], "Expected conformance evidence")
    files = [{"path": name, "sha256": hashlib.sha256((CORPUS / name).read_bytes()).hexdigest()}
             for name in ("registry.json", "lifecycle.json")]
    require(sorted(corpus["files"], key=lambda f: f["path"]) == sorted(files, key=lambda f: f["path"]),
            "Unexpected Corpus registry or lifecycle digest")
    selection = report["selection"]
    selected = (BUILD / "fixed-selection.tsv").read_text(encoding="utf-8").splitlines()
    require(not selection["cases"] and not selection["include_deprecated"]
            and selection["checks"] == len(selected), "Unexpected selection")
    sessions = report["implementations"]
    print("Probe CI result:", report["ci"])
    if exit_code == 0:
        require(len(sessions) == 1 and sessions[0]["handshake"] is not None
                and sessions[0]["counts"]["judged"] > 0, "Successful execution lacks judged evidence")
    for session in sessions:
        inspect_session(session, pins, selected)


if __name__ == "__main__":
    main()
