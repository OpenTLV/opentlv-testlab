# SPDX-FileCopyrightText: 2026 Marek Cingel
# SPDX-License-Identifier: MIT

"""Verify the Probe report of one Fixed TLV run against its reviewed scope.

RUNS names every adapter run with its adapter entry point, pinned library,
scope and required configurations. The check takes these expectations from
the pins, the pinned Corpus and the recorded baseline, never from the
handshake or the totals of the report. A report of another run therefore
fails even if all its check records are equal.

Probe supplies every verdict. The check copies and evaluates none: it
confirms what the report covers and which run it belongs to.
"""

import argparse
import csv
from dataclasses import dataclass
import functools
import hashlib
import itertools
import json
from pathlib import Path, PurePosixPath
import subprocess
import sys
from typing import Callable

from jsonschema import Draft202012Validator
from opentlv_probe import report_error

import evidence_baseline
from release_contract import DECODE, DESCRIPTOR, PINS, PROTOCOL, RUST_LENGTH_WIDTHS, STANDARD, validator


CORPUS = Path("build/deps/opentlv-corpus")
DECLARATIONS = Path("known-defects.json")
PLATFORMS = {"linux": "linux", "win32": "windows"}
SMOKE = ("fixed.flat.000004", "fixed.flat.000008", "fixed.flat.000012", "fixed.flat.000016")
ORDERS = ("big-endian", "little-endian")


def every_configuration(tag, length):
    return True


def rust_lengths(tag, length):
    return length["width"] in RUST_LENGTH_WIDTHS


def shared_order(tag, length):
    return tag["width"] == 1 or length["width"] == 1 or tag["byte_order"] == length["byte_order"]


def builtin_types(tag, length):
    return tag["width"] in (1, 2, 4) and all(f["width"] == 1 or f["byte_order"] == ORDERS[0] for f in (tag, length))


@dataclass(frozen=True)
class Run:
    """The reviewed identity and scope of one adapter run."""

    pin: str
    library: str
    adapter: str
    version: str
    supports: Callable  # The reviewed configurations, independent of the handshake.
    eligible: int  # Checks of the pinned Corpus with a supported configuration.
    program: str  # The last argument of the adapter command, without a Windows suffix.
    column: str  # The baseline column. {} stands for the platform.
    report: str | None = None  # The exact report path, if the run has only one.
    exit_status: str | None = None
    cases: tuple = ()  # The smoke scope. Empty means the full selection.
    records_revision: bool = False  # Whether the handshake names the TestLab commit.
    toolchain: dict | None = None  # What the provenance file states for each platform.

    @property
    def revision(self):
        return PINS[self.pin].get("commit") or PINS[self.pin]["revision"]


RUST_HOSTS = {"linux": "host: x86_64-unknown-linux-gnu", "win32": "host: x86_64-pc-windows-msvc"}
OPENTLV = {"library": "OpenTLV", "version": "0.1.0-dev", "supports": every_configuration, "eligible": 410,
           "records_revision": True}
RUNS = {
    "opentlv-reader": Run(
        pin="opentlv", adapter="opentlv-adapter", program="build/adapter/opentlv-adapter",
        column="opentlv_0_2_0_reader", report="build/fixed-report.json", exit_status="build/probe-exit.txt", **OPENTLV),
    "candidate-reader": Run(
        pin="fixed_candidate", adapter="opentlv-adapter", program="build/fixed-candidate/opentlv-adapter",
        column="candidate_reader", report="build/fixed-candidate/reader-report.json",
        exit_status="build/fixed-candidate/reader-exit.txt", **OPENTLV),
    "candidate-cursor": Run(
        pin="fixed_candidate", adapter="opentlv-format-cursor", program="build/fixed-candidate/opentlv-format-cursor",
        column="candidate_cursor", report="build/fixed-candidate/cursor-report.json",
        exit_status="build/fixed-candidate/cursor-exit.txt", **OPENTLV),
    "tlv-rs": Run(
        pin="tlv_rs", library="tlv-rs", adapter="tlv-rs-adapter", version="0.1.0", supports=rust_lengths, eligible=226,
        program="release/tlv-rs-adapter", column="tlv_rs_{}", toolchain=RUST_HOSTS),
    "go-tlv-smoke": Run(
        pin="go_tlv", library="go-tlv", adapter="go-tlv-adapter", version="0.1.0", supports=shared_order, eligible=295,
        program="build/go-tlv-observer", column="go_tlv_smoke", cases=SMOKE,
        toolchain={"linux": " linux/amd64", "win32": " windows/amd64"}),
    "tlv-codec-smoke": Run(
        pin="tlv_codec", library="tlv-codec", adapter="tlv-codec-adapter", version="0.1.0", supports=builtin_types,
        eligible=101, program="release/tlv-codec-adapter", column="tlv_codec_smoke", cases=SMOKE, toolchain=RUST_HOSTS),
}


def require(condition, message):
    if not condition:
        raise SystemExit(message)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def load_selection(corpus):
    """Return {check ID: (digest, configuration, expectation)} of the pinned request, read without Probe."""
    selected = {}
    for check_id, (digest, request, definition) in sorted(evidence_baseline.load(corpus).items()):
        if request != tuple(DECODE.values()):
            continue
        normative = json.loads(definition)["normative"]
        if normative["standard"] != STANDARD:
            continue
        assertion, = (a for a in normative["assertions"] if a["key"] == check_id.split("/")[1])
        selected[check_id] = (digest, normative["configuration"], assertion["expect"])
    return selected


def baseline_verdicts(column):
    """Return {check ID: (current digest, verdict)} of the reviewed baseline checks."""
    with evidence_baseline.BASELINE.open(encoding="utf-8", newline="") as table:
        return {row["check_id"]: (row["migrated_digest"], row[column]) for row in csv.DictReader(table, delimiter="\t")}


def inspect_contract(report):
    """Check the report version and form. The schema cannot check its references, but Probe's report check does."""
    identity = f"urn:opentlv:probe:schema:report:{PINS['probe']['report_schema_version']}"
    require(report.get("schema") == identity, f"Unexpected Probe report schema {report.get('schema')}, not {identity}")
    error = report_error(report)
    require(error is None, f"Invalid Probe report: {error}")
    require(report["probe"]["version"] == PINS["probe"]["package_version"], "Unexpected Probe version")


@functools.cache
def snapshot_files(corpus):
    """Return {path: SHA-256} of every file that belongs to the Corpus snapshot."""
    inputs = [corpus / name for name in ("registry.json", "lifecycle.json", "examples/lifecycle.json")]
    for pattern in ("schemas/*.json", "fixed/cases/*.json", "examples/cases/*.json"):
        inputs += corpus.glob(pattern)
    return {path.relative_to(corpus).as_posix(): sha256(path.read_bytes()) for path in inputs}


def inspect_snapshot(recorded, corpus):
    """Check that the report records the complete pinned Corpus snapshot, byte for byte."""
    files = snapshot_files(corpus)
    require(recorded["collection"] == "conformance" and recorded["conformance_evidence"], "Expected conformance evidence")
    require(len(recorded["files"]) == len(files) and {f["path"]: f["sha256"] for f in recorded["files"]} == files,
            "Unexpected Corpus file or digest")
    digest = sha256(canonical(files).encode("utf-8"))
    require(digest == PINS["corpus"]["snapshot_sha256"], "The Corpus differs from the pinned snapshot digest")
    require(recorded["snapshot"]["sha256"] == digest and recorded["snapshot"]["commit"] == PINS["corpus"]["commit"],
            "Unexpected Corpus snapshot identity")


def inspect_known_defects(report, committed):
    """Check that the report records the committed declaration document unchanged."""
    recorded = report["known_defects"]
    identity = f"urn:opentlv:probe:schema:known-defects:{PINS['probe']['known_defects_schema_version']}"
    require(recorded is not None and PurePosixPath(recorded["path"].replace("\\", "/")).name == DECLARATIONS.name
            and recorded["schema"] == identity, "Unexpected known-defect document")
    require(recorded["sha256"] == sha256(committed),
            "The report records another known-defect document than the committed one")
    require(canonical(recorded["declarations"]) == canonical(json.loads(committed)["declarations"]),
            "The recorded declarations differ from the committed ones")
    return recorded["declarations"]


def inspect_command(report, run, platform):
    """Check the platform, the Probe options and the adapter command."""
    recorded = report["reproduction"]["platform"]
    require(recorded == platform, f"The report is from platform {recorded}, not {platform}")
    command = [argument.replace("\\", "/") for argument in report["reproduction"]["command"] or []]
    require(command[:2] == ["opentlv-probe", "run"] and "--" in command, "Unexpected reproduction command")
    split = command.index("--")
    parser = argparse.ArgumentParser(add_help=False, allow_abbrev=False, exit_on_error=False)
    for option in ("--corpus", "--known-defects", "--report"):
        parser.add_argument(option, action="append", default=[])
    parser.add_argument("--request", nargs=5, action="append", default=[])
    parser.add_argument("--case", action="append", default=[])
    try:
        options, rest = parser.parse_known_args(command[2:split])
    except argparse.ArgumentError as error:
        raise SystemExit(f"Unexpected reproduction command: {error}") from error
    require(not rest, f"Unexpected Probe options {rest}")
    require(options.request == [list(DESCRIPTOR)] and options.case == list(run.cases),
            "The reproduction command selects another scope")
    paths = {"corpus": CORPUS.as_posix(), "known_defects": DECLARATIONS.as_posix(), "report": run.report}
    for name, path in paths.items():
        given = getattr(options, name)
        require(len(given) == 1 and (path is None or f"/{given[0]}".endswith(f"/{path}")),
                f"Unexpected --{name.replace('_', '-')} in the reproduction command: {given}")
    adapter = command[split + 1:]
    program = adapter[-1].removesuffix(".exe") if platform == "win32" and adapter else (adapter or [""])[-1]
    require(f"/{program}".endswith(f"/{run.program}"), f"Unexpected adapter command {adapter}")
    return adapter


def inspect_identity(session, run, adapter, commit):
    """Check the adapter entry point, the library and the declared support."""
    command = session["command"]
    require([argument.replace("\\", "/") for argument in (command["program"], *command["arguments"])] == adapter,
            "The session ran another adapter command than the reproduction command")
    handshake = session["handshake"]
    if handshake is None:
        return
    validator("handshake").validate(handshake)
    expected = {"name": run.adapter, "version": run.version}
    if run.records_revision and commit is not None:
        expected["revision"] = commit
    require(session["adapter"] == handshake["adapter"] == expected,
            f"Unexpected adapter identity {session['adapter']}, expected {expected}")
    library = {"name": run.library, "version": PINS[run.pin]["version"], "revision": run.revision}
    require(session["implementation"] == handshake["implementation"] == library,
            f"Unexpected implementation identity {session['implementation']}, expected {library}")
    require(session["session"]["protocol"]["selected"] == PROTOCOL, "Unexpected negotiated protocol")
    declared = [{key: value for key, value in entry.items() if key != "configurations"}
                for entry in handshake["standards"]]
    require(declared == [{**STANDARD, "request": DECODE, "capabilities": []}],
            f"Unexpected support declaration {declared}")
    configurations = handshake["standards"][0]["configurations"]
    if configurations is not True:
        Draft202012Validator.check_schema(configurations)
    predicate = Draft202012Validator(configurations)
    for tag, length, tag_order, length_order in itertools.product(range(1, 9), range(1, 9), ORDERS, ORDERS):
        configuration = {"tag": {"width": tag, "byte_order": tag_order},
                         "length": {"width": length, "byte_order": length_order}}
        require(predicate.is_valid(configuration) == run.supports(**configuration),
                f"The declared support for {canonical(configuration)} differs from the reviewed one")


def inspect_dispositions(session, declarations):
    """Check that only a current, reviewed declaration of exactly this finding makes a failure known."""
    for check in session["checks"]:
        check_id = check["check_id"]
        if check["verdict"] != "fail":
            require(check["disposition"] is None, f"Disposition without a finding for {check_id}")
            continue
        require(check["disposition"] in ("known", "unresolved"), f"Missing disposition for {check_id}")
        if check["disposition"] == "known":
            declaration = declarations[check["declaration"]]
            scope = {"implementation": session["implementation"], "check_id": check_id, "digest": check["digest"],
                     "descriptor": list(DESCRIPTOR), "snapshot_sha256": PINS["corpus"]["snapshot_sha256"],
                     "observation": check["response"]["observation"]}
            differs = [name for name, value in scope.items() if canonical(declaration[name]) != canonical(value)]
            require(not differs and declaration["review"]["status"] == "reviewed",
                    f"A stale or unreviewed declaration exempts {check_id}: {differs}")
    for item in session["declarations"]:
        declaration = declarations[item["index"]]
        # The declarations target the release baseline. Another library is out of their scope.
        own = declaration["implementation"] == session["implementation"]
        require(item["outcome"] == ("matched" if own else "out-of-scope"),
                f"Declaration {item['index']} ({declaration['finding']}) is {item['outcome']}: {item['cause']}")


def inspect_checks(session, run, selection, baseline):
    """Check every selected check, its support and its result against the reviewed scope."""
    checks = {check["check_id"]: check for check in session["checks"]}
    require(len(checks) == len(session["checks"]), "The report repeats a check")
    missing, extra = sorted(selection.keys() - checks.keys()), sorted(checks.keys() - selection.keys())
    require(not missing and not extra, f"Missing required checks {missing}, unexpected checks {extra}")
    responses = validator("response")
    lost, unsupported, changed = [], [], []
    for check_id, (digest, configuration, expectation) in selection.items():
        check = checks[check_id]
        require(check["digest"] == digest and check["state"] == "active", f"Other definition or state of {check_id}")
        require(check["standard"] == STANDARD and check["request"] == DECODE
                and canonical(check["expect"]) == canonical(expectation), f"Other request or expectation of {check_id}")
        response, status, verdict = check["response"], check["execution"]["status"], check["verdict"]
        applicable = check["support"] is not None and check["support"]["applicability"] == "applicable"
        if response is not None:
            responses.validate(response)
            require(response["id"] == check["request_id"], f"Wrong response ID for {check_id}")
        if verdict in ("pass", "fail"):
            require(applicable and status == "completed" and response is not None
                    and response["status"] == "completed" and "observation" in response,
                    f"Missing judged observation for {check_id}")
        require((verdict == "unsupported") == (status == "unsupported"), f"Inconsistent unsupported result for {check_id}")
        if not run.supports(**configuration):
            if verdict != "unsupported" or applicable or response is not None:
                unsupported.append(check_id)
        elif verdict not in ("pass", "fail"):
            lost.append(f"{check_id} ({verdict})")
        elif verdict == "fail" and check["disposition"] != "known":
            changed.append(check_id)
        if check_id in baseline:
            recorded_digest, recorded = baseline[check_id]
            require(digest == recorded_digest, f"The baseline has another digest of {check_id}")
            require((recorded == "pass") == run.supports(**configuration) or recorded in ("eligible", "excluded"),
                    f"The baseline has another support of {check_id}")
    require(not unsupported, f"Results for unsupported configurations: {unsupported}")
    require(not lost, f"Required checks without a judged result: {lost}")
    require(not changed, f"Unresolved failures: {changed}")
    counts = session["counts"]
    print("Probe counts:", counts)
    print(f"Baseline checks retained: {len(baseline)}, added since: {len(selection) - len(baseline)}")


def inspect_provenance(text, run, platform, commit):
    """Check that the build record next to a report names the same TestLab commit and platform."""
    lines = text.splitlines()
    require(commit in lines, f"The provenance does not name the TestLab commit {commit}")
    if run.toolchain:
        marker = run.toolchain[platform]
        require(any(f" {line}".endswith(f" {marker.strip()}") for line in lines),
                f"The provenance does not name the toolchain platform '{marker.strip()}'")
    else:
        for name in ("probe", "corpus"):
            require(f"{name} {PINS[name]['commit']}" in lines, f"The provenance lacks the pinned {name} checkout")


def verify(report, name, *, platform, commit, selection, corpus=CORPUS, exit_status=0, declarations=None):
    """Verify a parsed report as the named run. commit is None for a build that records no TestLab revision."""
    run = RUNS[name]
    eligible = sum(run.supports(**configuration) for _, configuration, _ in selection.values())
    require(eligible == run.eligible, f"The Corpus has {eligible} checks for {name}, but {run.eligible} were reviewed")
    if run.cases:
        selection = {key: value for key, value in selection.items() if key.split("/")[0] in run.cases}
    inspect_contract(report)
    inspect_snapshot(report["corpus"], corpus)
    recorded = inspect_known_defects(report, DECLARATIONS.read_bytes() if declarations is None else declarations)
    adapter = inspect_command(report, run, platform)
    require(report["selection"] == {"cases": list(run.cases), "include_deprecated": False,
                                    "requests": [list(DESCRIPTOR)], "checks": len(selection), "excluded": []},
            f"Unexpected selection {report['selection']}")
    require(report["ci"]["exit_code"] == exit_status, "Report and Probe process exit codes differ")
    require(len(report["implementations"]) == 1, "Expected exactly one adapter session")
    session, = report["implementations"]
    inspect_identity(session, run, adapter, commit)
    inspect_dispositions(session, recorded)
    baseline = {key: value for key, value in baseline_verdicts(run.column.format(PLATFORMS[platform])).items()
                if not run.cases or key.split("/")[0] in run.cases}
    require(baseline.keys() <= selection.keys(), "The selection lacks a baseline check")
    inspect_checks(session, run, selection, baseline)
    require(session["handshake"] is not None and session["session"]["status"] == "completed",
            "The adapter session did not complete")
    require(exit_status == 0 and report["ci"]["result"] == "success", f"Probe CI result: {report['ci']}")
    return session


def verify_file(name, path=None, *, platform=sys.platform, corpus=CORPUS, provenance=None):
    """Verify a report file in the TestLab checkout that produced it."""
    run = RUNS[name]
    path = Path(path or run.report)
    exit_status = int(Path(run.exit_status).read_text()) if run.exit_status else 0
    head = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
    # The native build omits the optional adapter revision in a modified checkout. Release evidence needs it.
    modified = name != "opentlv-reader" and subprocess.check_output(
        ["git", "status", "--porcelain", "--untracked-files=all"])
    session = verify(json.loads(path.read_bytes()), name, platform=platform, commit=None if modified else head,
                     selection=load_selection(corpus), corpus=corpus, exit_status=exit_status)
    if provenance:
        inspect_provenance(Path(provenance).read_text(encoding="utf-8"), run, platform, head)
    print(f"{path.as_posix()} is valid evidence of {name} on {platform}.")
    return session


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--run", choices=RUNS, default="opentlv-reader", help="the run that the report must belong to")
    parser.add_argument("--report", type=Path, help="the report, required if the run has no fixed report path")
    parser.add_argument("--platform", choices=PLATFORMS, default=sys.platform, help="the platform of the run")
    parser.add_argument("--provenance", type=Path, help="the build record that was retained with the report")
    args = parser.parse_args()
    if not (args.report or RUNS[args.run].report):
        parser.error(f"{args.run} requires --report")
    verify_file(args.run, args.report, platform=args.platform, provenance=args.provenance)


if __name__ == "__main__":
    main()
