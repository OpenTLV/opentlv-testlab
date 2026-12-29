# SPDX-FileCopyrightText: 2026 Marek Cingel
# SPDX-License-Identifier: MIT

"""Test that the evidence check rejects stale, swapped, incomplete and incompatible reports.

The reports are synthetic. They answer the pinned Corpus with its own
expectations and follow the pinned Probe report contract, so each rejection
comes from TestLab's rule and not from a malformed report. The tests run only
with the pinned Probe package and Corpus checkout, as in the fixed-e2e job,
which sets OPENTLV_TESTLAB_REQUIRE_PROBE so that they cannot be skipped there.
"""

from contextlib import redirect_stdout
import copy
import importlib.util
import io
import itertools
import json
import os
from pathlib import Path
import sys
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))

CORPUS = Path(os.environ.get("OPENTLV_TESTLAB_CORPUS", "build/deps/opentlv-corpus"))
REQUIRE_PROBE = os.environ.get("OPENTLV_TESTLAB_REQUIRE_PROBE") == "1"
AVAILABLE = importlib.util.find_spec("opentlv_probe") is not None and CORPUS.is_dir()
if AVAILABLE or REQUIRE_PROBE:
    import fixed_evidence as evidence
    from opentlv_probe import report_error
    from release_contract import DECODE, DESCRIPTOR, PINS, STANDARD

COMMIT = "a" * 40
EMPTY = b'{"schema": "urn:opentlv:probe:schema:known-defects:2", "declarations": []}'
COUNTS = ("selected", "attempted", "judged", "pass", "fail", "unsupported", "not_applicable", "error",
          "undeclared_limit", "support_conflict", "known", "unresolved")
CONFIGURATIONS = {
    "tlv-rs": {"properties": {"length": {"properties": {"width": {"enum": [1, 2, 4, 8]}}}}},
    "go-tlv-smoke": {"anyOf": [
        *({"properties": {name: {"properties": {"width": {"const": 1}}}}} for name in ("tag", "length")),
        *({"properties": {name: {"properties": {"byte_order": {"const": order}}} for name in ("tag", "length")}}
          for order in ("big-endian", "little-endian"))]},
    "tlv-codec-smoke": {"properties": {
        "tag": {"properties": {"width": {"enum": [1, 2, 4]}},
                "anyOf": [{"properties": {"width": {"const": 1}}}, {"properties": {"byte_order": {"const": "big-endian"}}}]},
        "length": {"anyOf": [{"properties": {"width": {"const": 1}}},
                             {"properties": {"byte_order": {"const": "big-endian"}}}]}}},
}


def recount(report):
    """Restore the counts, groups and CI result, so that only the tested rule is violated."""
    session, = report["implementations"]
    checks = session["checks"]
    counts = dict.fromkeys(COUNTS, 0)
    for check in checks:
        counts["selected"] += 1
        counts["attempted"] += check["request_id"] is not None
        counts["judged"] += check["verdict"] in ("pass", "fail")
        counts[check["verdict"].replace("-", "_")] += 1
        if check["disposition"]:
            counts[check["disposition"]] += 1
    session["counts"] = counts
    session["groups"] = [{"standard": STANDARD, "request": DECODE, "counts": counts}]
    report["selection"]["checks"] = len(checks)
    outcomes = [item["outcome"] for item in session["declarations"]]
    reasons = [reason for reason, found in (("execution-error", counts["error"]),
                                            ("stale-declaration", "stale" in outcomes),
                                            ("unresolved-mismatch", counts["unresolved"])) if found]
    result = ("success", 0) if not reasons else ("mismatch", 3) if reasons == ["unresolved-mismatch"] else ("failure", 1)
    report["ci"] = {"result": result[0], "exit_code": result[1], "reasons": reasons}


def set_result(check, supported, number="1"):
    """Record the expected result, or an excluded configuration."""
    detail = "" if supported else "the format configuration is not supported"
    expect = check["expect"]
    observation = expect["result"] if "result" in expect else expect["one_of"][0]
    check.update({
        "support": {"applicability": "applicable" if supported else "unsupported", "detail": detail},
        "request_id": number if supported else None,
        "execution": {"status": "completed" if supported else "unsupported", "detail": detail},
        "response": {"type": "response", "id": number, "status": "completed",
                     "observation": observation} if supported else None,
        "verdict": "pass" if supported else "unsupported",
        "reason_match": "exact" if supported and observation["outcome"] == "reject" else None,
    })


def build(name, platform, selection):
    """Build the report of a successful run."""
    run = evidence.RUNS[name]
    suffix = ".exe" if platform == "win32" else ""
    path = run.report or f"build/{name}/report.json"
    adapter = {"name": run.adapter, "version": run.version}
    if run.records_revision:
        adapter["revision"] = COMMIT
    library = {"name": run.library, "version": PINS[run.pin]["version"], "revision": run.revision}
    checks = []
    for check_id, (digest, configuration, expect) in selection.items():
        case_id, key = check_id.split("/")
        if run.cases and case_id not in run.cases:
            continue
        check = {"check_id": check_id, "case_id": case_id, "key": key, "digest": digest, "state": "active",
                 "standard": STANDARD, "request": DECODE, "requires": [], "expect": expect,
                 "undeclared_limit": False, "support_conflict": False, "differences": [], "disposition": None,
                 "declaration": None}
        set_result(check, run.supports(**configuration), str(len(checks) + 1))
        checks.append(check)
    cases = [argument for case in run.cases for argument in ("--case", case)]
    session = {
        "adapter": adapter, "implementation": library,
        "command": {"program": run.program + suffix, "arguments": [], "environment": "inherited",
                    "working_directory": None},
        "session": {"status": "completed", "detail": "", "protocol": {"offered": [2], "selected": 2},
                    "containment": "job-object" if suffix else "process-group",
                    "controls": {"handshake_timeout_ms": 30000, "response_timeout_ms": 30000, "exit_timeout_ms": 10000,
                                 "record_limit": 4194304, "stderr_limit": 65536},
                    "exit_status": 0, "terminated": False, "stderr": {"text": "", "size": 0, "truncated": False}},
        "handshake": {"type": "handshake", "version": 2, "adapter": adapter, "implementation": library,
                      "standards": [{**STANDARD, "request": DECODE, "capabilities": [],
                                     "configurations": CONFIGURATIONS.get(name, True)}],
                      "limits": {"complete": True, "known": []}},
        "not_judged": [], "declarations": [], "checks": checks,
    }
    files = evidence.snapshot_files(CORPUS)
    report = {
        "schema": "urn:opentlv:probe:schema:report:5",
        "probe": {"name": "opentlv-probe", "version": PINS["probe"]["package_version"]},
        "reproduction": {
            "command": ["opentlv-probe", "run", "--corpus", evidence.CORPUS.as_posix(), "--request", *DESCRIPTOR,
                        *cases, "--known-defects", "known-defects.json", "--report", path, "--", run.program + suffix],
            "python": "3.11.9", "platform": platform, "dependencies": {"jsonschema": "4.26.0"}},
        "corpus": {"path": evidence.CORPUS.as_posix(), "root": "/testlab/build/deps/opentlv-corpus",
                   "collection": "conformance", "conformance_evidence": True, "usable": True, "defects": [],
                   "files": [{"path": key, "sha256": files[key]} for key in sorted(files)],
                   "snapshot": {"sha256": PINS["corpus"]["snapshot_sha256"], "commit": PINS["corpus"]["commit"],
                                "release": None}},
        "selection": {"cases": list(run.cases), "include_deprecated": False, "requests": [list(DESCRIPTOR)],
                      "checks": len(checks), "excluded": []},
        "known_defects": {"path": "known-defects.json", "schema": "urn:opentlv:probe:schema:known-defects:2",
                          "sha256": evidence.sha256(EMPTY), "declarations": []},
        "implementations": [session],
    }
    recount(report)
    return json.loads(json.dumps(report))


@unittest.skipUnless(AVAILABLE or REQUIRE_PROBE, "the pinned Probe package and Corpus checkout are not available")
class Evidence(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.selection = evidence.load_selection(CORPUS)
        cls.reports = {(name, platform): build(name, platform, cls.selection)
                       for name in evidence.RUNS for platform in evidence.PLATFORMS}

    def verify(self, report, name="tlv-rs", platform="linux", declarations=EMPTY, exit_status=None):
        with redirect_stdout(io.StringIO()):
            evidence.verify(report, name, platform=platform, commit=COMMIT, selection=self.selection, corpus=CORPUS,
                            exit_status=report["ci"]["exit_code"] if exit_status is None else exit_status,
                            declarations=declarations)

    def rejects(self, message, report, *args, consistent=True, **options):
        if consistent:
            self.assertIsNone(report_error(report), "the synthetic report breaks the Probe contract")
        with self.assertRaises(SystemExit) as raised:
            self.verify(report, *args, **options)
        self.assertRegex(str(raised.exception), message)

    def copy(self, name="tlv-rs", platform="linux"):
        report = copy.deepcopy(self.reports[name, platform])
        return report, {check["check_id"]: check for check in report["implementations"][0]["checks"]}

    def first(self, supported):
        return next(check_id for check_id, (_, configuration, expect) in self.selection.items()
                    if evidence.RUNS["tlv-rs"].supports(**configuration) == supported and "elements" in
                    expect.get("result", {}))

    def test_every_run_has_valid_evidence(self):
        for (name, platform), report in self.reports.items():
            with self.subTest(name=name, platform=platform):
                self.verify(report, name, platform)

    @mock.patch("fixed_evidence.report_error", return_value=None)
    def test_swapped_reports_are_rejected(self, _):
        # Probe's report check does not depend on the run, and accepts every report in the test above.
        for (source, report), target in itertools.product(self.reports.items(), self.reports):
            if source != target:
                with self.subTest(report=source, verified_as=target):
                    self.rejects("platform|command|scope|identity", report, *target, consistent=False)

    def test_the_identity_alone_separates_equal_check_records(self):
        # The paths of the other run do not hide its library or its entry point.
        for name, other in (("opentlv-reader", "candidate-reader"), ("candidate-reader", "candidate-cursor")):
            report, _ = self.copy(name)
            target, _ = self.copy(other)
            self.assertEqual(report["implementations"][0]["checks"], target["implementations"][0]["checks"])
            report["reproduction"] = target["reproduction"]
            report["implementations"][0]["command"] = target["implementations"][0]["command"]
            self.rejects("identity", report, other)

    def test_another_testlab_revision_is_rejected(self):
        report, _ = self.copy("opentlv-reader")
        session, = report["implementations"]
        for record in (session, session["handshake"]):
            record["adapter"] = {**record["adapter"], "revision": "b" * 40}
        self.rejects("adapter identity", report, "opentlv-reader")

    def test_a_replaced_check_is_found_with_equal_totals(self):
        lost, gained = self.first(True), self.first(False)
        report, checks = self.copy()
        counts = report["implementations"][0]["counts"]
        set_result(checks[lost], False)
        set_result(checks[gained], True)
        recount(report)
        self.assertEqual(report["implementations"][0]["counts"], counts)
        self.rejects(f"unsupported configurations: .*{gained}", report)
        set_result(checks[gained], False)
        recount(report)
        self.rejects(f"Required checks without a judged result: .*{lost} .unsupported", report)

    def test_a_missing_check_is_rejected(self):
        report, _ = self.copy()
        removed = report["implementations"][0]["checks"].pop(0)
        recount(report)
        self.rejects("selection", report)
        report["selection"]["checks"] += 1
        self.rejects(f"Missing required checks .*{removed['check_id']}", report, consistent=False)

    def test_other_definitions_are_rejected(self):
        check_id = self.first(True)
        for change, message in (({"digest": "sha256:" + "0" * 64}, "Other definition"),
                                ({"expect": {"result": {"outcome": "reject", "reason": "truncated"}}},
                                 "Other request or expectation")):
            report, checks = self.copy()
            checks[check_id].update(change)
            self.rejects(message, report)

    def test_unsupported_write_requests_and_configurations_are_rejected(self):
        report, _ = self.copy()
        standards = report["implementations"][0]["handshake"]["standards"]
        standards.append({**standards[0], "request": {**DECODE, "operation": "encode"}})
        self.rejects("support declaration", report)
        report, _ = self.copy()
        report["implementations"][0]["handshake"]["standards"][0]["configurations"] = True
        self.rejects("differs from the reviewed one", report)

    def test_other_snapshots_are_rejected(self):
        for commit in ("0" * 40, None):
            report, _ = self.copy()
            report["corpus"]["snapshot"]["commit"] = commit
            self.rejects("snapshot identity", report)
        # A changed file has another manifest digest. Probe's report check finds a digest that does not match.
        report, _ = self.copy()
        corpus = report["corpus"]
        corpus["files"][0]["sha256"] = "0" * 64
        self.rejects("snapshot content digest differs", report, consistent=False)
        manifest = {file["path"]: file["sha256"] for file in corpus["files"]}
        corpus["snapshot"]["sha256"] = evidence.sha256(evidence.canonical(manifest).encode())
        self.rejects("Corpus file or digest", report)

    def test_other_report_versions_are_rejected(self):
        for version in (2, 6):
            report, _ = self.copy()
            report["schema"] = f"urn:opentlv:probe:schema:report:{version}"
            self.rejects("report schema", report, consistent=False)

    def test_failed_runs_are_not_evidence(self):
        report, checks = self.copy()
        self.rejects("exit codes differ", report, exit_status=3)
        check_id = self.first(True)
        self.fail_check(checks[check_id], "unresolved", None)
        recount(report)
        self.rejects(f"Unresolved failures: .*{check_id}", report)

    def fail_check(self, check, disposition, index):
        observation = {"outcome": "accept", "elements": [{"tag": "00", "value": "00"}]}
        check["response"] = {**check["response"], "observation": observation}
        check.update(verdict="fail", disposition=disposition, declaration=index,
                     differences=[{"expected": 0, "changes": [{"pointer": "/elements", "observed": []}], "truncated": False}])

    def declared(self, outcome="matched", cause=None, disposition="known", **changes):
        """Return a report with one failed check, and the committed document with its declaration."""
        report, checks = self.copy("opentlv-reader")
        session, = report["implementations"]
        check = checks[self.first(True)]
        self.fail_check(check, disposition, 0)
        declaration = {
            "finding": "TL-2026-001", "implementation": session["implementation"], "check_id": check["check_id"],
            "digest": check["digest"], "observation": check["response"]["observation"], "required": True,
            "review": {"status": "reviewed", "reviewers": ["example"], "date": "2026-12-29"},
            "descriptor": list(DESCRIPTOR), "snapshot_sha256": PINS["corpus"]["snapshot_sha256"], **changes}
        document = json.dumps({"schema": report["known_defects"]["schema"], "declarations": [declaration]}).encode()
        report["known_defects"].update(sha256=evidence.sha256(document), declarations=[declaration])
        session["declarations"] = [{"index": 0, "outcome": outcome, "cause": cause}]
        recount(report)
        return report, document

    def test_a_reviewed_declaration_keeps_the_fail_verdict(self):
        report, document = self.declared()
        self.assertEqual(report["implementations"][0]["counts"]["fail"], 1)
        self.verify(report, "opentlv-reader", declarations=document)

    def test_stale_declarations_exempt_nothing(self):
        for change in ({"digest": "sha256:" + "0" * 64}, {"snapshot_sha256": "0" * 64},
                       {"descriptor": [*DESCRIPTOR[:-1], "first"]}, {"observation": {"outcome": "reject"}}):
            with self.subTest(change=change):
                report, document = self.declared(**change)
                self.rejects("stale or unreviewed declaration", report, "opentlv-reader", declarations=document)
        report, document = self.declared("stale", "digest-changed", "unresolved", digest="sha256:" + "0" * 64)
        self.rejects("Declaration 0 .* is stale: digest-changed", report, "opentlv-reader", declarations=document)

    def test_other_declaration_documents_are_rejected(self):
        report, _ = self.declared()
        self.rejects("another known-defect document", report, "opentlv-reader")

    def test_provenance_binds_the_commit_and_the_platform(self):
        run = evidence.RUNS["tlv-rs"]
        record = f"rustc 1.88.0\nhost: x86_64-unknown-linux-gnu\n{COMMIT}\n"
        evidence.inspect_provenance(record, run, "linux", COMMIT)
        go = f"go version go1.27.5 windows/amd64\n{COMMIT}\n"
        evidence.inspect_provenance(go, evidence.RUNS["go-tlv-smoke"], "win32", COMMIT)
        for message, platform, commit in (("toolchain platform", "win32", COMMIT), ("commit", "linux", "b" * 40)):
            with self.assertRaisesRegex(SystemExit, message):
                evidence.inspect_provenance(record, run, platform, commit)
        native = f"{COMMIT}\nprobe {PINS['probe']['commit']}\ncorpus {PINS['corpus']['commit']}\n"
        evidence.inspect_provenance(native, evidence.RUNS["opentlv-reader"], "linux", COMMIT)
        with self.assertRaisesRegex(SystemExit, "corpus checkout"):
            evidence.inspect_provenance(native.replace("corpus ", "corpus 0"), evidence.RUNS["opentlv-reader"],
                                        "linux", COMMIT)


if __name__ == "__main__":
    unittest.main()
