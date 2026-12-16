# SPDX-FileCopyrightText: 2026 Marek Cingel
# SPDX-License-Identifier: MIT

"""Test the findings registry schema and checks with synthetic records.

Every record here is fictional: example-tlv is not a real library, and the
check IDs, revisions, digests, and URLs identify nothing real.
"""

import copy
import importlib.util
import io
import json
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
VALID = ROOT / "tests" / "valid" / "finding-1"

spec = importlib.util.spec_from_file_location("findings", ROOT / "scripts" / "findings.py")
findings = importlib.util.module_from_spec(spec)
spec.loader.exec_module(findings)

SCHEMA = findings.validator()


def fixture(name):
    return json.loads((VALID / f"{name}.json").read_bytes())


def codes(record):
    return {problem.code for problem in findings.record_problems(record, SCHEMA)}


def fixed():
    return fixture("confirmed-defect-fixed")


def write(directory, name, record):
    (Path(directory) / name).write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")


def as_id(record, identifier):
    record = copy.deepcopy(record)
    record["id"] = identifier
    return record


class ValidFixtures(unittest.TestCase):
    def test_every_fixture_passes_the_record_rules(self):
        paths = sorted(VALID.glob("*.json"))
        self.assertGreaterEqual(len(paths), 4)
        for path in paths:
            with self.subTest(path.name):
                self.assertEqual(findings.record_problems(findings.load_record(path), SCHEMA), [])

    def test_fixtures_cover_every_class_and_status(self):
        records = [findings.load_record(path) for path in VALID.glob("*.json")]
        self.assertEqual({r["status"] for r in records}, {"open", "reported", "fixed", "closed"})
        self.assertEqual({r["class"] for r in records}, {
            "confirmed-defect", "unsupported-capability", "undocumented-behavior", "insufficient-evidence"})
        self.assertIn(None, {r["owner"] for r in records})

    def test_raw_observation_without_owner(self):
        record = fixture("insufficient-evidence-open")
        record["class"] = "raw-observation"
        record["history"][0]["class"] = "raw-observation"
        self.assertEqual(codes(record), set())

    def test_reclassification_keeps_the_earlier_decision(self):
        record = fixture("undocumented-behavior-reported")
        first, second = record["history"][0], record["history"][1]
        self.assertEqual((first["class"], first["owner"]), ("insufficient-evidence", None))
        self.assertEqual((second["class"], second["owner"]), (record["class"], record["owner"]))

    def test_regression_reopens_a_fixed_finding(self):
        record = fixed()
        record["status"] = "open"
        record["history"].append({
            "seq": 4, "date": "2026-12-20", "event": "reopened", "actor": "marekcingel",
            "reason": "The check fails again at a later revision."})
        self.assertEqual(codes(record), set())


class SchemaRules(unittest.TestCase):
    """Each mutation of a valid record that the schema must reject."""

    def assert_schema_rejects(self, mutate, base=fixed):
        record = base()
        mutate(record)
        self.assertIn("schema", codes(record))

    def test_rejections(self):
        cases = {
            "unknown schema": lambda r: r.update(schema="urn:opentlv:testlab:schema:finding:2"),
            "unknown member": lambda r: r.update(note="x"),
            "missing rationale": lambda r: r.pop("rationale"),
            "lowercase ID": lambda r: r.update(id="tl-2026-001"),
            "two-digit serial": lambda r: r.update(id="TL-2026-01"),
            "zero serial": lambda r: r.update(id="TL-2026-000"),
            "padded four-digit serial": lambda r: r.update(id="TL-2026-0001"),
            "title with LF": lambda r: r.update(title="a\nb"),
            "implementation without revision": lambda r: r["implementation"].pop("revision"),
            "unknown class": lambda r: r.update({"class": "bug"}),
            "unknown owner": lambda r: r.update(owner="upstream"),
            "confirmed defect without owner": lambda r: r.update(owner=None),
            "confirmed defect without basis": lambda r: r.update(basis=[]),
            "basis over HTTP": lambda r: r.update(basis=["http://example.org/contract"]),
            "potential security impact": lambda r: r["security_review"].update(outcome="potential-impact"),
            "confirmed vulnerability": lambda r: r["security_review"].update(outcome="confirmed-vulnerability"),
            "security review without rationale": lambda r: r["security_review"].pop("rationale"),
            "security review without revisions": lambda r: r["security_review"].pop("revisions"),
            "disclosure without approver": lambda r: r["disclosure"].pop("approver"),
            "impossible date": lambda r: r["disclosure"].update(date="2026-02-30"),
            "no observation": lambda r: r.update(observations=[]),
            "check without digest": lambda r: r["observations"][0].pop("digest"),
            "check without Probe revision": lambda r: r["observations"][0]["revisions"].pop("probe"),
            "short commit": lambda r: r["observations"][0]["revisions"].update(testlab="3333333"),
            "unknown verdict": lambda r: r["observations"][0].update(verdict="known-defect"),
            "check without evidence": lambda r: r["observations"][0].pop("evidence"),
            "empty evidence": lambda r: r["observations"][0].update(evidence={}),
            "run URL of another page": lambda r: r["observations"][0]["evidence"].update(
                run="https://github.com/OpenTLV/opentlv-testlab/pull/1"),
            "other observation with a check ID": lambda r: r["observations"].append({
                "kind": "other", "date": "2026-12-01", "revisions": r["observations"][0]["revisions"],
                "description": "x", "check_id": "fixed.flat.900001/decode"}),
            "no discussion issue": lambda r: r.update(issues=[i for i in r["issues"] if i["role"] != "discussion"]),
            "discussion outside GitHub issues": lambda r: r["issues"][0].update(
                url="https://github.com/OpenTLV/opentlv-testlab/pull/1"),
            "fixed without a report issue": lambda r: r.update(issues=r["issues"][:1]),
            "fixed without a fix": lambda r: r.update(fixes=[]),
            "fix without regression": lambda r: r["fixes"][0].update(regression=[]),
            "reported without approver": lambda r: r["history"][1].pop("approver"),
            "reported without reference": lambda r: r["history"][1].pop("reference"),
            "approver on another event": lambda r: r["history"][2].update(approver="marekcingel"),
            "class on a status event": lambda r: r["history"][2].update({"class": "confirmed-defect"}),
            "recorded without owner": lambda r: r["history"][0].pop("owner"),
            "unknown event": lambda r: r["history"][2].update(event="verified"),
            "event without reason": lambda r: r["history"][0].pop("reason"),
        }
        for name, mutate in cases.items():
            with self.subTest(name):
                self.assert_schema_rejects(mutate)

    def test_probe_result_combinations(self):
        """Exactly the execution status and verdict pairs of the Probe report contract."""
        allowed = {
            "completed": {"pass", "fail"},
            "unsupported": {"unsupported"},
            "not-applicable": {"not-applicable"},
            **{status: {"error"} for status in (
                "bad-request", "protocol-error", "crashed", "timeout", "harness-error", "not-run")},
        }
        verdicts = ("pass", "fail", "not-applicable", "unsupported", "error")
        for execution, accepted in allowed.items():
            for verdict in verdicts:
                with self.subTest(execution=execution, verdict=verdict):
                    record = fixed()
                    observation = record["observations"][0]
                    observation.update(execution=execution, verdict=verdict)
                    if execution != "completed":
                        observation["observation"] = None
                    found = {problem.code for problem in findings.record_problems(record, SCHEMA)}
                    self.assertEqual("schema" not in found, verdict in accepted, found)

    def test_probe_result_rejections(self):
        observation = lambda r: r["observations"][0]
        cases = {
            "crashed with pass": lambda r: observation(r).update(execution="crashed", verdict="pass",
                                                                 observation=None),
            "crashed with an observation": lambda r: observation(r).update(execution="crashed", verdict="error"),
            "completed without an observation": lambda r: observation(r).update(observation=None),
            "regression check with error and pass": lambda r: r["fixes"][0]["regression"][0].update(
                execution="timeout", observation=None),
            "undeclared limit on a completed check": lambda r: observation(r).update(undeclared_limit=True),
            "support conflict on an error": lambda r: observation(r).update(
                execution="timeout", verdict="error", observation=None, support_conflict=True),
        }
        for name, mutate in cases.items():
            with self.subTest(name):
                self.assert_schema_rejects(mutate)

        def both_flags(r):
            observation(r).update(undeclared_limit=True, support_conflict=True)
        self.assert_schema_rejects(both_flags, base=lambda: fixture("undocumented-behavior-reported"))
        record = fixture("undocumented-behavior-reported")
        record["observations"][0].update(undeclared_limit=False, support_conflict=True)
        self.assertEqual(codes(record), set())

    def test_unreportable_classes_are_never_reported_or_fixed(self):
        for status in ("reported", "fixed"):
            for klass in ("raw-observation", "unsupported-capability", "insufficient-evidence"):
                with self.subTest(status=status, klass=klass):
                    self.assert_schema_rejects(lambda r: r.update({"status": status, "class": klass}))


class RecordRules(unittest.TestCase):
    """Each mutation of a schema-valid record that only the checker rejects."""

    def assert_rule(self, code, mutate, base=fixed):
        record = base()
        mutate(record)
        found = findings.record_problems(record, SCHEMA)
        self.assertIn(code, {problem.code for problem in found}, found)
        self.assertNotIn("schema", {problem.code for problem in found})

    def test_history_sequence(self):
        self.assert_rule("history-seq", lambda r: r["history"][2].update(seq=4))

    def test_history_starts_with_recorded(self):
        def second_recorded(r):
            r["history"][1] = {"seq": 2, "date": "2026-12-03", "event": "recorded", "actor": "marekcingel",
                               "reason": "x", "class": "confirmed-defect", "owner": "library"}
        def first_reclassified(r):
            r["history"][0]["event"] = "reclassified"
            del r["history"][0]["owner"]
        self.assert_rule("history-first", second_recorded)
        self.assert_rule("history-first", first_reclassified)

    def test_history_dates_do_not_decrease(self):
        self.assert_rule("history-date", lambda r: r["history"][2].update(date="2026-12-02"))

    def test_transitions(self):
        def fixed_before_reported(r):
            r["history"] = [r["history"][0], {**r["history"][2], "seq": 2}]
        self.assert_rule("history-transition", fixed_before_reported)

        def closed_twice(r):
            r["status"] = "closed"
            r["history"].append({"seq": 3, "date": "2026-12-03", "event": "closed", "actor": "marekcingel",
                                 "reason": "again"})
        self.assert_rule("history-transition", closed_twice, base=lambda: fixture("unsupported-capability-closed"))

    def test_reclassification_must_change_something(self):
        def same(r):
            r["history"].insert(1, {"seq": 2, "date": "2026-12-02", "event": "reclassified",
                                    "actor": "marekcingel", "reason": "x", "owner": "library"})
            for seq, event in enumerate(r["history"], 1):
                event["seq"] = seq
        self.assert_rule("history-unchanged", same)

    def test_reclassification_needs_an_owner_for_defects(self):
        self.assert_rule("history-class", lambda r: r["history"][1].update(owner=None),
                         base=lambda: fixture("undocumented-behavior-reported"))

    def test_report_while_unreportable(self):
        def reported_too_early(r):
            r["history"][1], r["history"][2] = r["history"][2], r["history"][1]
            r["history"][1]["seq"], r["history"][2]["seq"] = 2, 3
        self.assert_rule("history-class", reported_too_early, base=lambda: fixture("undocumented-behavior-reported"))

    def test_state_matches_history(self):
        self.assert_rule("state", lambda r: r.update(owner="adapter"))
        self.assert_rule("state", lambda r: r.update(status="reported"))
        self.assert_rule("state", lambda r: r.update({"class": "undocumented-behavior"}))

    def test_report_links(self):
        self.assert_rule("report-link", lambda r: r["history"][1].update(reference="https://example.org/other/1"))
        self.assert_rule("report-link", lambda r: r["issues"].append(
            {"role": "report", "url": "https://example.org/other/2"}))

    def test_fix_history(self):
        self.assert_rule("fix-history", lambda r: r["fixes"][0].update(date="2026-12-11"))
        self.assert_rule("fix-history", lambda r: r["fixes"].append(copy.deepcopy(r["fixes"][0])))

    def test_fix_regression(self):
        self.assert_rule("fix-regression", lambda r: r["fixes"][0]["regression"][0].update(verdict="fail"))
        self.assert_rule("fix-regression", lambda r: r["fixes"][0]["regression"][0].update(
            check_id="fixed.flat.900009/decode"))
        self.assert_rule("fix-regression", lambda r: r["fixes"][0]["regression"][0]["revisions"][
            "implementation"].update(name="other-tlv"))

    def test_implementation_identity(self):
        self.assert_rule("implementation", lambda r: r["implementation"].update(revision="0" * 40))
        self.assert_rule("implementation", lambda r: r["observations"].append(dict(
            r["observations"][0], revisions=dict(r["observations"][0]["revisions"], implementation={
                "name": "other-tlv", "version": "1.0.0", "revision": "0" * 40}))))

    def test_duplicate_issue(self):
        self.assert_rule("issue-duplicate", lambda r: r["issues"].append(copy.deepcopy(r["issues"][0])))

    def test_review_precedes_disclosure_and_record(self):
        self.assert_rule("review-date", lambda r: r["security_review"].update(date="2026-12-02"))
        self.assert_rule("review-date", lambda r: r["disclosure"].update(date="2026-12-03"))


class RegistryRules(unittest.TestCase):
    def registry(self, files):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        for name, record in files.items():
            if isinstance(record, (bytes, str)):
                mode = "wb" if isinstance(record, bytes) else "w"
                with open(Path(directory.name) / name, mode) as stream:
                    stream.write(record)
            else:
                write(directory.name, name, record)
        return directory.name

    def problems(self, files):
        found = findings.registry_problems(self.registry(files))
        return {code for problems in found.values() for code in (p.code for p in problems)}

    def test_repository_registry(self):
        self.assertEqual(findings.registry_problems(), {})

    def test_missing_directory_is_an_empty_registry(self):
        self.assertEqual(findings.registry_problems(Path(self.registry({})) / "findings"), {})

    def test_valid_registry(self):
        records = {f"TL-2026-00{n}.json": as_id(fixture(name), f"TL-2026-00{n}") for n, name in enumerate(
            ("confirmed-defect-fixed", "unsupported-capability-closed", "undocumented-behavior-reported",
             "insufficient-evidence-open"), 1)}
        self.assertEqual(self.problems(records), set())
        stdout = io.StringIO()
        with redirect_stdout(stdout):
            self.assertEqual(findings.main(["check", "--registry", self.registry(records)]), 0)
        self.assertIn("4 record(s) checked", stdout.getvalue())

    def test_command_reports_problems(self):
        stderr = io.StringIO()
        with redirect_stderr(stderr):
            self.assertEqual(findings.main(["check", "--registry", self.registry({"notes.txt": "x"})]), 1)
        self.assertIn("notes.txt: file-name:", stderr.getvalue())

    def test_file_names(self):
        self.assertEqual(self.problems({"notes.md": "x"}), {"file-name"})
        self.assertEqual(self.problems({"tl-2026-001.json": as_id(fixed(), "TL-2026-001")}), {"file-name"})

    def test_id_matches_file_name(self):
        self.assertEqual(self.problems({"TL-2026-001.json": as_id(fixed(), "TL-2026-002")}), {"id-file"})

    def test_id_year_is_the_recorded_year(self):
        record = as_id(fixed(), "TL-2027-001")
        self.assertEqual(self.problems({"TL-2027-001.json": record}), {"id-year"})

    def test_serials_have_no_gaps(self):
        self.assertEqual(self.problems({"TL-2026-002.json": as_id(fixed(), "TL-2026-002")}), {"id-sequence"})
        self.assertEqual(self.problems({
            "TL-2026-001.json": as_id(fixed(), "TL-2026-001"),
            "TL-2026-003.json": as_id(fixed(), "TL-2026-003"),
        }), {"id-sequence"})

    def test_unreadable_records(self):
        self.assertEqual(self.problems({"TL-2026-001.json": b'{"id": 1, "id": 2}'}), {"json"})
        self.assertEqual(self.problems({"TL-2026-001.json": b"\xff"}), {"json"})
        self.assertEqual(self.problems({"TL-2026-001.json": b"{"}), {"json"})

    def test_schema_violations_are_reported_per_file(self):
        record = as_id(fixed(), "TL-2026-001")
        record["security_review"]["outcome"] = "potential-impact"
        self.assertEqual(self.problems({"TL-2026-001.json": record}), {"schema"})

    def test_invalid_record_keeps_its_serial(self):
        self.assertEqual(self.problems({
            "TL-2026-001.json": b"{",
            "TL-2026-002.json": as_id(fixed(), "TL-2026-002"),
        }), {"json"})


if __name__ == "__main__":
    unittest.main()
