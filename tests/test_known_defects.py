# SPDX-FileCopyrightText: 2026 Marek Cingel
# SPDX-License-Identifier: MIT

"""Test the check of TestLab's known-defect declarations with synthetic records.

Every record and declaration here is fictional: example-tlv is not a real
library, and the check IDs, revisions, digests, and URLs identify nothing
real. The tests that read declarations with the pinned Probe package run
only where it is installed, as in the fixed-e2e job, which sets
OPENTLV_TESTLAB_REQUIRE_PROBE so that they cannot be skipped there.
"""

import copy
import importlib.util
import io
import json
import os
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
VALID = ROOT / "tests" / "valid" / "finding-1"

sys.path.insert(0, str(ROOT / "scripts"))
import known_defects  # noqa: E402

PROBE = importlib.util.find_spec("opentlv_probe") is not None
REQUIRE_PROBE = os.environ.get("OPENTLV_TESTLAB_REQUIRE_PROBE") == "1"

EXAMPLE_TLV = {"name": "example-tlv", "version": "1.4.0", "revision": "1" * 40}
PINS = json.loads((ROOT / "pins.json").read_bytes())
SCHEMA_VERSION = PINS["probe"]["known_defects_schema_version"]
SCOPE = known_defects.pinned_scope(PINS)


def fixture(name):
    return json.loads((VALID / f"{name}.json").read_bytes())


def reported():
    """Return the fixed fixture as it was before its fix: a reported confirmed defect, TL-2026-001."""
    record = fixture("confirmed-defect-fixed")
    record["id"] = "TL-2026-001"
    record["status"] = "reported"
    record["fixes"] = []
    record["history"] = record["history"][:2]
    return record


def declaration(record=None):
    """Return the reviewed, required declaration that copies the record's failed check."""
    record = record or reported()
    observation = record["observations"][0]
    return {
        "finding": record["id"],
        "implementation": copy.deepcopy(observation["revisions"]["implementation"]),
        "check_id": observation["check_id"],
        "digest": observation["digest"],
        "observation": copy.deepcopy(observation["observation"]),
        "review": {"status": "reviewed", "reviewers": ["marekcingel"], "date": "2026-12-04"},
        "required": True,
        **copy.deepcopy(SCOPE),
    }


def document(*declarations):
    return {"schema": f"{known_defects.SCHEMA_PREFIX}{SCHEMA_VERSION}", "declarations": list(declarations)}


def problems(doc, records=None):
    records = {r["id"]: r for r in (records if records is not None else [reported()])}
    return known_defects.document_problems(doc, "known-defects.json", records, [EXAMPLE_TLV], SCHEMA_VERSION,
                                           SCOPE)


def codes(doc, records=None):
    return {problem.code for problem in problems(doc, records)}


def run_check(directory, doc_text, records):
    """Run the command on a temporary registry and document; return (status, stdout, stderr)."""
    directory = Path(directory)
    registry = directory / "findings"
    registry.mkdir()
    for record in records:
        (registry / f"{record['id']}.json").write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
    path = directory / "known-defects.json"
    path.write_text(doc_text, encoding="utf-8")
    pins = json.loads((ROOT / "pins.json").read_bytes())
    pins["opentlv"].update(version=EXAMPLE_TLV["version"], commit=EXAMPLE_TLV["revision"])
    (directory / "pins.json").write_text(json.dumps(pins), encoding="utf-8")
    original = known_defects.PINNED_IMPLEMENTATIONS
    known_defects.PINNED_IMPLEMENTATIONS = {"example-tlv": "opentlv"}
    out, err = io.StringIO(), io.StringIO()
    try:
        with redirect_stdout(out), redirect_stderr(err):
            status = known_defects.main(["check", "--declarations", str(path), "--registry", str(registry),
                                         "--pins", str(directory / "pins.json")])
    finally:
        known_defects.PINNED_IMPLEMENTATIONS = original
    return status, out.getvalue(), err.getvalue()


class CommittedDocument(unittest.TestCase):
    def test_committed_declarations_pass(self):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            status = known_defects.main(["check"])
        self.assertEqual(status, 0, err.getvalue())

    def test_committed_document_names_the_pinned_contract(self):
        pins = json.loads((ROOT / "pins.json").read_bytes())
        committed = json.loads((ROOT / "known-defects.json").read_bytes())
        self.assertEqual(committed["schema"],
                         f"{known_defects.SCHEMA_PREFIX}{pins['probe']['known_defects_schema_version']}")

    def test_pinned_implementation_is_the_pinned_library(self):
        pins = json.loads((ROOT / "pins.json").read_bytes())
        self.assertEqual(known_defects.pinned_implementations(pins), [
            {"name": "OpenTLV", "version": pins["opentlv"]["version"], "revision": pins["opentlv"]["commit"]}])


class ValidDeclarations(unittest.TestCase):
    def test_exact_copy_of_a_failed_check_passes(self):
        self.assertEqual(problems(document(declaration())), [])

    def test_empty_document_passes(self):
        self.assertEqual(problems(document(), records=[]), [])

    def test_open_finding_owned_by_the_adapter_passes(self):
        record = reported()
        record["status"] = "open"
        record["owner"] = "adapter"
        self.assertEqual(problems(document(declaration(record)), [record]), [])

    def test_member_order_of_the_observation_carries_no_meaning(self):
        record = reported()
        record["observations"][0]["observation"] = {"outcome": "accept", "elements": [{"tag": "01", "value": "aa"}]}
        item = declaration(record)
        item["observation"] = {"elements": [{"value": "aa", "tag": "01"}], "outcome": "accept"}
        self.assertEqual(problems(document(item), [record]), [])

    def test_command_accepts_a_valid_registry_and_document(self):
        with tempfile.TemporaryDirectory() as directory:
            status, out, err = run_check(directory, json.dumps(document(declaration())), [reported()])
        self.assertEqual(status, 0, err)
        self.assertIn("1 declaration(s) checked against 1 registry record(s)", out)


class InvalidDeclarations(unittest.TestCase):
    def assert_codes(self, doc, expected, records=None):
        self.assertEqual(codes(doc, records), expected)

    def test_unpinned_schema_identity(self):
        doc = document(declaration())
        doc["schema"] = f"{known_defects.SCHEMA_PREFIX}1"
        self.assert_codes(doc, {"document"})

    def test_document_without_declarations_array(self):
        self.assert_codes({"schema": document()["schema"]}, {"document"})

    def test_unexpected_member(self):
        item = declaration()
        item["note"] = "widens nothing"
        self.assert_codes(document(item), {"declaration"})

    def test_declaration_without_the_members_of_version_2(self):
        for member in SCOPE:
            with self.subTest(member):
                item = declaration()
                del item[member]
                self.assert_codes(document(item), {"declaration"})

    def test_declaration_of_another_request_or_snapshot(self):
        encode = [*SCOPE["descriptor"][:2], "encode", *SCOPE["descriptor"][3:]]
        numbered = [SCOPE["descriptor"][0] + ":1", *SCOPE["descriptor"][1:]]
        for member, value in (("descriptor", encode), ("descriptor", numbered), ("snapshot_sha256", "0" * 64)):
            with self.subTest(value):
                item = declaration()
                item[member] = value
                self.assert_codes(document(item), {member.partition("_")[0]})

    def test_proposed_declaration(self):
        item = declaration()
        item["review"] = {"status": "proposed"}
        item["required"] = False
        self.assert_codes(document(item), {"review"})

    def test_declaration_that_is_not_required(self):
        item = declaration()
        item["required"] = False
        self.assert_codes(document(item), {"required"})

    def test_review_without_reviewers_or_with_an_invalid_date(self):
        for review in ({"status": "reviewed", "reviewers": [], "date": "2026-12-04"},
                       {"status": "reviewed", "reviewers": ["a", "a"], "date": "2026-12-04"},
                       {"status": "reviewed", "reviewers": ["marekcingel"], "date": "2026-02-30"},
                       {"status": "reviewed", "reviewers": ["marekcingel"]}):
            with self.subTest(review):
                item = declaration()
                item["review"] = review
                self.assert_codes(document(item), {"review"})

    def test_review_before_the_finding_was_recorded(self):
        item = declaration()
        item["review"]["date"] = "2026-12-01"
        self.assert_codes(document(item), {"review-date"})

    def test_unpinned_implementation(self):
        item = declaration()
        item["implementation"]["version"] = "1.4.1"
        self.assert_codes(document(item), {"implementation", "evidence"})

    def test_implementation_without_revision(self):
        item = declaration()
        del item["implementation"]["revision"]
        self.assert_codes(document(item), {"implementation", "evidence"})

    def test_duplicate_check(self):
        self.assert_codes(document(declaration(), declaration()), {"duplicate"})

    def test_unknown_finding(self):
        item = declaration()
        item["finding"] = "TL-2026-002"
        self.assert_codes(document(item), {"finding"})

    def test_finding_that_is_not_a_confirmed_defect_of_the_implementation(self):
        for change in ({"class": "undocumented-behavior"}, {"owner": "corpus"}, {"owner": "probe"},
                       {"owner": "testlab-configuration"}):
            with self.subTest(change):
                record = reported()
                record.update(change)
                self.assert_codes(document(declaration(record)), {"finding-class"}, [record])

    def test_fixed_or_closed_finding(self):
        for status in ("fixed", "closed"):
            with self.subTest(status):
                record = reported()
                record["status"] = status
                self.assert_codes(document(declaration(record)), {"finding-status"}, [record])

    def test_declaration_that_differs_from_the_recorded_evidence(self):
        changes = {
            "check": lambda d: d.update(check_id="fixed.flat.900002/decode"),
            "digest": lambda d: d.update(digest="sha256:" + "9" * 64),
            "reason": lambda d: d["observation"].update(reason="truncated.header.length"),
            "no reason": lambda d: d["observation"].pop("reason"),
            "acceptance": lambda d: d.update(observation={"outcome": "accept", "elements": []}),
        }
        for name, change in changes.items():
            with self.subTest(name):
                item = declaration()
                change(item)
                self.assert_codes(document(item), {"evidence"})

    def test_observation_that_did_not_fail(self):
        for execution, verdict in (("completed", "pass"), ("timeout", "error")):
            with self.subTest(verdict):
                record = reported()
                record["observations"][0].update(execution=execution, verdict=verdict)
                self.assert_codes(document(declaration(record)), {"evidence"}, [record])

    def test_canonical_form_distinguishes_true_and_one(self):
        self.assertNotEqual(known_defects.canonical({"value": True}), known_defects.canonical({"value": 1}))
        self.assertEqual(known_defects.canonical({"a": 1, "b": [2]}), known_defects.canonical({"b": [2], "a": 1}))

    def test_command_reports_each_problem_with_its_location(self):
        item = declaration()
        item["required"] = False
        with tempfile.TemporaryDirectory() as directory:
            status, _, err = run_check(directory, json.dumps(document(declaration(), item)), [reported()])
        self.assertEqual(status, 1)
        self.assertIn("known-defects.json#/declarations/1: required:", err)
        self.assertIn("known-defects.json#/declarations/1: duplicate:", err)

    def test_command_refuses_duplicate_members(self):
        text = '{"schema": "urn:opentlv:probe:schema:known-defects:2", "declarations": [], "declarations": []}'
        with tempfile.TemporaryDirectory() as directory:
            status, _, err = run_check(directory, text, [reported()])
        self.assertEqual(status, 1)
        self.assertIn("known-defects.json: json: duplicate member 'declarations'", err)

    def test_command_checks_nothing_while_the_registry_has_problems(self):
        record = reported()
        record["status"] = "open"
        with tempfile.TemporaryDirectory() as directory:
            status, _, err = run_check(directory, json.dumps(document(declaration())), [record])
        self.assertEqual(status, 1)
        self.assertIn("TL-2026-001.json: state:", err)
        self.assertIn("registry: not checked", err)


@unittest.skipUnless(PROBE or REQUIRE_PROBE, "the pinned Probe package is not installed")
class PinnedProbeContract(unittest.TestCase):
    """Read the declarations with the known-defect reader of the pinned Probe package."""

    def read(self, doc):
        from opentlv_probe.known_defects import read_known_defects
        return read_known_defects(json.dumps(doc).encode("utf-8"))

    def test_committed_document_is_valid(self):
        from opentlv_probe.known_defects import read_known_defects
        read_known_defects((ROOT / "known-defects.json").read_bytes())

    def test_declaration_that_passes_the_testlab_check_is_valid(self):
        record = reported()
        record["observations"][0]["observation"] = {"outcome": "accept", "elements": [{"tag": "01", "value": "aa"}]}
        doc = document(declaration(record))
        self.assertEqual(problems(doc, [record]), [])
        self.assertEqual(len(self.read(doc)), 1)
        doc = document(declaration())
        self.assertEqual(problems(doc), [])
        self.assertEqual(len(self.read(doc)), 1)


if __name__ == "__main__":
    unittest.main()
