# SPDX-FileCopyrightText: 2026 Marek Cingel
# SPDX-License-Identifier: MIT

"""Test the reproduction and upstream report templates and their examples.

docs/reporting.md holds the templates and synthetic examples in fenced
blocks whose info string is "markdown template <name>" or
"markdown example <name> <finding ID>". These tests check that each example
keeps the fixed lines and fields of its template, and that every value it
gives for traceability equals the synthetic registry record that it names
in tests/valid/finding-1/. They also check that the correction sequence of
the guide passes the registry check.

Every record and example is fictional: example-tlv is not a real library,
and the check IDs, revisions, digests, and URLs identify nothing real.
"""

import copy
import importlib.util
import json
from pathlib import Path
import re
import unittest


ROOT = Path(__file__).resolve().parents[1]
GUIDE = ROOT / "docs" / "reporting.md"
VALID = ROOT / "tests" / "valid" / "finding-1"

spec = importlib.util.spec_from_file_location("findings", ROOT / "scripts" / "findings.py")
findings = importlib.util.module_from_spec(spec)
spec.loader.exec_module(findings)

SCHEMA = findings.validator()

TEMPLATES = {"reproduction", "report", "correction"}
FENCE = re.compile(r"^````markdown (template|example) (.+)$")
PLACEHOLDER = re.compile(r"<[^<>\n]*>")
ROW = re.compile(r"^\| ([^|]+) \| ([^|]*) \|$")
EVENT = re.compile(r"^`([a-z]+)`, seq ([0-9]+), ([0-9]{4}-[0-9]{2}-[0-9]{2})$")
MENTION = re.compile(r"(^|[\s(])@[A-Za-z0-9-]")

CLASS = {
    "raw-observation": "Raw observation",
    "confirmed-defect": "Confirmed defect",
    "unsupported-capability": "Unsupported capability",
    "undocumented-behavior": "Undocumented behavior",
    "insufficient-evidence": "Insufficient evidence",
}
OWNER = {
    "library": "the library",
    "adapter": "the adapter",
    "testlab-configuration": "the TestLab configuration",
    "corpus": "the Corpus",
    "probe": "Probe",
}

# Fields whose value the registry record does not hold. They must be
# filled in, but no test can derive them.
FREE = {"Configuration", "Input", "Expected", "Newest version checked"}


def blocks():
    """Return the templates by name and the examples as (name, ID, lines)."""
    templates, examples = {}, []
    lines = GUIDE.read_text(encoding="utf-8").splitlines()
    index = 0
    while index < len(lines):
        match = FENCE.match(lines[index])
        index += 1
        if not match:
            continue
        end = lines.index("````", index)
        body = lines[index:end]
        index = end + 1
        if match[1] == "template":
            if match[2] in templates:
                raise AssertionError(f"template {match[2]!r} is defined twice")
            templates[match[2]] = body
        else:
            name, finding = match[2].split()
            examples.append((name, finding, body))
    return templates, examples


def fields(lines):
    """Return the rows of the field tables as (name, value) pairs, in order."""
    rows = []
    for line in lines:
        match = ROW.match(line)
        if match and match[1] not in {"Field", "---"}:
            rows.append((match[1], match[2]))
    return rows


def fixed_lines(template):
    return [line for line in template if line.strip() and not PLACEHOLDER.search(line)]


def records():
    loaded = (findings.load_record(path) for path in VALID.glob("*.json"))
    return {record["id"]: record for record in loaded}


def identity(revision):
    return f"`{revision['name']}` {revision['version']} at `{revision['revision']}`"


def flag(value):
    return "true" if value else "false"


def expected_values(record):
    """Return the value of each traceable field for a record."""
    observation = next(o for o in record["observations"] if o["kind"] == "probe-check")
    revisions = observation["revisions"]
    case = observation["check_id"].split("/")[0]
    domain = case.split(".")[0]
    discussion = [i["url"] for i in record["issues"] if i["role"] == "discussion"]
    return {
        "Finding": record["id"],
        "Implementation": identity(record["implementation"]),
        "Adapter": identity(revisions["adapter"]),
        "TestLab": f"`{revisions['testlab']}`",
        "Probe": f"`{revisions['probe']}`",
        "Corpus": f"`{revisions['corpus']}`",
        "Check": f"`{observation['check_id']}`",
        "Definition digest": f"`{observation['digest']}`",
        "Case": f"https://github.com/OpenTLV/opentlv-corpus/blob/{revisions['corpus']}/{domain}/cases/{case}.json",
        "Observed": f"`{json.dumps(observation['observation'])}`",
        "Probe result": (
            f"execution `{observation['execution']}`, verdict `{observation['verdict']}`, "
            f"`undeclared_limit` {flag(observation['undeclared_limit'])}, "
            f"`support_conflict` {flag(observation['support_conflict'])}, "
            f"exit code {observation['exit_code']}"
        ),
        "Report": f"`{observation['evidence']['report']}`",
        "Run": observation["evidence"].get("run", "None"),
        "Classification": f"{CLASS[record['class']]}, owned by {OWNER[record['owner']]}",
        "Discussion": discussion[0],
        "Security review": f"no security impact, {record['security_review']['date']}",
    }


def reported_seq(record, url):
    return next(e["seq"] for e in record["history"] if e["event"] == "reported" and e["reference"] == url)


TEMPLATE_BLOCKS, EXAMPLES = blocks()
RECORDS = records()


class Templates(unittest.TestCase):
    def test_every_template_is_defined(self):
        self.assertEqual(set(TEMPLATE_BLOCKS), TEMPLATES)

    def test_placeholders_stay_on_one_line(self):
        for name, template in TEMPLATE_BLOCKS.items():
            for number, line in enumerate(template, 1):
                with self.subTest(template=name, line=number):
                    self.assertNotRegex(PLACEHOLDER.sub("", line), "[<>]")

    def test_every_template_has_a_finding_field(self):
        for name, template in TEMPLATE_BLOCKS.items():
            with self.subTest(name):
                self.assertIn("Finding", [field for field, _ in fields(template)])

    def test_templates_mention_nobody(self):
        for name, template in TEMPLATE_BLOCKS.items():
            with self.subTest(name):
                self.assertNotRegex("\n".join(template), MENTION)


class Examples(unittest.TestCase):
    def test_every_template_has_an_example(self):
        self.assertEqual({name for name, _, _ in EXAMPLES}, TEMPLATES)

    def test_reports_cover_an_external_library_and_testlab(self):
        owners = {RECORDS[finding]["owner"] for name, finding, _ in EXAMPLES if name == "report"}
        self.assertLessEqual({"library", "adapter"}, owners)

    def test_examples_keep_the_fixed_lines_in_order(self):
        for name, finding, body in EXAMPLES:
            with self.subTest(example=name, finding=finding):
                remaining = iter(body)
                for line in fixed_lines(TEMPLATE_BLOCKS[name]):
                    self.assertIn(line, remaining, f"missing or out of order: {line!r}")

    def test_examples_keep_the_fields_in_order(self):
        for name, finding, body in EXAMPLES:
            with self.subTest(example=name, finding=finding):
                expected = [field for field, _ in fields(TEMPLATE_BLOCKS[name])]
                self.assertEqual([field for field, _ in fields(body)], expected)

    def test_examples_fill_in_every_field(self):
        for name, finding, body in EXAMPLES:
            for field, value in fields(body):
                with self.subTest(example=name, finding=finding, field=field):
                    self.assertTrue(value.strip())
                    self.assertNotRegex(value, PLACEHOLDER)

    def test_examples_mention_nobody(self):
        for name, finding, body in EXAMPLES:
            with self.subTest(example=name, finding=finding):
                self.assertNotRegex("\n".join(body), MENTION)

    def test_reproductions_and_reports_trace_to_their_record(self):
        for name, finding, body in EXAMPLES:
            if name == "correction":
                continue
            record = RECORDS[finding]
            values = expected_values(record)
            for field, value in fields(body):
                with self.subTest(example=name, finding=finding, field=field):
                    if field in FREE:
                        continue
                    self.assertIn(field, values, "field has no traceable value")
                    self.assertEqual(value, values[field])

    def test_reports_are_for_reportable_findings(self):
        for name, finding, _ in EXAMPLES:
            if name == "report":
                with self.subTest(finding):
                    self.assertIn(RECORDS[finding]["class"], findings.REPORTABLE)
                    self.assertIsNotNone(RECORDS[finding]["owner"])

    def test_corrections_trace_to_their_record(self):
        corrections = [(finding, body) for name, finding, body in EXAMPLES if name == "correction"]
        self.assertTrue(corrections)
        for finding, body in corrections:
            with self.subTest(finding):
                record = RECORDS[finding]
                values = dict(fields(body))
                self.assertEqual(set(values), {"Finding", "Report corrected", "Registry event", "Now reported at"})
                self.assertEqual(values["Finding"], record["id"])
                reports = [i["url"] for i in record["issues"] if i["role"] == "report"]
                corrected = values["Report corrected"]
                self.assertIn(corrected, reports)

                event = EVENT.match(values["Registry event"])
                self.assertIsNotNone(event, values["Registry event"])
                kind, seq, date = event[1], int(event[2]), event[3]
                self.assertLessEqual(seq, len(record["history"]))
                entry = record["history"][seq - 1]
                self.assertEqual((entry["seq"], entry["event"], entry["date"]), (seq, kind, date))
                self.assertGreater(seq, reported_seq(record, corrected))

                now = values["Now reported at"]
                if now != "None":
                    self.assertIn(now, reports)
                    self.assertNotEqual(now, corrected)
                    self.assertGreater(reported_seq(record, now), seq)


class CorrectionSequence(unittest.TestCase):
    def rerouted(self):
        return copy.deepcopy(RECORDS["TL-2026-905"])

    def codes(self, record):
        return {problem.code for problem in findings.record_problems(record, SCHEMA)}

    def test_rerouted_report_keeps_both_reports(self):
        record = self.rerouted()
        self.assertEqual(self.codes(record), set())
        events = [entry["event"] for entry in record["history"]]
        self.assertEqual(events, ["recorded", "reported", "reclassified", "updated", "reopened", "reported", "fixed"])
        self.assertEqual(len([i for i in record["issues"] if i["role"] == "report"]), 2)

    def test_earlier_report_cannot_be_dropped(self):
        record = self.rerouted()
        record["issues"] = [i for i in record["issues"] if i["url"] != "https://example.org/example-tlv/issues/2"]
        self.assertIn("report-link", self.codes(record))

    def test_new_report_needs_reopening(self):
        record = self.rerouted()
        record["history"] = [e for e in record["history"] if e["event"] != "reopened"]
        for seq, entry in enumerate(record["history"], 1):
            entry["seq"] = seq
        self.assertIn("history-transition", self.codes(record))


if __name__ == "__main__":
    unittest.main()
