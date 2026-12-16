# SPDX-FileCopyrightText: 2026 Marek Cingel
# SPDX-License-Identifier: MIT

"""Test the Bugs and Findings report with synthetic records.

The report is rendered from the findings registry by scripts/findings.py.
These tests check that the committed reports are current, that each
finding is listed by its class, that the status, Probe results, fixes, and
history are copied from the record, that record text cannot change the
Markdown structure, and that records with problems are never rendered.

Every record here is fictional: example-tlv is not a real library, and the
check IDs, revisions, digests, and URLs identify nothing real.
"""

import copy
import importlib.util
import io
import json
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
import re
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
VALID = ROOT / "tests" / "valid" / "finding-1"
EXAMPLE = ROOT / "tests" / "valid" / "bugs-and-findings.md"

spec = importlib.util.spec_from_file_location("findings", ROOT / "scripts" / "findings.py")
findings = importlib.util.module_from_spec(spec)
spec.loader.exec_module(findings)

CELL = re.compile(r"(?<!\\)\|")
FIXTURES = sorted(VALID.glob("*.json"))


def fixture(name):
    return json.loads((VALID / f"{name}.json").read_bytes())


def fixtures():
    return [(path, findings.load_record(path)) for path in FIXTURES]


def render(entries, output=EXAMPLE):
    return findings.render(entries, output, "`tests/valid/finding-1/`", synthetic=True)


def cells(line):
    """Return the cells of a table row, split on unescaped pipes."""
    return [cell.strip() for cell in CELL.split(line.strip())[1:-1]]


def section(markdown, heading):
    """Return the lines from a heading to the next heading of the same or a higher level."""
    lines = markdown.splitlines()
    level = heading.split(" ")[0]
    start = lines.index(heading) + 1
    end = next((i for i in range(start, len(lines))
                if lines[i].startswith("#") and len(lines[i].split(" ")[0]) <= len(level)), len(lines))
    return lines[start:end]


def rows(lines):
    """Return the body rows of the first table in lines, without its header and delimiter rows."""
    start = next((i for i, line in enumerate(lines) if line.startswith("| ")), len(lines))
    end = next((i for i in range(start, len(lines)) if not lines[i].startswith("| ")), len(lines))
    return [cells(line) for line in lines[start + 2:end]]


def fields(markdown, finding):
    return dict(rows(section(markdown, f"### {finding}")))


def subsection(markdown, finding, part):
    lines = section(markdown, f"### {finding}")
    start = lines.index(f"#### {part}") + 1
    end = next((i for i in range(start, len(lines)) if lines[i].startswith("#### ")), len(lines))
    return lines[start:end]


class Registry:
    """A temporary registry directory with records written as TL-2026-NNN.json."""

    def __init__(self, test, records):
        directory = tempfile.TemporaryDirectory()
        test.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "findings"
        self.path.mkdir()
        self.output = Path(directory.name) / "docs" / "report.md"
        self.output.parent.mkdir()
        for number, record in enumerate(records, 1):
            record = copy.deepcopy(record)
            record["id"] = f"TL-2026-{number:03d}"
            (self.path / f"{record['id']}.json").write_text(json.dumps(record, indent=2), encoding="utf-8")

    def run(self, *options):
        stdout, stderr = io.StringIO(), io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            code = findings.main(["report", "--registry", str(self.path), "--output", str(self.output), *options])
        return code, stdout.getvalue(), stderr.getvalue()


class CommittedReports(unittest.TestCase):
    def test_registry_report_is_current(self):
        stderr = io.StringIO()
        with redirect_stdout(io.StringIO()), redirect_stderr(stderr):
            self.assertEqual(findings.main(["report", "--check"]), 0, stderr.getvalue())

    def test_synthetic_example_is_current(self):
        stderr = io.StringIO()
        with redirect_stdout(io.StringIO()), redirect_stderr(stderr):
            code = findings.main(["report", "--fixtures", "--registry", str(VALID), "--output", str(EXAMPLE),
                                  "--check"])
        self.assertEqual(code, 0, stderr.getvalue())

    def test_example_covers_every_fixture(self):
        markdown = EXAMPLE.read_text(encoding="utf-8")
        for _, record in fixtures():
            with self.subTest(record["id"]):
                self.assertIn(f"### {record['id']}", markdown)


class Sections(unittest.TestCase):
    def setUp(self):
        self.entries = fixtures()
        self.markdown = render(self.entries)

    def test_every_class_has_one_section(self):
        self.assertEqual(sorted(klass for _, klass, _ in findings.SECTIONS), sorted(findings.CLASS_LABELS))

    def test_report_distinguishes_the_requested_categories(self):
        headings = [line for line in self.markdown.splitlines() if line.startswith("## ")]
        for heading in ("Observations", "Confirmed defects", "Limitations", "Unresolved findings"):
            with self.subTest(heading):
                self.assertIn(f"## {heading}", headings)

    def test_each_finding_is_listed_in_the_section_of_its_class(self):
        for heading, klass, _ in findings.SECTIONS:
            listed = [row[0] for row in rows(section(self.markdown, f"## {heading}"))]
            expected = sorted(r["id"] for _, r in self.entries if r["class"] == klass)
            with self.subTest(heading):
                self.assertEqual(listed, [f"[{i}](#{i.lower()})" for i in expected])

    def test_summary_counts_each_class_and_status(self):
        table = rows(section(self.markdown, "## Summary"))
        statuses = findings.STATUSES
        for row, (heading, klass, _) in zip(table, findings.SECTIONS):
            with self.subTest(heading):
                expected = [sum(1 for _, r in self.entries if r["class"] == klass and r["status"] == s)
                            for s in statuses]
                self.assertEqual(row[1:], [*map(str, expected), str(sum(expected))])
        self.assertEqual(table[-1], ["All", "1", "1", "2", "1", "5"])

    def test_findings_are_ordered_by_id(self):
        order = [line[4:] for line in self.markdown.splitlines() if line.startswith("### ")]
        self.assertEqual(order, sorted(r["id"] for _, r in self.entries))
        self.assertEqual(render(list(reversed(self.entries))), self.markdown)


class CopiedValues(unittest.TestCase):
    """Every status, Probe result, fix, and event comes from the record."""

    def setUp(self):
        self.entries = fixtures()
        self.markdown = render(self.entries)

    def test_status_class_and_owner(self):
        for _, record in self.entries:
            with self.subTest(record["id"]):
                values = fields(self.markdown, record["id"])
                self.assertEqual(values["Status"], record["status"].capitalize())
                self.assertEqual(values["Class"], findings.CLASS_LABELS[record["class"]])
                self.assertEqual(values["Owner"], findings.OWNER_LABELS[record["owner"]])
                self.assertEqual(values["Implementation"], findings.identity(record["implementation"]))

    def test_probe_results_are_copied_unchanged(self):
        for _, record in self.entries:
            table = rows(subsection(self.markdown, record["id"], "Observations"))
            self.assertEqual(len(table), len(record["observations"]))
            for row, observation in zip(table, record["observations"]):
                if observation["kind"] != "probe-check":
                    continue
                with self.subTest(record["id"], check=observation["check_id"]):
                    self.assertIn(f"`{observation['check_id']}`", row[2])
                    self.assertIn(f"`{observation['digest']}`", row[2])
                    self.assertTrue(row[3].startswith(
                        f"execution `{observation['execution']}`, verdict `{observation['verdict']}`"))
                    self.assertTrue(row[3].endswith(f"exit code {observation['exit_code']}"))
                    for flag in ("undeclared_limit", "support_conflict"):
                        self.assertEqual(f"`{flag}`" in row[3], observation[flag])
                    canonical = observation["observation"]
                    self.assertEqual(row[4], "None" if canonical is None else f"`{json.dumps(canonical)}`")

    def test_verdict_is_not_derived_from_the_observation(self):
        record = fixture("confirmed-defect-fixed")
        record["observations"][0]["observation"] = {"outcome": "accept", "elements": []}
        self.assertEqual(findings.record_problems(record, findings.validator()), [])
        row = rows(subsection(render([(VALID / "x.json", record)]), record["id"], "Observations"))[0]
        self.assertIn("verdict `fail`", row[3])

        record["observations"][0]["verdict"] = "pass"
        row = rows(subsection(render([(VALID / "x.json", record)]), record["id"], "Observations"))[0]
        self.assertIn("verdict `pass`", row[3])

    def test_fix_history(self):
        for _, record in self.entries:
            with self.subTest(record["id"]):
                lines = subsection(self.markdown, record["id"], "Fixes")
                if not record["fixes"]:
                    self.assertIn("No fix is recorded.", lines)
                    continue
                table = rows(lines)
                self.assertEqual([(row[0], row[1]) for row in table],
                                 [(fix["date"], f"<{fix['change']}>") for fix in record["fixes"]])
                for row, fix in zip(table, record["fixes"]):
                    for observation in fix["regression"]:
                        self.assertIn(f"`{observation['check_id']}` with verdict `{observation['verdict']}`", row[2])
                        self.assertIn(findings.identity(observation["revisions"]["implementation"]), row[2])

    def test_history_keeps_every_event_in_order(self):
        for _, record in self.entries:
            with self.subTest(record["id"]):
                table = rows(subsection(self.markdown, record["id"], "History"))
                self.assertEqual([(row[0], row[1], row[2]) for row in table],
                                 [(str(e["seq"]), e["date"], f"`{e['event']}`") for e in record["history"]])
                fixes = iter(record["fixes"])
                for row, event in zip(table, record["history"]):
                    status = findings.EVENT_STATUS[event["event"]]
                    if status is None:
                        self.assertNotIn("Status:", row[4])
                    else:
                        self.assertIn(f"Status: {status.capitalize()}", row[4])
                    if event["event"] == "reported":
                        self.assertIn(f"<{event['reference']}>", row[4])
                    if event["event"] == "fixed":
                        self.assertIn(f"Fix: <{next(fixes)['change']}>", row[4])
                    if "class" in event:
                        self.assertIn(f"Class: {findings.CLASS_LABELS[event['class']]}", row[4])

    def test_rerouted_finding_keeps_both_reports(self):
        values = fields(self.markdown, "TL-2026-905")
        self.assertEqual(values["Reports"], "<https://example.org/example-tlv/issues/2>, "
                                            "<https://github.com/OpenTLV/opentlv-testlab/issues/900006>")
        events = [row[2] for row in rows(subsection(self.markdown, "TL-2026-905", "History"))]
        self.assertEqual(events.count("`reported`"), 2)

    def test_record_link_is_relative_to_the_report(self):
        values = fields(self.markdown, "TL-2026-901")
        self.assertEqual(values["Record"], "[confirmed-defect-fixed.json](finding-1/confirmed-defect-fixed.json)")


class Escaping(unittest.TestCase):
    """Record text is shown literally and cannot change the table structure."""

    def hostile(self):
        record = fixture("confirmed-defect-fixed")
        record["title"] = "a | *b* _c_ `d` <b>e</b> &amp; ~~f~~ $g$ [h](i) \\"
        record["rationale"] = "One\n\n# Two\n- three | four\nSee https://example.org/x \x00 end"
        record["basis"] = ['https://example.org/a|b<c>d`e"f{g}h^i\\j']
        record["observations"][0]["observation"] = {"reason": "a|b`c``d"}
        record["history"][0]["reason"] = "``` fence"
        self.assertEqual(findings.record_problems(record, findings.validator()), [])
        return record

    def test_hostile_text(self):
        record = self.hostile()
        markdown = render([(VALID / "hostile.json", record)])
        values = fields(markdown, record["id"])
        self.assertEqual(values["Title"], r"a \| \*b\* \_c\_ \`d\` \<b\>e\</b\> \&amp; \~\~f\~\~ \$g\$ \[h\](i) \\")
        self.assertEqual(values["Rationale"], "One # Two - three \\| four See https\\://example.org/x � end")
        self.assertEqual(values["Basis"], "<https://example.org/a%7Cb%3Cc%3Ed%60e%22f%7Bg%7Dh%5Ei%5Cj>")
        observation = rows(subsection(markdown, record["id"], "Observations"))[0]
        self.assertEqual(observation[4], '```{"reason": "a\\|b`c``d"}```')
        history = rows(subsection(markdown, record["id"], "History"))[0]
        self.assertEqual(history[5], r"\`\`\` fence")

    def test_rows_keep_their_cells(self):
        markdown = render([(VALID / "hostile.json", self.hostile())])
        tables = [block.splitlines() for block in markdown.split("\n\n") if block.startswith("| ")]
        self.assertEqual(len(tables), 6)
        for table in tables:
            width = len(cells(table[0]))
            for line in table:
                with self.subTest(line=line[:40]):
                    self.assertEqual(len(cells(line)), width)

    def test_code_span_with_leading_backtick(self):
        self.assertEqual(findings.code("`a"), "`` `a ``")
        self.assertEqual(findings.code("a|b"), r"`a\|b`")


class Rendering(unittest.TestCase):
    def test_empty_registry(self):
        registry = Registry(self, [])
        self.assertEqual(registry.run()[0], 0)
        markdown = registry.output.read_text(encoding="utf-8")
        self.assertEqual(rows(section(markdown, "## Summary"))[-1], ["All", "0", "0", "0", "0", "0"])
        for heading, _, _ in findings.SECTIONS:
            with self.subTest(heading):
                self.assertIn("None.", section(markdown, f"## {heading}"))

    def test_missing_registry_is_empty(self):
        registry = Registry(self, [])
        registry.path.rmdir()
        self.assertEqual(registry.run()[0], 0)
        self.assertIn("## Findings\n\nNone.\n", registry.output.read_text(encoding="utf-8"))

    def test_registry_report(self):
        registry = Registry(self, [fixture("unsupported-capability-closed"), fixture("confirmed-defect-fixed")])
        code, stdout, _ = registry.run()
        self.assertEqual(code, 0)
        self.assertIn("2 finding(s)", stdout)
        content = registry.output.read_bytes()
        self.assertNotIn(b"\r", content)
        markdown = content.decode("utf-8")
        self.assertNotIn("synthetic fixtures", markdown)
        self.assertEqual(fields(markdown, "TL-2026-001")["Record"], "[TL-2026-001.json](../findings/TL-2026-001.json)")
        self.assertEqual(fields(markdown, "TL-2026-002")["Status"], "Fixed")
        self.assertEqual(registry.run("--check")[0], 0)

    def test_check_finds_a_stale_report(self):
        registry = Registry(self, [fixture("confirmed-defect-fixed")])
        code, _, stderr = registry.run("--check")
        self.assertEqual(code, 1)
        self.assertIn("report-stale", stderr)
        self.assertFalse(registry.output.exists())

        registry.run()
        record_path = registry.path / "TL-2026-001.json"
        record = json.loads(record_path.read_bytes())
        record["status"] = "open"
        record["history"].append({"seq": 4, "date": "2026-12-20", "event": "reopened", "actor": "marekcingel",
                                  "reason": "The check fails again at a later revision."})
        record_path.write_text(json.dumps(record), encoding="utf-8")
        code, _, stderr = registry.run("--check")
        self.assertEqual(code, 1)
        self.assertIn("report-stale", stderr)

    def test_records_with_problems_are_never_rendered(self):
        cases = {
            "unreviewed": lambda r: r["security_review"].update(outcome="potential-impact"),
            "no disclosure approval": lambda r: r.pop("disclosure"),
            "status that the history does not give": lambda r: r.update(status="closed"),
            "fix without a fixed event": lambda r: r["fixes"].append(copy.deepcopy(r["fixes"][0])),
        }
        for name, mutate in cases.items():
            with self.subTest(name):
                record = fixture("confirmed-defect-fixed")
                mutate(record)
                registry = Registry(self, [record])
                code, _, stderr = registry.run()
                self.assertEqual(code, 1)
                self.assertIn("not rendered", stderr)
                self.assertFalse(registry.output.exists())

    def test_fixtures_with_problems_are_never_rendered(self):
        with tempfile.TemporaryDirectory() as directory:
            record = fixture("confirmed-defect-fixed")
            record["security_review"]["outcome"] = "confirmed-vulnerability"
            (Path(directory) / "bad.json").write_text(json.dumps(record), encoding="utf-8")
            output = Path(directory) / "report.md"
            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                code = findings.main(["report", "--fixtures", "--registry", directory, "--output", str(output)])
            self.assertEqual(code, 1)
            self.assertFalse(output.exists())

    def test_registry_rules_apply_without_fixtures(self):
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            code = findings.main(["report", "--registry", str(VALID), "--output", str(EXAMPLE), "--check"])
        self.assertEqual(code, 1)


if __name__ == "__main__":
    unittest.main()
