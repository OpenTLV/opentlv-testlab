# SPDX-FileCopyrightText: 2026 Marek Cingel
# SPDX-License-Identifier: MIT

"""Test that a baseline report is accepted only as the run that it records.

The tests use the retained reports. The release Reader has no report in the
repository, so only its rejections are tested here. No Probe is needed.
"""

import csv
import itertools
import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))

import evidence_baseline  # noqa: E402


EVIDENCE = evidence_baseline.BASELINE.parents[1]
RETAINED = {
    "candidate_reader": EVIDENCE / "fixed-candidate/reader-report.json",
    "candidate_cursor": EVIDENCE / "fixed-candidate/cursor-report.json",
    "tlv_rs_linux": EVIDENCE / "tlv-rs/linux-x64.json",
    "tlv_rs_windows": EVIDENCE / "tlv-rs/windows-x64.json",
}


class BaselineReports(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with evidence_baseline.BASELINE.open(encoding="utf-8", newline="") as file:
            cls.rows = list(csv.DictReader(file, delimiter="\t"))

    def inspect(self, column, path, original=True):
        evidence_baseline.inspect_report(self.rows, column, path, original)

    def rejects(self, message, *args):
        with self.assertRaises(SystemExit) as raised:
            self.inspect(*args)
        self.assertRegex(str(raised.exception), message)

    def changed(self, column, change):
        report = json.loads(RETAINED[column].read_bytes())
        change(report)
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        path = Path(scratch.name) / "report.json"
        path.write_text(json.dumps(report), encoding="utf-8")
        return path

    def test_retained_reports_are_the_recorded_ones(self):
        for (column, path), original in itertools.product(RETAINED.items(), (True, False)):
            with self.subTest(column=column, original=original):
                self.inspect(column, path, original)

    def test_equal_check_records_do_not_identify_a_report(self):
        # The swapped pairs have the same check IDs, digests and verdicts.
        for one, other in (("candidate_reader", "candidate_cursor"), ("tlv_rs_linux", "tlv_rs_windows"),
                           ("opentlv_0_2_0_reader", "candidate_reader"), ("opentlv_0_2_0_reader", "candidate_cursor")):
            self.assertEqual([row[one] for row in self.rows], [row[other] for row in self.rows])
            for column, source in ((one, other), (other, one)):
                for original in (True, False):
                    if source in RETAINED:
                        with self.subTest(column=column, source=source, original=original):
                            self.rejects("other adapter|other implementation|no report from platform",
                                         column, RETAINED[source], original)

    def test_an_original_report_keeps_its_bytes(self):
        path = self.changed("candidate_reader", lambda report: None)
        self.rejects("not the recorded report", "candidate_reader", path)
        self.inspect("candidate_reader", path, False)

    def test_changed_records_are_rejected(self):
        def checks(report):
            return report["implementations"][0]["checks"]

        cases = {
            "other checks": lambda report: checks(report).pop(),
            "repeated check": lambda report: checks(report).append(checks(report)[0]),
            "other verdict": lambda report: checks(report)[0].update(verdict="fail"),
            "other definition": lambda report: checks(report)[0].update(digest="sha256:" + "0" * 64),
            "other Corpus snapshot": lambda report: report["corpus"]["files"][0].update(sha256="0" * 64),
            "other report schema": lambda report: report.update(schema="urn:opentlv:probe:schema:report:5"),
        }
        for message, change in cases.items():
            with self.subTest(message=message):
                self.rejects(message, "tlv_rs_linux", self.changed("tlv_rs_linux", change), False)

    def test_a_run_without_a_retained_report_has_no_original(self):
        def go_tlv(report):
            entry, = (e for e in json.loads(evidence_baseline.REPORTS.read_bytes())["reports"]
                      if e["column"] == "go_tlv_smoke")
            report["implementations"][0].update(adapter=entry["adapter"], implementation=entry["implementation"])

        self.rejects("no retained report", "go_tlv_smoke", self.changed("tlv_rs_linux", go_tlv))

    def test_unknown_columns_are_rejected(self):
        for column in ("unknown", "check_id"):
            self.rejects("Unknown column", column, RETAINED["tlv_rs_linux"])


if __name__ == "__main__":
    unittest.main()
