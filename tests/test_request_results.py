# SPDX-FileCopyrightText: 2026 Marek Cingel
# SPDX-License-Identifier: MIT

"""Test the results of each request with small synthetic sessions, without Probe or a Corpus."""

from contextlib import redirect_stderr, redirect_stdout
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

import request_results as results  # noqa: E402

FORMAT = ("urn:example:fixed", "flat")
DECODE, FIRST, LAST, ANY = ((*FORMAT, *request) for request in results.SHOWN)
VALID = (*FORMAT, "lookup", "valid-input", "last")
COUNTS = ("selected", "judged", "pass", "fail", "unsupported", "not_applicable", "error", "known", "unresolved")


def check(key, verdict="pass", status="completed", response=None, disposition=None):
    ref, rules, operation, strictness, view = key
    return {"standard": {"ref": ref, "rules": rules},
            "request": {"operation": operation, "strictness": strictness, "view": view},
            "verdict": verdict, "execution": {"status": status}, "response": response, "disposition": disposition}


def count(checks):
    counts = dict.fromkeys(COUNTS, 0)
    for item in checks:
        counts["selected"] += 1
        counts["judged"] += item["verdict"] in ("pass", "fail")
        counts[item["verdict"].replace("-", "_")] += 1
        if item["disposition"]:
            counts[item["disposition"]] += 1
    return counts


def session(checks, declared=(LAST,)):
    keys = sorted({results.group_key(item) for item in checks})
    groups = []
    for key in keys:
        own = [item for item in checks if results.group_key(item) == key]
        groups.append({"standard": own[0]["standard"], "request": own[0]["request"], "counts": count(own)})
    standards = [{"ref": key[0], "rules": key[1], "request": check(key)["request"]} for key in declared or ()]
    return {"adapter": {"name": "example-adapter", "version": "1"},
            "implementation": {"name": "example", "version": "2", "revision": "abc"},
            "handshake": None if declared is None else {"standards": standards},
            "checks": checks, "counts": count(checks), "groups": groups,
            "not_judged": [{"standard": group["standard"], "request": group["request"]}
                           for group in groups if not group["counts"]["judged"]]}


class RequestResults(unittest.TestCase):
    def outcome(self, key, checks, declared=(LAST,), requests=()):
        found = {name: (counts, text) for name, counts, text in
                 results.session_results(session(checks, declared), requests)}
        return found[key][1]

    def test_a_lookup_only_implementation(self):
        checks = [check(LAST)] * 3 + [check(key, "unsupported", "unsupported") for key in (DECODE, FIRST, ANY)] * 2
        found = {key: (counts["judged"], text) for key, counts, text in results.session_results(session(checks), ())}
        self.assertEqual(list(found), [DECODE, FIRST, LAST, ANY])
        self.assertEqual(found[LAST], (3, "Passed every judged check"))
        self.assertEqual(found[DECODE], (0, "Unsupported: 2 request not declared"))

    def test_zero_judged_checks_keep_their_cause(self):
        limit = {"status": "unsupported", "cause": "limit"}
        for checks, expected in (
                ([check(LAST, "unsupported", "unsupported", limit)], "Unsupported: 1 limit reported by the adapter"),
                ([check(LAST, "unsupported", "unsupported")],
                 "No evidence, no matching configuration: 1 configuration not supported"),
                ([check(LAST, "not-applicable", "not-applicable")], "Not applicable: 1 capability not declared"),
                ([check(LAST, "error", "timeout")] * 2 + [check(LAST, "error", "crashed")],
                 "Error, no judged check: 1 crashed, 2 timeout"),
                ([check(LAST, "error", "timeout"), check(LAST, "unsupported", "unsupported")],
                 "Error, no judged check: 1 configuration not supported, 1 timeout"),
                ([check(LAST, "not-applicable", "not-applicable"), check(LAST, "unsupported", "unsupported")],
                 "No judged check: 1 capability not declared, 1 configuration not supported")):
            with self.subTest(expected=expected):
                self.assertEqual(self.outcome(LAST, checks), expected)

    def test_a_missing_handshake_is_an_error_and_not_missing_support(self):
        self.assertEqual(self.outcome(LAST, [check(LAST, "error", "not-run")], None), "Error, no judged check: 1 not-run")

    def test_an_empty_selection_is_no_evidence(self):
        self.assertEqual(self.outcome(LAST, [check(DECODE)], (DECODE,), [DECODE, LAST]), "No evidence, no matching case")
        self.assertEqual(self.outcome(LAST, [check(DECODE)], (DECODE,), [DECODE]), "Not selected in this run")

    def test_failures_stay_failures(self):
        checks = [check(LAST), check(LAST, "fail", disposition="known"), check(LAST, "fail", disposition="unresolved"),
                  check(LAST, "error", "timeout")]
        self.assertEqual(self.outcome(LAST, checks), "2 failed, 1 of them known; not judged: 1 timeout")

    def test_strict_and_valid_input_results_are_separate(self):
        checks = [check(LAST, "fail", disposition="unresolved"), check(VALID)]
        self.assertEqual(self.outcome(VALID, checks, (LAST, VALID)), "Passed every judged check")
        self.assertEqual(self.outcome(LAST, checks, (LAST, VALID)), "1 failed")

    def test_groups_that_do_not_reconcile_are_rejected(self):
        def judged(value):
            value["groups"][0]["counts"]["judged"] += 1

        def moved(value):
            value["groups"][0]["counts"].update({"pass": 0, "fail": 1})

        def total(value):
            value["counts"]["selected"] += 1

        def hidden(value):
            value["not_judged"].clear()

        def dropped(value):
            value["groups"].pop()

        for change in (judged, moved, total, hidden, dropped):
            with self.subTest(change=change.__name__):
                value = session([check(DECODE, "unsupported", "unsupported"), check(LAST)])
                results.session_results(value, ())
                change(value)
                with self.assertRaises(results.ResultError):
                    results.session_results(value, ())

    def test_the_command_prints_one_row_for_each_request(self):
        report = {"corpus": {"snapshot": {"commit": "c" * 40, "sha256": "d" * 64}},
                  "reproduction": {"platform": "linux"}, "selection": {"cases": [], "requests": [DECODE, LAST]},
                  "implementations": [session([check(DECODE, "unsupported", "unsupported"), check(LAST)])]}
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "report.json"
            path.write_text(json.dumps(report), encoding="utf-8")
            with redirect_stdout(io.StringIO()) as output:
                self.assertEqual(results.main([str(path)]), 0)
            self.assertIn("| decode strict sequence | 1 | 0 | 0 | 0 | 1 | 0 | 0 | Unsupported: 1 request not declared |",
                          output.getvalue())
            self.assertIn("| lookup strict last | 1 | 1 | 1 | 0 | 0 | 0 | 0 | Passed every judged check |",
                          output.getvalue())
            self.assertNotIn("%", output.getvalue())
            report["implementations"][0]["counts"]["pass"] = 7
            path.write_text(json.dumps(report), encoding="utf-8")
            with redirect_stderr(io.StringIO()) as errors:
                self.assertEqual(results.main([str(path)]), 1)
            self.assertIn("do not add up to pass", errors.getvalue())


if __name__ == "__main__":
    unittest.main()
