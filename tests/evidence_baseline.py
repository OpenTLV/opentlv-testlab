# SPDX-FileCopyrightText: 2026 Marek Cingel
# SPDX-License-Identifier: MIT

"""Reconcile the recorded pre-migration checks with two Corpus snapshots.

The check reads the case files directly and needs no Probe, so it works with
the numbered and the release-scoped Corpus layout. It confirms the recorded
definition digests, separates changed identities from changed meaning, and
lists added checks. It evaluates no adapter and copies no verdict or
known-defect declaration.
"""

import argparse
from collections import Counter
import csv
import hashlib
import json
from pathlib import Path
import re


BASELINE = Path(__file__).resolve().parents[1] / "docs/evidence/pre-migration/checks.tsv"
NUMBERED = re.compile(r"^(urn:opentlv:corpus:(?:schema|standard):[a-z-]+):\d+$")


def require(condition, message):
    if not condition:
        raise SystemExit(message)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def load(corpus):
    """Return the digest, request and definition without identity numbers of every active conformance check."""
    log = json.loads((corpus / "lifecycle.json").read_bytes())
    require(all(event["event"] == "revise" for event in log["events"]),
            f"{corpus}: only revise events are supported, review the lifecycle states")
    checks = {}
    paths = sorted((corpus / "fixed/cases").rglob("*.json"))
    require(paths, f"{corpus}: no Fixed cases")
    for path in paths:
        case = json.loads(path.read_bytes())
        definition = {key: case[key] for key in ("schema", "id", "normative")}
        digest = "sha256:" + hashlib.sha256(canonical(definition)).hexdigest()
        definition["schema"] = NUMBERED.sub(r"\1", definition["schema"])
        standard = definition["normative"]["standard"]
        standard["ref"] = NUMBERED.sub(r"\1", standard["ref"])
        for assertion in case["normative"]["assertions"]:
            request = assertion["request"]
            checks[f"{case['id']}/{assertion['key']}"] = (
                digest, (request["operation"], request["strictness"], request["view"]), canonical(definition))
    return checks


def reviewed_transitions(corpus):
    events = json.loads((corpus / "lifecycle.json").read_bytes())["events"]
    return {(event["case"], event["digest"], event["revised_digest"])
            for event in events if event["reason"] == "migration"}


def inspect_report(rows, column, path):
    session, = json.loads(path.read_bytes())["implementations"]
    reported = {check["check_id"]: check for check in session["checks"]}
    # A smoke column also states which checks outside the smoke scope are eligible.
    recorded = {row["check_id"]: row for row in rows if row[column] not in ("eligible", "excluded")}
    require(reported.keys() == recorded.keys(), f"{path}: other checks than recorded in {column}")
    for check_id, row in recorded.items():
        check = reported[check_id]
        require(check["digest"] == row["baseline_digest"], f"{path}: other definition of {check_id}")
        require(check["verdict"] == row[column], f"{path}: other verdict for {check_id}")
    print(f"{column}: {len(reported)} checks match {path.as_posix()}, {dict(Counter(row[column] for row in rows))}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline-corpus", required=True, type=Path, help="Corpus checkout of the baseline pin")
    parser.add_argument("--corpus", required=True, type=Path, help="release-scoped Corpus checkout")
    parser.add_argument("--report", nargs=2, action="append", default=[], metavar=("COLUMN", "PATH"),
                        help="compare a Probe report of the baseline with a recorded column")
    parser.add_argument("--list-added", action="store_true", help="print the identity of every added check")
    args = parser.parse_args()
    with BASELINE.open(encoding="utf-8", newline="") as file:
        rows = list(csv.DictReader(file, delimiter="\t"))
    recorded = {row["check_id"]: row for row in rows}
    require(len(recorded) == len(rows), "Duplicate check in the baseline")

    old, new = load(args.baseline_corpus), load(args.corpus)
    require({check_id: check[0] for check_id, check in old.items()}
            == {check_id: row["baseline_digest"] for check_id, row in recorded.items()},
            "The baseline snapshot differs from the recorded checks and digests")
    transitions = reviewed_transitions(args.corpus)
    removed = sorted(old.keys() - new.keys())
    added = sorted(new.keys() - old.keys())
    changed, unreviewed, representation = [], [], 0
    for check_id in sorted(old.keys() & new.keys()):
        if old[check_id][2] != new[check_id][2]:
            changed.append(check_id)
            continue
        row = recorded[check_id]
        transition = (check_id.split("/")[0], row["baseline_digest"], row["migrated_digest"])
        if new[check_id][0] != row["migrated_digest"] or transition not in transitions:
            unreviewed.append(check_id)
        else:
            representation += 1
    print(f"Baseline {len(old)}, new snapshot {len(new)}")
    print(f"Retained with only a reviewed identity change: {representation}")
    for name, checks in (("Changed meaning", changed), ("Digest without the recorded review", unreviewed),
                         ("Removed", removed)):
        print(f"{name}: {len(checks)}", *checks)
    print(f"Added: {len(added)}")
    for request, count in sorted(Counter(new[check_id][1] for check_id in added).items()):
        print(f"  {' '.join(request)}: {count}")
    if args.list_added:
        for check_id in added:
            print(check_id, *new[check_id][1], new[check_id][0], sep="\t")
    for column, path in args.report:
        require(rows and column in rows[0], f"Unknown column {column}")
        inspect_report(rows, column, Path(path))
    require(not (changed or unreviewed or removed), "Review the listed checks before you adopt the snapshot")


if __name__ == "__main__":
    main()
