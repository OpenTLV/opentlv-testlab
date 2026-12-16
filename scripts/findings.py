# SPDX-FileCopyrightText: 2026 Marek Cingel
# SPDX-License-Identifier: MIT

"""Check the findings registry.

The registry holds one JSON record for each disclosed, non-security
finding, findings/<id>.json. This contributor check validates every record
against schemas/finding-1.schema.json and enforces the registry rules that
the schema cannot express: ID allocation, the append-only decision history
and its lifecycle, and the links between the history, issues, fixes, and
observations. See docs/findings-registry.md.

Command:

    python scripts/findings.py check [--registry DIR]

The script uses the Python standard library and the jsonschema package
from the contributor tool lock. It never contacts GitHub or any other
service, and it never changes a record.
"""

import argparse
from dataclasses import dataclass
import json
from pathlib import Path
import re
import sys

from jsonschema import Draft202012Validator


ROOT = Path(__file__).resolve().parents[1]
SCHEMA_PATH = ROOT / "schemas" / "finding-1.schema.json"
REGISTRY_PATH = ROOT / "findings"

RECORD_FILE = re.compile(r"TL-([0-9]{4})-([0-9]{3,})\.json")

# The status that each event sets; None keeps the current status.
EVENT_STATUS = {
    "recorded": "open",
    "reclassified": None,
    "reported": "reported",
    "fixed": "fixed",
    "reopened": "open",
    "closed": "closed",
    "updated": None,
}

# The statuses from which each status-changing event may start.
TRANSITIONS = {
    "reported": {"open"},
    "fixed": {"reported"},
    "reopened": {"reported", "fixed", "closed"},
    "closed": {"open", "reported"},
}

REPORTABLE = {"confirmed-defect", "undocumented-behavior"}
OWNER_OPTIONAL = {"raw-observation", "insufficient-evidence"}


@dataclass(frozen=True)
class Problem:
    """One violation, identified by a stable code."""

    code: str
    message: str


def validator():
    schema = json.loads(SCHEMA_PATH.read_bytes())
    Draft202012Validator.check_schema(schema)
    return Draft202012Validator(schema, format_checker=Draft202012Validator.FORMAT_CHECKER)


def reject_duplicates(pairs):
    keys = [key for key, _ in pairs]
    duplicates = sorted({key for key in keys if keys.count(key) > 1})
    if duplicates:
        raise ValueError(f"duplicate member {duplicates[0]!r}")
    return dict(pairs)


def load_record(path):
    """Return the parsed record, or raise ValueError for unreadable JSON."""
    try:
        text = path.read_bytes().decode("utf-8")
    except UnicodeDecodeError as error:
        raise ValueError(f"not UTF-8: {error}") from None
    try:
        return json.loads(text, object_pairs_hook=reject_duplicates)
    except json.JSONDecodeError as error:
        raise ValueError(f"invalid JSON: {error}") from None


def schema_problems(record, schema=None):
    schema = schema or validator()
    problems = []
    for error in sorted(schema.iter_errors(record), key=lambda e: list(e.absolute_path)):
        location = "/".join(str(part) for part in error.absolute_path) or "(record)"
        problems.append(Problem("schema", f"{location}: {error.message}"))
    return problems


def history_problems(record):
    """Replay the history and compare the derived state with the record."""
    problems = []
    history = record["history"]
    seqs = [event["seq"] for event in history]
    if seqs != list(range(1, len(history) + 1)):
        problems.append(Problem("history-seq", f"seq must run from 1 without gaps, found {seqs}"))
    kinds = [event["event"] for event in history]
    if kinds[0] != "recorded" or "recorded" in kinds[1:]:
        problems.append(Problem("history-first", "the first event, and only the first, must be recorded"))
        return problems
    dates = [event["date"] for event in history]
    if dates != sorted(dates):
        problems.append(Problem("history-date", "event dates must not decrease"))

    state = {"class": None, "owner": None, "status": None}
    reports = []
    for event in history:
        kind, seq = event["event"], event["seq"]
        if kind in ("recorded", "reclassified"):
            changed = {key: event[key] for key in ("class", "owner") if key in event}
            if kind == "reclassified" and all(state[k] == v for k, v in changed.items()):
                problems.append(Problem("history-unchanged", f"event {seq} reclassifies without a change"))
            state.update(changed)
        status = EVENT_STATUS[kind]
        if status is not None:
            if kind != "recorded" and state["status"] not in TRANSITIONS[kind]:
                problems.append(Problem(
                    "history-transition",
                    f"event {seq} ({kind}) cannot follow the status {state['status']}"))
            state["status"] = status
        if kind == "reported":
            reports.append(event["reference"])
        if state["status"] in ("reported", "fixed") and state["class"] not in REPORTABLE:
            problems.append(Problem(
                "history-class",
                f"after event {seq}, a {state['status']} finding has the class {state['class']}, "
                f"which is never reported or fixed"))
        if state["owner"] is None and state["class"] not in OWNER_OPTIONAL:
            problems.append(Problem("history-class", f"after event {seq}, the class {state['class']} needs an owner"))

    for key, value in state.items():
        if record[key] != value:
            problems.append(Problem(
                "state", f"{key} is {record[key]!r}, but the history gives {value!r}"))

    report_urls = [issue["url"] for issue in record["issues"] if issue["role"] == "report"]
    for url in reports:
        if url not in report_urls:
            problems.append(Problem("report-link", f"reported reference {url} is not a report issue"))
    for url in report_urls:
        if url not in reports:
            problems.append(Problem("report-link", f"report issue {url} has no reported event"))

    fixed_dates = [event["date"] for event in history if event["event"] == "fixed"]
    fix_dates = [fix["date"] for fix in record["fixes"]]
    if fixed_dates != fix_dates:
        problems.append(Problem(
            "fix-history",
            f"each fixed event needs one fix of the same date, in order: events {fixed_dates}, fixes {fix_dates}"))
    return problems


def evidence_problems(record):
    problems = []
    name = record["implementation"]["name"]
    observations = record["observations"]
    for index, observation in enumerate(observations):
        if observation["revisions"]["implementation"]["name"] != name:
            problems.append(Problem(
                "implementation", f"observation {index} names another implementation"))
    if not any(o["revisions"]["implementation"] == record["implementation"] for o in observations):
        problems.append(Problem(
            "implementation", "no observation was made at the exact implementation identity of the record"))

    checks = {o["check_id"] for o in observations if o["kind"] == "probe-check"}
    for number, fix in enumerate(record["fixes"]):
        for observation in fix["regression"]:
            if observation["revisions"]["implementation"]["name"] != name:
                problems.append(Problem(
                    "fix-regression", f"fix {number} has regression evidence for another implementation"))
            if observation["kind"] != "probe-check":
                continue
            if observation["verdict"] != "pass":
                problems.append(Problem(
                    "fix-regression",
                    f"fix {number} regression check {observation['check_id']} has the verdict "
                    f"{observation['verdict']}, not pass"))
            if observation["check_id"] not in checks:
                problems.append(Problem(
                    "fix-regression",
                    f"fix {number} regression check {observation['check_id']} is not an observed check"))

    urls = [issue["url"] for issue in record["issues"]]
    for url in sorted({url for url in urls if urls.count(url) > 1}):
        problems.append(Problem("issue-duplicate", f"{url} is listed more than once"))

    reviewed = record["security_review"]["date"]
    disclosed = record["disclosure"]["date"]
    recorded = record["history"][0]["date"]
    if not reviewed <= disclosed <= recorded:
        problems.append(Problem(
            "review-date",
            f"the security review ({reviewed}) must precede the disclosure approval ({disclosed}), "
            f"which must precede the recorded event ({recorded})"))
    return problems


def record_problems(record, schema=None):
    """Return the problems of one record: schema first, then the record rules."""
    problems = schema_problems(record, schema)
    if problems:
        return problems
    return history_problems(record) + evidence_problems(record)


def registry_problems(directory=REGISTRY_PATH):
    """Return {relative path: [Problem]} for every record and registry rule."""
    directory = Path(directory)
    found = {}
    if not directory.exists():
        return found
    schema = validator()
    serials = {}
    for path in sorted(directory.iterdir()):
        name = path.name
        match = RECORD_FILE.fullmatch(name)
        if not path.is_file() or match is None:
            found[name] = [Problem("file-name", "the registry holds only files named TL-YYYY-NNN.json")]
            continue
        serials.setdefault(match.group(1), []).append(int(match.group(2)))
        try:
            record = load_record(path)
        except ValueError as error:
            found[name] = [Problem("json", str(error))]
            continue
        problems = record_problems(record, schema)
        if not problems:
            if record["id"] != path.stem:
                problems.append(Problem("id-file", f"the ID {record['id']} differs from the file name"))
            year = record["history"][0]["date"][:4]
            if match.group(1) != year:
                problems.append(Problem(
                    "id-year", f"the ID year differs from the year of the recorded event, {year}"))
        if problems:
            found[name] = problems

    for year, numbers in sorted(serials.items()):
        numbers = sorted(numbers)
        if numbers != list(range(1, len(numbers) + 1)):
            found.setdefault(f"TL-{year}", []).append(Problem(
                "id-sequence", f"the serials of {year} must run from 001 without gaps, found {numbers}"))
    return found


def check(directory):
    found = registry_problems(directory)
    for name, problems in found.items():
        for problem in problems:
            print(f"{name}: {problem.code}: {problem.message}", file=sys.stderr)
    if found:
        return 1
    count = len(list(Path(directory).glob("TL-*.json"))) if Path(directory).exists() else 0
    print(f"Findings registry: {count} record(s) checked, no problems")
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    commands = parser.add_subparsers(dest="command", required=True)
    command = commands.add_parser("check", help="validate every record and the registry rules")
    command.add_argument("--registry", type=Path, default=REGISTRY_PATH,
                         help="the registry directory (default: findings/)")
    arguments = parser.parse_args(argv)
    return check(arguments.registry)


if __name__ == "__main__":
    sys.exit(main())
