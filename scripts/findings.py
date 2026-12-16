# SPDX-FileCopyrightText: 2026 Marek Cingel
# SPDX-License-Identifier: MIT

"""Check the findings registry and render the Bugs and Findings report.

The registry holds one JSON record for each disclosed, non-security
finding, findings/<id>.json. The check validates every record against
schemas/finding-1.schema.json and enforces the registry rules that the
schema cannot express: ID allocation, the append-only decision history and
its lifecycle, and the links between the history, issues, fixes, and
observations. The report renders the records that pass the check as
docs/bugs-and-findings.md, and copies every value from them. See
docs/findings-registry.md.

Commands:

    python scripts/findings.py check [--registry DIR]
    python scripts/findings.py report [--check] [--registry DIR] [--output FILE]
    python scripts/findings.py report --fixtures --registry DIR --output FILE [--check]

The script uses the Python standard library and the jsonschema package
from the contributor tool lock. It never contacts GitHub or any other
service, and it never changes a record.
"""

import argparse
from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import sys

from jsonschema import Draft202012Validator


ROOT = Path(__file__).resolve().parents[1]
SCHEMA_PATH = ROOT / "schemas" / "finding-1.schema.json"
REGISTRY_PATH = ROOT / "findings"
REPORT_PATH = ROOT / "docs" / "bugs-and-findings.md"
REGISTRY_GUIDE = ROOT / "docs" / "findings-registry.md"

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


# The report sections, in order: the heading, the class it lists, and what
# the class means. Each finding is listed in the section of its current
# class; its history keeps the earlier classes.
SECTIONS = (
    ("Confirmed defects", "confirmed-defect",
     "Reproduced at exact revisions, and the behavior contradicts the normative evidence. "
     "Reported to the owner after approval."),
    ("Undocumented behavior", "undocumented-behavior",
     "The normative evidence does not determine the result, or the behavior is permitted but neither "
     "declared nor documented, such as an undeclared limit. The owner is asked to document or declare it."),
    ("Limitations", "unsupported-capability",
     "The implementation correctly declares or reports that it does not support a standard, configuration, "
     "or request. Not a defect, never a pass, and never reported."),
    ("Unresolved findings", "insufficient-evidence",
     "Not reproduced, with incomplete revisions or evidence, or with an unresolved normative basis. "
     "Kept open to collect evidence, and never reported."),
    ("Observations", "raw-observation",
     "Recorded but not yet triaged. Never reported."),
)

CLASS_LABELS = {
    "raw-observation": "Raw observation",
    "confirmed-defect": "Confirmed defect",
    "unsupported-capability": "Unsupported capability",
    "undocumented-behavior": "Undocumented behavior",
    "insufficient-evidence": "Insufficient evidence",
}
OWNER_LABELS = {
    "library": "Library",
    "adapter": "Adapter",
    "testlab-configuration": "TestLab configuration",
    "corpus": "Corpus",
    "probe": "Probe",
    None: "Not assigned",
}
STATUSES = ("open", "reported", "fixed", "closed")

HEADER = """<!--
SPDX-FileCopyrightText: 2026 Marek Cingel
SPDX-License-Identifier: MIT
-->

<!-- Generated by scripts/findings.py from the records named below. Do not edit this file. -->"""

# Inline Markdown that text from a record must not start: emphasis, code,
# links, HTML, entities, table cells, strikethrough, and math. The colon of
# a URL scheme is escaped too, so that a URL in text is not linked.
MARKDOWN_SPECIAL = re.compile(r"([\\`*_\[\]<>&|~$]|:(?=//))")
CONTROL = re.compile(r"[\x00-\x1f\x7f]")
# Characters that a URL may not contain unencoded, or that would end an
# autolink or a table cell.
URL_UNSAFE = re.compile(r'[\x00-\x20\x7f"<>\\^`{|}]')


def text(value):
    """Return record text as literal inline Markdown on one line."""
    value = CONTROL.sub("\ufffd", " ".join(value.split()))
    return MARKDOWN_SPECIAL.sub(r"\\\1", value)


def code(value):
    """Return a code span for a table cell."""
    value = CONTROL.sub("\ufffd", " ".join(value.split()))
    fence = "`" * (max((len(run) for run in re.findall("`+", value)), default=0) + 1)
    pad = " " if value.startswith("`") or value.endswith("`") else ""
    return fence + pad + value.replace("|", r"\|") + pad + fence


def link(url):
    """Return an autolink, with the characters that cannot appear in it percent-encoded."""
    return "<" + URL_UNSAFE.sub(lambda match: f"%{ord(match.group()):02X}", url) + ">"


def links(urls):
    return ", ".join(link(url) for url in urls) or "None"


def identity(value):
    return f"{code(value['name'])} {text(value['version'])} at {code(value['revision'])}"


def relative(target, start):
    """Return the POSIX path of target relative to the directory start."""
    try:
        return Path(os.path.relpath(target, start)).as_posix()
    except ValueError:
        return Path(target).resolve().as_posix()


def anchor(record):
    return record["id"].lower()


def table(header, rows):
    lines = ["| " + " | ".join(header) + " |", "|" + " --- |" * len(header)]
    lines += ["| " + " | ".join(row) + " |" for row in rows]
    return "\n".join(lines)


def probe_result(observation):
    result = f"execution {code(observation['execution'])}, verdict {code(observation['verdict'])}"
    for flag in ("undeclared_limit", "support_conflict"):
        if observation[flag]:
            result += f", {code(flag)}"
    return result + f", exit code {observation['exit_code']}"


def evidence(observation):
    parts = []
    if "report" in observation["evidence"]:
        parts.append(f"report {code(observation['evidence']['report'])}")
    if "run" in observation["evidence"]:
        parts.append(f"run {link(observation['evidence']['run'])}")
    return ", ".join(parts)


def observation_row(observation):
    revisions = identity(observation["revisions"]["implementation"])
    if observation["kind"] != "probe-check":
        reference = link(observation["reference"]) if "reference" in observation else "None"
        return [observation["date"], revisions, "Outside Probe", "None", text(observation["description"]),
                reference]
    canonical = observation["observation"]
    return [
        observation["date"],
        revisions,
        f"{code(observation['check_id'])}, definition {code(observation['digest'])}",
        probe_result(observation),
        "None" if canonical is None else code(json.dumps(canonical)),
        evidence(observation),
    ]


def regression(observation):
    at = identity(observation["revisions"]["implementation"])
    if observation["kind"] != "probe-check":
        reference = f", {link(observation['reference'])}" if "reference" in observation else ""
        return f"{text(observation['description'])} at {at}{reference}"
    return f"{code(observation['check_id'])} with verdict {code(observation['verdict'])} at {at}, " \
        f"{evidence(observation)}"


def decision(event, fixes):
    """Return what an event decided, from the event and, for a fix, its fix entry."""
    kind = event["event"]
    parts = []
    status = EVENT_STATUS[kind]
    if status is not None:
        parts.append(f"Status: {status.capitalize()}")
    if "class" in event:
        parts.append(f"Class: {CLASS_LABELS[event['class']]}")
    if "owner" in event:
        parts.append(f"Owner: {OWNER_LABELS[event['owner']]}")
    if kind == "reported":
        parts.append(f"Report: {link(event['reference'])}, approved by {text(event['approver'])}")
    if kind == "fixed":
        parts.append(f"Fix: {link(next(fixes)['change'])}")
    return "; ".join(parts) or "None"


def finding_details(record, path, output):
    issues = record["issues"]
    review = record["security_review"]
    disclosure = record["disclosure"]
    record_link = relative(path, output.parent)
    fields = [
        ("Title", text(record["title"])),
        ("Class", CLASS_LABELS[record["class"]]),
        ("Owner", OWNER_LABELS[record["owner"]]),
        ("Status", record["status"].capitalize()),
        ("Implementation", identity(record["implementation"])),
        ("Rationale", text(record["rationale"])),
        ("Basis", links(record["basis"])),
        ("Security review", f"No security impact, by {text(review['reviewer'])} on {review['date']}: "
                            f"{text(review['rationale'])}"),
        ("Disclosure", f"Approved by {text(disclosure['approver'])} on {disclosure['date']}"),
        ("Discussion", links(i["url"] for i in issues if i["role"] == "discussion")),
        ("Reports", links(i["url"] for i in issues if i["role"] == "report")),
        ("Record", f"[{text(path.name)}]({record_link})"),
    ]
    blocks = [f"### {record['id']}", table(("Field", "Value"), fields)]

    blocks += ["#### Observations", table(
        ("Date", "Implementation", "Check", "Probe result", "Observation", "Evidence"),
        [observation_row(o) for o in record["observations"]])]

    blocks.append("#### Fixes")
    if record["fixes"]:
        blocks.append(table(("Verified", "Change", "Regression evidence"), [
            [fix["date"], link(fix["change"]), "; ".join(regression(o) for o in fix["regression"])]
            for fix in record["fixes"]]))
    else:
        blocks.append("No fix is recorded.")

    fixes = iter(record["fixes"])
    blocks += ["#### History", table(
        ("Seq", "Date", "Event", "Actor", "Decision", "Reason"),
        [[str(e["seq"]), e["date"], code(e["event"]), text(e["actor"]), decision(e, fixes), text(e["reason"])]
         for e in record["history"]])]
    return blocks


def id_key(record):
    _, year, serial = record["id"].split("-")
    return int(year), int(serial)


def render(entries, output, source, synthetic=False):
    """Return the report of [(path, record)] for the file output, as Markdown.

    Every record must pass the record rules. Each value is copied from its
    record, and nothing is evaluated: a Probe result is shown as it was
    recorded, and the status and class are the record's own.
    """
    entries = sorted(entries, key=lambda entry: id_key(entry[1]))
    guide = relative(REGISTRY_GUIDE, output.parent)
    if synthetic:
        intro = (
            f"This example lists the synthetic fixtures in {source}, which follow the record contract of the "
            f"[findings registry]({guide}). They are fictional and report no real defect: `example-tlv` is "
            "not a real library, and the check IDs, revisions, digests, and URLs identify nothing real. "
            "`scripts/findings.py` renders them after they pass the record rules.")
    else:
        intro = (
            f"This report lists every finding of the [findings registry]({guide}), the disclosed, "
            f"non-security findings recorded in {source}. `scripts/findings.py` renders it from the records "
            "after they pass the registry check, and the `findings-report` check fails when the report "
            "differs from them.")
    blocks = [HEADER, "# Bugs and Findings", intro, (
        "Every value is copied from a record. The report never evaluates a Probe result again or changes "
        "one: each execution status, verdict, observation, and exit code is the recorded value. It shows "
        "only what the records hold, which a security review found to have no security impact and an "
        "approver approved for publication.")]

    counts = {klass: {status: 0 for status in STATUSES} for _, klass, _ in SECTIONS}
    for _, record in entries:
        counts[record["class"]][record["status"]] += 1
    rows = []
    for heading, klass, _ in SECTIONS:
        row = [counts[klass][status] for status in STATUSES]
        rows.append([f"[{heading}](#{heading.lower().replace(' ', '-')})", *map(str, row), str(sum(row))])
    totals = [sum(counts[klass][status] for _, klass, _ in SECTIONS) for status in STATUSES]
    rows.append(["All", *map(str, totals), str(sum(totals))])
    blocks += ["## Summary", table(("Section", *(s.capitalize() for s in STATUSES), "Total"), rows)]

    for heading, klass, meaning in SECTIONS:
        blocks += [f"## {heading}", f"Class: {CLASS_LABELS[klass]}. {meaning}"]
        listed = [record for _, record in entries if record["class"] == klass]
        if listed:
            blocks.append(table(("Finding", "Title", "Implementation", "Owner", "Status"), [[
                f"[{r['id']}](#{anchor(r)})", text(r["title"]),
                f"{code(r['implementation']['name'])} {text(r['implementation']['version'])}",
                OWNER_LABELS[r["owner"]], r["status"].capitalize()] for r in listed]))
        else:
            blocks.append("None.")

    blocks.append("## Findings")
    if entries:
        for path, record in entries:
            blocks += finding_details(record, Path(path), output)
    else:
        blocks.append("None.")
    return "\n\n".join(blocks) + "\n"


def report_entries(directory, fixtures):
    """Return ([(path, record)], {name: [Problem]}) for the registry or fixtures in directory."""
    directory = Path(directory)
    if not fixtures:
        found = registry_problems(directory)
        if found or not directory.exists():
            return [], found
        return [(path, load_record(path)) for path in sorted(directory.glob("TL-*.json"))], found
    schema = validator()
    entries, found = [], {}
    for path in sorted(directory.glob("*.json")):
        try:
            record = load_record(path)
        except ValueError as error:
            found[path.name] = [Problem("json", str(error))]
            continue
        problems = record_problems(record, schema)
        if problems:
            found[path.name] = problems
        else:
            entries.append((path, record))
    return entries, found


def report(directory, output, check_only=False, fixtures=False):
    directory, output = Path(directory), Path(output)
    entries, found = report_entries(directory, fixtures)
    for name, problems in found.items():
        for problem in problems:
            print(f"{name}: {problem.code}: {problem.message}", file=sys.stderr)
    if found:
        print(f"{output.name}: not rendered, because the records have problems", file=sys.stderr)
        return 1
    name = relative(directory, ROOT)
    source = f"`{name}/`"
    content = render(entries, output, source, synthetic=fixtures).encode("utf-8")
    command = "python scripts/findings.py report"
    if fixtures or output.resolve() != REPORT_PATH or directory.resolve() != REGISTRY_PATH:
        command += (" --fixtures" if fixtures else "") + f" --registry {name} --output {relative(output, ROOT)}"
    if check_only:
        if not output.is_file() or output.read_bytes() != content:
            print(f"{output.name}: report-stale: the report differs from the records; run {command}",
                  file=sys.stderr)
            return 1
        print(f"Bugs and Findings report: {len(entries)} finding(s), up to date")
        return 0
    output.write_bytes(content)
    print(f"Bugs and Findings report: {len(entries)} finding(s) written to {output.name}")
    return 0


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
    command = commands.add_parser("report", help="render the Bugs and Findings report from the records")
    command.add_argument("--registry", type=Path, default=REGISTRY_PATH,
                         help="the registry directory (default: findings/)")
    command.add_argument("--output", type=Path, default=REPORT_PATH,
                         help="the report file (default: docs/bugs-and-findings.md)")
    command.add_argument("--check", action="store_true",
                         help="change nothing, and fail if the report differs from the records")
    command.add_argument("--fixtures", action="store_true",
                         help="render synthetic fixtures: every *.json file of --registry that passes the "
                              "record rules, without the registry rules for IDs and file names")
    arguments = parser.parse_args(argv)
    if arguments.command == "report":
        return report(arguments.registry, arguments.output, arguments.check, arguments.fixtures)
    return check(arguments.registry)


if __name__ == "__main__":
    sys.exit(main())
