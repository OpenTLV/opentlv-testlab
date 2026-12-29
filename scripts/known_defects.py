# SPDX-FileCopyrightText: 2026 Marek Cingel
# SPDX-License-Identifier: MIT

"""Check TestLab's known-defect declarations against the findings registry.

known-defects.json is the document of the Probe known-defect declaration
contract that the fixed-e2e run passes to `opentlv-probe run
--known-defects`. Probe validates the document against the contract and
applies it; this check adds TestLab's rules, which Probe cannot know: each
declaration copies one failed Probe check observation of a confirmed
defect in the findings registry exactly, names a pinned implementation, is
reviewed, and is required. See docs/known-defects.md.

Command:

    python scripts/known_defects.py check [--declarations FILE] [--registry DIR] [--pins FILE]

The script uses the Python standard library and scripts/findings.py. It
never evaluates a check, never contacts a service, and never changes a
file.
"""

import argparse
from dataclasses import dataclass
import datetime
import json
from pathlib import Path
import re
import sys

import findings


ROOT = Path(__file__).resolve().parents[1]
DECLARATIONS_PATH = ROOT / "known-defects.json"
PINS_PATH = ROOT / "pins.json"

SCHEMA_PREFIX = "urn:opentlv:probe:schema:known-defects:"
MEMBERS = {"finding", "implementation", "check_id", "digest", "observation", "review", "required",
           "descriptor", "snapshot_sha256"}
IDENTITY_MEMBERS = {"name", "version", "revision"}
REVIEW_MEMBERS = {"status", "reviewers", "date"}
LABEL = re.compile(r"[^\x00-\x1f\x7f]{1,128}")
DATE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")

# The request that the fixed-e2e run judges, in the order of a Probe descriptor.
# The run also selects the strict lookups, which the adapter does not support.
# The pins supply the format.
RUN_REQUEST = ["flat", "decode", "strict", "sequence"]

# The implementations that TestLab pins: the name that the adapter handshake
# reports, and the member of pins.json that holds its version and commit.
PINNED_IMPLEMENTATIONS = {"OpenTLV": "opentlv"}

# A declaration tolerates only a confirmed defect of the implementation
# under test that is still waiting for its fix.
DECLARABLE_CLASS = "confirmed-defect"
DECLARABLE_OWNERS = {"library", "adapter"}
DECLARABLE_STATUSES = {"open", "reported"}


@dataclass(frozen=True)
class Problem:
    """One violation at a location of the document, identified by a stable code."""

    location: str
    code: str
    message: str


def canonical(value):
    """Return a JSON text that is equal for equal JSON values, and differs for true and 1."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def pinned_implementations(pins):
    """Return the exact implementation identities that pins.json pins."""
    return [{"name": name, "version": pins[key]["version"], "revision": pins[key]["commit"]}
            for name, key in PINNED_IMPLEMENTATIONS.items()]


def pinned_scope(pins):
    """Return the request descriptor and the snapshot digest that a declaration must name."""
    return {"descriptor": [pins["corpus"]["standard"], *RUN_REQUEST],
            "snapshot_sha256": pins["corpus"]["snapshot_sha256"]}


def is_label(value):
    return isinstance(value, str) and LABEL.fullmatch(value) is not None


def is_date(value):
    if not isinstance(value, str) or DATE.fullmatch(value) is None:
        return False
    try:
        datetime.date.fromisoformat(value)
    except ValueError:
        return False
    return True


def form_problems(declaration):
    """Return the (code, message) pairs of a declaration whose members have the wrong form."""
    if not isinstance(declaration, dict):
        return [("declaration", "a declaration is a JSON object")]
    problems = []
    if set(declaration) != MEMBERS:
        missing, extra = sorted(MEMBERS - set(declaration)), sorted(set(declaration) - MEMBERS)
        problems.append(("declaration", f"the members must be exactly {sorted(MEMBERS)}; "
                                        f"missing {missing}, unexpected {extra}"))
        return problems
    for key in ("finding", "check_id", "digest", "snapshot_sha256"):
        if not isinstance(declaration[key], str):
            problems.append(("declaration", f"{key} is not a string"))
    identity = declaration["implementation"]
    if not isinstance(identity, dict) or not {"name", "version"} <= set(identity) <= IDENTITY_MEMBERS \
            or not all(is_label(value) for value in identity.values()):
        problems.append(("declaration", "implementation must have a name, a version, and an optional revision, "
                                        "each one line of 1 to 128 characters"))
    if not isinstance(declaration["observation"], dict):
        problems.append(("declaration", "observation is not a JSON object"))
    if not isinstance(declaration["required"], bool):
        problems.append(("declaration", "required is not true or false"))
    review = declaration["review"]
    if not isinstance(review, dict) or not set(review) <= REVIEW_MEMBERS or "status" not in review:
        problems.append(("declaration",
                         f"review must have a status and only the members {sorted(REVIEW_MEMBERS)}"))
    return problems


def review_problems(declaration):
    """Return the (code, message) pairs of TestLab's review rules for one declaration."""
    problems = []
    review = declaration["review"]
    if review["status"] != "reviewed":
        problems.append(("review", f"the review status is {review['status']!r}; TestLab supplies only reviewed "
                                   f"declarations"))
        return problems
    reviewers = review.get("reviewers")
    if not isinstance(reviewers, list) or not reviewers or not all(is_label(r) for r in reviewers) \
            or len(set(reviewers)) != len(reviewers):
        problems.append(("review", "reviewers must name one or more distinct reviewers"))
    if not is_date(review.get("date")):
        problems.append(("review", "the review date must be a date such as 2026-12-15"))
    if declaration["required"] is not True:
        problems.append(("required", "every declaration of TestLab is required, so that a fixed or changed "
                                     "defect fails the run"))
    return problems


def matching_observation(declaration, record):
    """Return the failed Probe check observation of the record that the declaration copies, or None."""
    for observation in record["observations"]:
        if (observation["kind"] == "probe-check"
                and observation["execution"] == "completed" and observation["verdict"] == "fail"
                and canonical(observation["revisions"]["implementation"])
                == canonical(declaration["implementation"])
                and observation["check_id"] == declaration["check_id"]
                and observation["digest"] == declaration["digest"]
                and canonical(observation["observation"]) == canonical(declaration["observation"])):
            return observation
    return None


def finding_problems(declaration, record):
    """Return the (code, message) pairs that compare one declaration with its registry record."""
    problems = []
    if record["class"] != DECLARABLE_CLASS or record["owner"] not in DECLARABLE_OWNERS:
        problems.append((
            "finding-class",
            f"{record['id']} is {record['class']} owned by {record['owner']}; only a confirmed defect of the "
            f"library or the adapter can be declared"))
    if record["status"] not in DECLARABLE_STATUSES:
        problems.append((
            "finding-status",
            f"{record['id']} is {record['status']}; only an open or reported finding can be declared"))
    observation = matching_observation(declaration, record)
    if observation is None:
        problems.append((
            "evidence",
            f"{record['id']} has no failed Probe check observation with this implementation, check ID, "
            f"definition digest, and observation"))
        return problems
    date = declaration["review"].get("date")
    recorded = record["history"][0]["date"]
    if is_date(date) and not (date >= recorded and date >= observation["date"]):
        problems.append((
            "review-date",
            f"the review ({date}) must not precede the observation ({observation['date']}) or the recorded "
            f"event of {record['id']} ({recorded})"))
    return problems


def load_document(path):
    """Return the parsed document, or raise ValueError for unreadable JSON."""
    return findings.load_record(Path(path))


def document_problems(document, name, records, implementations, schema_version, scope):
    """Return the problems of a parsed document against the records {ID: record}, the pins and the run scope."""
    expected = f"{SCHEMA_PREFIX}{schema_version}"
    if not isinstance(document, dict) or set(document) != {"schema", "declarations"} \
            or not isinstance(document["declarations"], list):
        return [Problem(name, "document", "the document is an object with only schema and a declarations array")]
    problems = []
    if document["schema"] != expected:
        problems.append(Problem(name, "document",
                                f"schema is {document['schema']!r}; the pinned Probe reads {expected}"))
    seen = {}
    for index, declaration in enumerate(document["declarations"]):
        location = f"{name}#/declarations/{index}"
        found = form_problems(declaration)
        if not found:
            found += review_problems(declaration)
            if not any(canonical(declaration["implementation"]) == canonical(i) for i in implementations):
                found.append(("implementation", f"{declaration['implementation']} is not a pinned implementation"))
            for member, expected_value in scope.items():
                if declaration[member] != expected_value:
                    found.append((member.partition("_")[0], f"{member} is {declaration[member]!r}; the pinned run "
                                                            f"uses {expected_value!r}"))
            key = (canonical(declaration["implementation"]), declaration["check_id"])
            if key in seen:
                found.append(("duplicate", f"declaration {seen[key]} already declares {declaration['check_id']} "
                                           f"for this implementation"))
            seen.setdefault(key, index)
            record = records.get(declaration["finding"])
            if record is None:
                found.append(("finding", f"{declaration['finding']} is not a record of the findings registry"))
            else:
                found += finding_problems(declaration, record)
        problems += [Problem(location, code, message) for code, message in found]
    return problems


def check(declarations, registry, pins_path):
    registry_found = findings.registry_problems(registry)
    if registry_found:
        for name, problems in registry_found.items():
            for problem in problems:
                print(f"{name}: {problem.code}: {problem.message}", file=sys.stderr)
        print(f"{declarations.name}: registry: not checked, because the findings registry has problems",
              file=sys.stderr)
        return 1
    records = {}
    if Path(registry).exists():
        for path in sorted(Path(registry).glob("TL-*.json")):
            records[path.stem] = findings.load_record(path)
    pins = json.loads(Path(pins_path).read_bytes())
    try:
        document = load_document(declarations)
    except (OSError, ValueError) as error:
        print(f"{declarations.name}: json: {error}", file=sys.stderr)
        return 1
    problems = document_problems(document, declarations.name, records, pinned_implementations(pins),
                                 pins["probe"]["known_defects_schema_version"], pinned_scope(pins))
    for problem in problems:
        print(f"{problem.location}: {problem.code}: {problem.message}", file=sys.stderr)
    if problems:
        return 1
    print(f"Known-defect declarations: {len(document['declarations'])} declaration(s) checked against "
          f"{len(records)} registry record(s), no problems")
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    commands = parser.add_subparsers(dest="command", required=True)
    command = commands.add_parser("check", help="check the declarations against the registry and the pins")
    command.add_argument("--declarations", type=Path, default=DECLARATIONS_PATH,
                         help="the known-defect document (default: known-defects.json)")
    command.add_argument("--registry", type=Path, default=findings.REGISTRY_PATH,
                         help="the registry directory (default: findings/)")
    command.add_argument("--pins", type=Path, default=PINS_PATH, help="the dependency pins (default: pins.json)")
    arguments = parser.parse_args(argv)
    return check(arguments.declarations, arguments.registry, arguments.pins)


if __name__ == "__main__":
    sys.exit(main())
