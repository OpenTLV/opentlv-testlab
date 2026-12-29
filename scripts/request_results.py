# SPDX-FileCopyrightText: 2026 Marek Cingel
# SPDX-License-Identifier: MIT

"""Show the results of a Probe report separately for each request.

Each row is one complete request: operation, strictness and view. The script
never adds rows up and prints no percentage, because a result of one request
says nothing about another one. Probe supplies every verdict and count. The
script counts the checks again only to confirm that the groups reconcile, and
it names the recorded causes of the checks that were not judged.

Command:

    python scripts/request_results.py REPORT...

The script uses the Python standard library only and never changes a file.
See docs/request-results.md.
"""

import argparse
from collections import Counter
import json
from pathlib import Path
import sys


# The requests that every implementation is shown with, also when a run did not select them.
SHOWN = (("decode", "strict", "sequence"), ("lookup", "strict", "first"), ("lookup", "strict", "last"),
         ("lookup", "strict", "any"))
MEMBERS = ("operation", "strictness", "view")
VERDICTS = ("pass", "fail", "unsupported", "not_applicable", "error")
COLUMNS = ("Request", "Selected", "Judged", "Passed", "Failed", "Unsupported", "Not applicable", "Errors", "Result")


class ResultError(Exception):
    """The groups of a report do not reconcile."""


def require(condition, message):
    if not condition:
        raise ResultError(message)


def group_key(entry):
    """Return the format, rule set and request of a group, a check or a support declaration."""
    return (entry["standard"]["ref"], entry["standard"]["rules"], *(entry["request"][name] for name in MEMBERS))


def declared_requests(session):
    """Return the declared requests, or None if the handshake is missing."""
    if session["handshake"] is None:
        return None
    return {group_key({"standard": entry, "request": entry["request"]}) for entry in session["handshake"]["standards"]}


def cause(check, declared):
    """Return the recorded reason why a check was not judged."""
    if check["verdict"] == "error":
        return check["execution"]["status"]
    if check["verdict"] == "not-applicable":
        return "capability not declared" if check["response"] is None else "reported by the adapter"
    if check["response"] is not None:
        return f"{check['response'].get('cause', 'unspecified')} reported by the adapter"
    if declared is not None and group_key(check) not in declared:
        return "request not declared"
    return "configuration not supported"


def outcome(counts, causes):
    """State the result of one request from its own counts and causes."""
    details = ", ".join(f"{number} {name}" for name, number in sorted(causes.items()))
    if counts["judged"]:
        text = f"{counts['fail']} failed" if counts["fail"] else "Passed every judged check"
        if counts["known"]:
            text += f", {counts['known']} of them known"
        return f"{text}; not judged: {details}" if details else text
    if counts["error"]:
        return f"Error, no judged check: {details}"
    if counts["not_applicable"] == counts["selected"]:
        return f"Not applicable: {details}"
    if set(causes) == {"configuration not supported"}:
        # The request is declared, but no selected check has a configuration of the implementation.
        return f"No evidence, no matching configuration: {details}"
    if counts["unsupported"] == counts["selected"]:
        return f"Unsupported: {details}"
    return f"No judged check: {details}"


def session_results(session, requests):
    """Return [(key, counts, result)] for each request, after reconciling the groups with the checks.

    ``requests`` are the selected descriptors, empty if the run did not restrict them.
    """
    declared = declared_requests(session)
    recount, causes = {}, {}
    for check in session["checks"]:
        key = group_key(check)
        verdict = check["verdict"].replace("-", "_")
        recount.setdefault(key, Counter())[verdict] += 1
        if verdict not in ("pass", "fail"):
            causes.setdefault(key, Counter())[cause(check, declared)] += 1
    groups = {group_key(group): group["counts"] for group in session["groups"]}
    require(len(groups) == len(session["groups"]) and groups.keys() == recount.keys(),
            "The groups differ from the requests of the checks")
    for key, counts in groups.items():
        name = " ".join(key[2:])
        require(all(counts[verdict] == recount[key][verdict] for verdict in VERDICTS),
                f"The counts of {name} differ from its checks")
        require(counts["judged"] == counts["pass"] + counts["fail"], f"judged is not pass + fail for {name}")
        require(counts["selected"] == counts["judged"] + counts["unsupported"] + counts["not_applicable"]
                + counts["error"], f"selected does not reconcile for {name}")
    for name, total in session["counts"].items():
        require(sum(counts[name] for counts in groups.values()) == total, f"The groups do not add up to {name}")
    require([group_key(entry) for entry in session["not_judged"]]
            == sorted(key for key, counts in groups.items() if not counts["judged"]),
            "not_judged differs from the groups without a judged check")

    selected = {tuple(request) for request in requests}
    formats = sorted({key[:2] for key in groups.keys() | selected})
    order = [(*name, *request) for name in formats for request in SHOWN]
    order += sorted((groups.keys() | selected) - set(order))
    results = []
    for key in order:
        if key in groups:
            results.append((key, groups[key], outcome(groups[key], causes.get(key, {}))))
        else:
            matched = not requests or key in selected
            results.append((key, None, "No evidence, no matching case" if matched else "Not selected in this run"))
    return results


def identity(value):
    if value is None:
        return "unknown"
    text = f"{value['name']} {value['version']}"
    return f"{text} ({value['revision']})" if value.get("revision") else text


def render(report):
    """Return the results of a report as Markdown."""
    snapshot, scope = report["corpus"]["snapshot"], report["selection"]
    lines = []
    for session in report["implementations"]:
        lines += [f"### {identity(session['implementation'])}", "",
                  f"- Adapter: {identity(session['adapter'])}",
                  f"- Corpus: {snapshot['commit'] or 'unknown commit'}, snapshot {snapshot['sha256']}",
                  f"- Platform: {report['reproduction']['platform']}",
                  f"- Cases: {', '.join(scope['cases']) or 'all active cases of the selected requests'}"]
        results = session_results(session, scope["requests"])
        for name in sorted({key[:2] for key, _, _ in results}):
            lines += ["", f"Format {name[0]}, rules {name[1]}:", "", f"| {' | '.join(COLUMNS)} |",
                      f"| --- |{' ---: |' * 7} --- |"]
            for key, counts, result in results:
                if key[:2] == name:
                    numbers = [counts[column] if counts else 0 for column in ("selected", "judged", *VERDICTS)]
                    lines.append(f"| {' '.join(key[2:])} | {' | '.join(map(str, numbers))} | {result} |")
        lines += ["", "Each row covers only its own request.", ""]
    return "\n".join(lines) if lines else "The report has no adapter session.\n"


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("reports", nargs="+", type=Path, metavar="REPORT", help="a Probe report, version 5")
    arguments = parser.parse_args(argv)
    for path in arguments.reports:
        try:
            print(render(json.loads(path.read_bytes())))
        except (OSError, ValueError, KeyError, TypeError, ResultError) as error:
            print(f"{path}: {type(error).__name__}: {error}", file=sys.stderr)
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
